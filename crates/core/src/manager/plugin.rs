//! A fresh child and handshake for every session generation and gateway probe.
//! No PATH search, directory enumeration, profile-provided paths or fallback.
use super::*;
use std::{path::Path, process::Stdio};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    process::{Child, Command},
};

const STARTUP: Duration = Duration::from_secs(8);

#[cfg(test)]
mod tests;

fn spawn(directory: &Path, spec: PluginSpec) -> Result<Child> {
    let binary = directory.join(spec.executable());
    if !binary.is_absolute() || binary.is_symlink() || !binary.is_file() {
        return Err(Fault::MissingProcess);
    }
    let mut cmd = Command::new(binary);
    cmd.env_clear().env(NEGOTIATION_ENV, "1");
    if spec == Protocol::Tailscale.plugin() {
        // The component requires an explicit experimental-runtime opt-in.
        // Never inherit TS_AUTHKEY, TS_CONTROL_URL or proxy settings.
        cmd.env("TS_RS_EXPERIMENT", "this_is_unstable_software");
    }
    #[cfg(windows)]
    {
        cmd.creation_flags(0x08000000);
        for key in ["SystemRoot", "WINDIR", "TEMP", "TMP"] {
            if let Some(v) = std::env::var_os(key) {
                cmd.env(key, v);
            }
        }
    }
    cmd.kill_on_drop(true)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Fault::MissingProcess)
}

/// Identify is byte-for-byte compatible with build 38. An Offer commits
/// this process to negotiation: a failed or partial exchange is never retried
/// as a legacy launch, even if the plugin subsequently sends a valid Hello.
async fn identify(
    id: SessionId,
    spec: PluginSpec,
    stdin: &mut (impl AsyncWrite + Unpin),
    stdout: &mut (impl AsyncRead + Unpin),
) -> Result<(PluginInfo, IpcSession)> {
    Frame::new(id, Message::Identify).write(stdin).await?;
    let (info, offer) = match Frame::read(stdout).await?.accept(id)? {
        Message::Hello(info) => (info, None),
        Message::Offer(info, offer) => (info, Some(offer)),
        _ => return Err(Fault::PluginMismatch),
    };
    spec.verify(&info)?;
    let agreed = spec.ipc.negotiate(offer.unwrap_or(IpcOffer::LEGACY))?;
    if offer.is_some() {
        Frame::new(id, Message::Negotiate(spec.ipc))
            .write(stdin)
            .await?;
        match Frame::read(stdout).await?.accept(id)? {
            Message::Agreement(peer) if peer == agreed => {}
            _ => return Err(Fault::PluginMismatch),
        }
    }
    Ok((info, agreed.session(id)))
}

/// IPC 21 adds a barrier before authentication. The child has already
/// validated the exact profile and its manual routes when it acknowledges.
pub(super) async fn initialize(
    ipc: IpcSession,
    init: Message,
    stdin: &mut (impl AsyncWrite + Unpin),
    stdout: &mut (impl AsyncRead + Unpin),
) -> Result<()> {
    if !matches!(init, Message::Init(_) | Message::InitWithRoutes(..)) {
        return Err(Fault::PluginMismatch);
    }
    let exchange = async {
        ipc.frame(init)?.write(stdin).await?;
        if ipc.confirms_init() && !matches!(ipc.read(stdout).await?, Message::Initialized) {
            return Err(Fault::PluginMismatch);
        }
        Ok(())
    };
    match timeout(STARTUP, exchange).await {
        Ok(Ok(())) => Ok(()),
        _ => Err(Fault::PluginMismatch),
    }
}

impl Engine {
    pub(super) async fn launch(
        &self,
        id: SessionId,
        protocol: Protocol,
    ) -> Result<(Child, PluginInfo, IpcSession)> {
        let spec = protocol.plugin();
        let mut child = spawn(&self.plugin_dir, spec)?;
        let handshake = identify(
            id,
            spec,
            child.stdin.as_mut().ok_or(Fault::ProcessLost)?,
            child.stdout.as_mut().ok_or(Fault::ProcessLost)?,
        );
        match timeout(STARTUP, handshake).await {
            Ok(Ok((info, ipc))) => Ok((child, info, ipc)),
            failure => {
                let _ = child.kill().await;
                match failure {
                    Ok(Err(e @ (Fault::PluginVersion | Fault::PluginCapability))) => Err(e),
                    _ => Err(Fault::PluginMismatch),
                }
            }
        }
    }

    /// Offline compatibility check. No stored profile, gateway or secret is read.
    pub async fn check_plugin(&self, protocol: Protocol) -> Result<PluginInfo> {
        self.check_plugin_with_ipc(protocol)
            .await
            .map(|(info, _)| info)
    }

    pub async fn check_plugin_with_ipc(&self, protocol: Protocol) -> Result<(PluginInfo, u16)> {
        let id = self.id(Uuid::new_v4());
        let (mut child, info, ipc) = self.launch(id, protocol).await?;
        let finish = async {
            let stdin = child.stdin.as_mut().ok_or(Fault::ProcessLost)?;
            ipc.frame(Message::Stop)?.write(stdin).await?;
            if !child.wait().await?.success() {
                return Err(Fault::PluginMismatch);
            }
            Ok((info, ipc.version()))
        };
        timeout(CLEANUP, finish)
            .await
            .map_err(|_| Fault::PluginMismatch)?
    }
}
