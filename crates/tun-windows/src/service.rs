//! One authenticated client per adapter. Disconnecting either pipe tears
//! down all network settings before the Wintun session is closed.
use crate::{
    EXE, NAME, PIPE, PROBE,
    identity::peer,
    network::{self, Network},
    wintun::{Adapter, Packets},
};
use pagalink_tun_protocol::{self as wire, Reply, VERSION, release::Hello};
use std::{
    ffi::{OsStr, OsString},
    io,
    os::windows::process::CommandExt,
    path::Path,
    process::{Command, Stdio},
    sync::Arc,
    time::Duration,
};
use tokio::{net::windows::named_pipe::NamedPipeServer, sync::Notify, time::timeout};
use windows_service::{
    define_windows_service,
    service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
};
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

const WAIT: Duration = Duration::from_secs(10);

async fn forward(pipe: NamedPipeServer, mut adapter: Packets) -> io::Result<()> {
    let (mut reader, mut writer) = tokio::io::split(pipe);
    let incoming = async {
        while let Some(batch) = adapter.rx.recv().await {
            crate::write_batch(&mut writer, &batch).await?;
        }
        Err(io::ErrorKind::BrokenPipe.into())
    };
    let outgoing = async {
        loop {
            let batch = crate::read_batch(&mut reader).await?;
            adapter
                .tx
                .send(batch)
                .await
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
        }
    };
    tokio::select! { r=incoming=>r,r=outgoing=>r }
}

async fn commands(pipe: &mut NamedPipeServer, net: &mut Network) -> io::Result<Reply> {
    let mut lease = wire::Lease::default();
    loop {
        let req = timeout(wire::LEASE, wire::read(pipe)).await??;
        let reply = match lease.handle(net, req) {
            Ok(reply) => reply,
            Err(last) => return Ok(last),
        };
        timeout(WAIT, wire::write(pipe, &reply)).await??;
    }
}

async fn session(mut pipe: NamedPipeServer, dir: &Path) -> io::Result<()> {
    let hello = timeout(WAIT, Hello::receive(&mut pipe)).await??;
    let owner = peer::verify(&pipe, dir, hello.proof.as_deref())?;
    if !hello.start {
        return wire::write(&mut pipe, &Reply::Ready(VERSION)).await;
    }
    let (adapter, packets) = Adapter::start(dir).await?;
    let index = adapter.index;
    let mut net = Network::new(index)?;
    let channel = uuid::Uuid::new_v4().as_u128() as u64;
    let data = peer::create(&crate::data_pipe(channel))?;
    wire::write(&mut pipe, &Reply::Started { index, channel }).await?;
    timeout(WAIT, data.connect()).await??;
    if peer::verify(&data, dir, hello.proof.as_deref())? != owner {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    // Effective NRPT verification may wait for DNS Client. It must not
    // stall data forwarding or leave an independent task after disconnect.
    let mut pump = tokio::task::JoinSet::new();
    pump.spawn(forward(data, packets));
    let last = tokio::select! {
        result=commands(&mut pipe,&mut net)=>result?,
        _=pump.join_next()=>return Err(io::ErrorKind::BrokenPipe.into()),
    };
    drop(net);
    pump.shutdown().await;
    drop(adapter);
    wire::write(&mut pipe, &last).await
}

async fn accept(dir: &Path, mut pipe: NamedPipeServer) -> io::Result<()> {
    loop {
        pipe.connect().await?;
        let _ = session(pipe, dir).await;
        network::cleanup_dns()?;
        pipe = peer::create(PIPE)?;
    }
}

async fn probes(dir: &Path, mut pipe: NamedPipeServer) -> io::Result<()> {
    loop {
        pipe.connect().await?;
        if let Ok(Ok(hello)) = timeout(WAIT, Hello::receive(&mut pipe)).await
            && !hello.start
            && peer::verify(&pipe, dir, hello.proof.as_deref()).is_ok()
        {
            let _ = wire::write(&mut pipe, &Reply::Ready(VERSION)).await;
        }
        drop(pipe);
        pipe = peer::create(PROBE)?;
    }
}

define_windows_service!(dispatch, run);
fn run(_: Vec<OsString>) {
    let _ = serve();
}
fn serve() -> io::Result<()> {
    let exe = std::env::current_exe()?;
    let dir = exe.parent().ok_or(io::ErrorKind::InvalidData)?;
    let stop = Arc::new(Notify::new());
    let cancel = stop.clone();
    let handle = service_control_handler::register(NAME, move |code| match code {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            cancel.notify_one();
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })
    .map_err(io::Error::other)?;
    let status = |state, code| {
        handle
            .set_service_status(ServiceStatus {
                service_type: ServiceType::OWN_PROCESS,
                current_state: state,
                controls_accepted: if state == ServiceState::Running {
                    ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
                } else {
                    ServiceControlAccept::empty()
                },
                exit_code: ServiceExitCode::Win32(code),
                checkpoint: 0,
                wait_hint: Duration::ZERO,
                process_id: None,
            })
            .map_err(io::Error::other)
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let result = runtime.block_on(async {
        network::cleanup_dns()?;
        let control = peer::create(PIPE)?;
        let probe = peer::create(PROBE)?;
        status(ServiceState::Running, 0)?;
        tokio::select! {
            _=stop.notified()=>Ok(()),
            r=accept(dir,control)=>r,
            r=probes(dir,probe)=>r,
        }
    });
    let result = result.and(network::cleanup_dns());
    status(ServiceState::Stopped, u32::from(result.is_err()))?;
    result
}

pub(super) fn powershell() -> io::Result<Command> {
    let mut system = vec![0u16; 32768];
    // SAFETY: only use the trusted system directory, never resolve tools via PATH.
    let n = unsafe {
        windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW(
            system.as_mut_ptr(),
            system.len() as u32,
        )
    } as usize;
    if n == 0 || n >= system.len() {
        return Err(io::Error::last_os_error());
    }
    let system = String::from_utf16(&system[..n]).map_err(io::Error::other)?;
    let shell = Path::new(&system).join(r"WindowsPowerShell\v1.0");
    let mut command = Command::new(shell.join("powershell.exe"));
    // The GUI subsystem of the elevated helper does not extend to its children.
    command
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .current_dir(&system)
        .env("PSModulePath", shell.join("Modules"))
        .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command"]);
    Ok(command)
}

fn install(verb: &str) -> io::Result<()> {
    let package = crate::identity::Package::open(EXE)?;
    let status = powershell()?
        .env("PAGALINK_SOURCE", &package.service)
        .env("PAGALINK_CLIENT_SHA256", &package.pair.client)
        .env("PAGALINK_SERVICE_SHA256", &package.pair.service)
        .env(
            "PAGALINK_PROOF_SHA256",
            package.proof_hash.as_deref().unwrap_or_default(),
        )
        .env(
            "PAGALINK_ARCH",
            if cfg!(target_arch = "aarch64") {
                "arm64"
            } else {
                "amd64"
            },
        )
        .env("PAGALINK_ACTION", verb)
        .arg(include_str!("../../../packaging/windows/network.ps1"))
        .status()?;
    if !status.success() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    if verb == "remove" {
        network::cleanup_dns()?;
    }
    Ok(())
}

pub fn service_main() -> io::Result<()> {
    let mut args = std::env::args_os().skip(1);
    match (args.next().as_deref().and_then(OsStr::to_str), args.next()) {
        (Some("--verify-release"), None) => crate::identity::verify_release(),
        (Some("serve"), None) => {
            service_dispatcher::start(NAME, dispatch).map_err(io::Error::other)
        }
        (Some(action @ ("install" | "remove")), None) => install(action),
        _ => Err(io::ErrorKind::InvalidInput.into()),
    }
}
