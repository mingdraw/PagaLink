//! Manual installation is separate from packet forwarding. The normal path
//! only connects to the launchd socket. There is no prompt-on-failure fallback.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ServiceState {
    #[default]
    Checking,
    Missing,
    Update,
    Ready,
    Installing,
    Removing,
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceAction {
    Check,
    Install,
    Remove,
}

impl ServiceState {
    pub fn busy(self) -> bool {
        matches!(self, Self::Checking | Self::Installing | Self::Removing)
    }
}

pub async fn manage_service(action: ServiceAction) -> (ServiceState, Option<&'static str>) {
    #[cfg(target_os = "macos")]
    {
        mac::manage(action).await
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = action;
        (ServiceState::Unavailable, None)
    }
}

#[cfg(target_os = "macos")]
pub(crate) use mac::{TEMPORARY, connect};

#[cfg(target_os = "macos")]
mod mac {
    use super::*;
    use std::{path::PathBuf, process::Stdio, time::Duration};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::UnixStream,
        process::Command,
        time::timeout,
    };

    const SOCKET: &str = "/Library/PrivilegedHelperTools/app.pagalink.vpn.network.d/network.sock";
    const UNAVAILABLE: &str = "未找到可用的虚拟网卡组件，请从完整且签名有效的 PagaLink.app 启动";
    const REPAIR: &str = "无法连接虚拟网卡组件，请在「连接概览」检查或更新组件";
    pub(crate) const TEMPORARY: &str = "虚拟网卡组件暂时无法连接，请检查组件是否已就绪";
    const AUTH_FAILED: &str =
        "已取消授权或组件操作未完成，请停用其他 PagaLink 实例的虚拟网卡后重试";
    const DEADLINE: Duration = Duration::from_secs(8);
    // All arguments are separate, shell-quoted data. Verify a protected copy
    // against the CodeDirectory inspected BEFORE presenting the system prompt.
    const AUTHORIZE: &str = r#"on run argv
        set operation to item 4 of argv
        if operation is "--remove" then
            set notice to "PagaLink 将卸载虚拟网卡组件和系统服务。"
        else
            set notice to "PagaLink 将安装或更新虚拟网卡组件。安装后启停虚拟网卡无需再次授权。"
        end if
        set cmd to "/bin/sh -c " & (quoted form of (item 1 of argv)) & " pagalink"
        repeat with i from 2 to 6
            set cmd to cmd & " " & (quoted form of (item i of argv))
        end repeat
        do shell script cmd with administrator privileges with prompt notice
    end run"#;
    const STAGE: &str = r#"set -eu
umask 077
stage=$(/usr/bin/mktemp -d /private/var/tmp/pagalink-install.XXXXXXXX)
trap '/bin/rm -f "$stage/helper"; /bin/rmdir "$stage"' EXIT
/usr/bin/install -m 0700 -o root -g wheel "$1" "$stage/helper"
/usr/bin/codesign --verify --strict -R="cdhash H\"$2\"" "$stage/helper"
"$stage/helper" "$3" "$4" "$5"
"#;

    struct Package {
        helper: PathBuf,
        state: ServiceState,
        uid: String,
        app_hash: String,
        helper_hash: String,
    }

    fn parse(helper: PathBuf, info: &str) -> Option<Package> {
        let parts: Vec<_> = info.split_ascii_whitespace().collect();
        let [state, uid, app_hash, helper_hash] = parts.as_slice() else {
            return None;
        };
        let valid = |s: &str| {
            s.len() == 40
                && s.bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        };
        let owner = uid.parse::<u32>().ok()?;
        if owner == 0
            || owner == u32::MAX
            || owner.to_string() != *uid
            || !valid(app_hash)
            || !valid(helper_hash)
        {
            return None;
        }
        Some(Package {
            helper,
            uid: (*uid).into(),
            app_hash: (*app_hash).into(),
            helper_hash: (*helper_hash).into(),
            state: match *state {
                "ready" => ServiceState::Ready,
                "update" => ServiceState::Update,
                "missing" => ServiceState::Missing,
                _ => return None,
            },
        })
    }

    async fn inspect() -> Option<Package> {
        let helper = std::env::current_exe()
            .ok()?
            .with_file_name("PagaLinkTunnel");
        let bundle = helper.ancestors().nth(3)?;
        if !helper.is_file() || helper.is_symlink() || bundle.extension()? != "app" {
            return None;
        }
        let check = Command::new("/usr/bin/codesign")
            .args(["--verify", "--deep", "--strict"])
            .arg(bundle)
            .kill_on_drop(true)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .ok()?;
        if !check.success() {
            return None;
        }
        let output = Command::new(&helper)
            .arg("--inspect")
            .arg(bundle)
            .kill_on_drop(true)
            .stderr(Stdio::null())
            .output()
            .await
            .ok()?;
        if !output.status.success() {
            return None;
        }
        parse(helper, std::str::from_utf8(&output.stdout).ok()?)
    }

    async fn inspect_limited() -> Option<Package> {
        timeout(DEADLINE, inspect()).await.ok().flatten()
    }

    pub(crate) async fn connect() -> Result<UnixStream, &'static str> {
        use std::io::ErrorKind;
        let stream = timeout(DEADLINE, UnixStream::connect(SOCKET))
            .await
            .map_err(|_| TEMPORARY)?
            .map_err(|error| match error.kind() {
                ErrorKind::NotFound
                | ErrorKind::ConnectionRefused
                | ErrorKind::ConnectionReset
                | ErrorKind::TimedOut => TEMPORARY,
                _ => REPAIR,
            })?;
        if stream.peer_cred().map_err(|_| REPAIR)?.uid() != 0 {
            return Err(REPAIR);
        }
        Ok(stream)
    }

    // Authenticate the actual desktop after installation without creating
    // a utun device, touching DNS or even requesting a file descriptor.
    async fn probe() -> bool {
        matches!(
            timeout(DEADLINE, async {
                let mut stream = connect().await?;
                stream.write_u8(b'?').await.map_err(|_| REPAIR)?;
                stream.read_u8().await.map_err(|_| REPAIR)
            })
            .await,
            Ok(Ok(b'K'))
        )
    }

    pub(super) async fn manage(action: ServiceAction) -> (ServiceState, Option<&'static str>) {
        let Some(before) = inspect_limited().await else {
            return (ServiceState::Unavailable, Some(UNAVAILABLE));
        };
        let operation = match action {
            ServiceAction::Check if before.state == ServiceState::Ready && !probe().await => {
                return (ServiceState::Update, Some(REPAIR));
            }
            ServiceAction::Check => return (before.state, None),
            ServiceAction::Install => "--install",
            ServiceAction::Remove => "--remove",
        };
        let result = timeout(
            Duration::from_secs(150),
            Command::new("/usr/bin/osascript")
                .args(["-e", AUTHORIZE, STAGE])
                .arg(&before.helper)
                .args([
                    before.helper_hash.as_str(),
                    operation,
                    &before.uid,
                    &before.app_hash,
                ])
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .stdout(Stdio::null())
                .kill_on_drop(true)
                .status(),
        )
        .await;
        let Some(after) = inspect_limited().await else {
            return (ServiceState::Unavailable, Some(UNAVAILABLE));
        };
        if after.state == ServiceState::Ready && !probe().await {
            return (ServiceState::Update, Some(REPAIR));
        }
        if !matches!(result,Ok(Ok(s)) if s.success()) {
            return (after.state, Some(AUTH_FAILED));
        }
        match (action, after.state) {
            (ServiceAction::Remove, ServiceState::Missing) => (after.state, None),
            (ServiceAction::Install, ServiceState::Ready) => (after.state, None),
            _ => (after.state, Some(AUTH_FAILED)),
        }
    }

    #[test]
    fn only_validated_installation_inputs_reach_the_prompt() {
        let hash = "0123456789abcdef0123456789abcdef01234567";
        let parse_line = |s: &str| parse(PathBuf::from("PagaLinkTunnel"), s);
        assert_eq!(
            parse_line(&format!("ready 501 {hash} {hash}\n"))
                .unwrap()
                .state,
            ServiceState::Ready
        );
        for invalid in [
            "ready 0",
            "bad 501",
            "ready -1",
            "ready 4294967295",
            "ready 501;",
            "ready 0501",
        ] {
            assert!(parse_line(&format!("{invalid} {hash} {hash}")).is_none());
        }
        assert!(parse_line(&format!("ready 501 {hash} bad")).is_none());
        assert!(parse_line(&format!("ready 501 {hash} {hash} extra")).is_none());
    }
}
