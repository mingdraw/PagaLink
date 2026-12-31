//! The private watcher comes from this running binary. It requires a positive commit
//! over stdin after normal shutdown, then waits for the process to actually exit.
use super::{
    Result,
    package::{self, EXE, ROOT, Staged},
};
use std::{
    collections::BTreeMap,
    fs::File,
    io::Write,
    path::Path,
    process::{Child, Command, Stdio},
    time::Duration,
};
use tokio::time::{Instant, sleep, timeout};

const INVALID: &str = "应用身份、版本或插件兼容性检查失败，已停止更新。";
const WATCHER: &str = "无法启动更新程序，请前往发布页手动更新。";
const WATCHER_EXITED: &str = "更新程序在就绪前退出，原应用保持不变。";
const WATCHER_TIMEOUT: &str = "等待更新程序就绪超时，原应用保持不变，请稍后重试。";
// Windows PowerShell can take longer than five seconds to cold-start.
const WATCHER_STARTUP: Duration = if cfg!(windows) {
    Duration::from_secs(30)
} else {
    Duration::from_secs(5)
};

// Called only after the new GPUI window opens. The environment supplies one
// opaque basename, never an arbitrary write path or a replacement target.
pub fn confirm_launch() {
    let Ok(name) = std::env::var("PAGALINK_UPDATE_LAUNCH") else {
        return;
    };
    let Ok(root) = package::current() else {
        return;
    };
    if let Some(parent) = root.parent() {
        acknowledge(parent, &name);
    }
}

fn acknowledge(parent: &Path, name: &str) {
    let Some(id) = name
        .strip_prefix(".pagalink-update-")
        .and_then(|s| s.strip_suffix(".noindex"))
    else {
        return;
    };
    if !(6..=64).contains(&id.len())
        || !id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
    {
        return;
    }
    let work = parent.join(name);
    if !work.is_symlink() && work.join("previous").is_dir() && work.join("ready").is_file() {
        let _ = File::create_new(work.join("launched"));
    }
}

#[cfg(target_os = "macos")]
async fn check_bundle(app: &Path, version: &str, current: &Path) -> Result<()> {
    use tokio::process::Command;
    let info = app.join("Contents/Info.plist");
    for (field, expected) in [
        ("CFBundleIdentifier", "app.pagalink.vpn"),
        ("CFBundleExecutable", "PagaLink"),
        ("CFBundleShortVersionString", version),
    ] {
        let output = Command::new("/usr/bin/plutil")
            .args(["-extract", field, "raw", "-o", "-"])
            .arg(&info)
            .kill_on_drop(true)
            .output()
            .await
            .map_err(|_| INVALID)?;
        if !output.status.success() || String::from_utf8_lossy(&output.stdout).trim() != expected {
            return Err(INVALID);
        }
    }
    async fn signer(path: &Path) -> Result<Option<String>> {
        let ok = Command::new("/usr/bin/codesign")
            .args(["--verify", "--deep", "--strict"])
            .arg(path)
            .kill_on_drop(true)
            .output()
            .await
            .map_err(|_| INVALID)?;
        if !ok.status.success() {
            return Err(INVALID);
        }
        let sig = Command::new("/usr/bin/codesign")
            .arg("-dv")
            .arg(path)
            .kill_on_drop(true)
            .output()
            .await
            .map_err(|_| INVALID)?;
        if !sig.status.success() {
            return Err(INVALID);
        }
        let text = String::from_utf8_lossy(&sig.stderr);
        if text.lines().any(|s| s == "Signature=adhoc") {
            return Ok(None);
        }
        text.lines()
            .find_map(|s| s.strip_prefix("TeamIdentifier="))
            .filter(|s| !s.is_empty() && *s != "not set")
            .map(|s| Some(s.to_owned()))
            .ok_or(INVALID)
    }
    let installed = signer(current).await?;
    let replacement = signer(app).await?;
    if installed.is_some() && installed != replacement {
        return Err(INVALID);
    }
    Ok(())
}

type Versions = BTreeMap<String, semver::Version>;

fn versions(output: &[u8]) -> Result<Versions> {
    let mut versions = Versions::new();
    for line in std::str::from_utf8(output).map_err(|_| INVALID)?.lines() {
        let mut parts = line.split_ascii_whitespace();
        let id = parts.next().ok_or(INVALID)?;
        let version = semver::Version::parse(parts.next().ok_or(INVALID)?).map_err(|_| INVALID)?;
        if parts.next() != Some("IPC")
            || parts.next().and_then(|s| s.parse::<u16>().ok()).is_none()
            || parts.next().is_some()
            || versions.insert(id.to_owned(), version).is_some()
        {
            return Err(INVALID);
        }
    }
    if !pagalink_contracts::Protocol::SUPPORTED
        .iter()
        .all(|p| versions.contains_key(p.plugin().id))
    {
        return Err(INVALID);
    }
    Ok(versions)
}

async fn probe(app: &Path, tag: &str) -> Result<Versions> {
    let mut command = tokio::process::Command::new(app.join(EXE));
    #[cfg(windows)]
    command.creation_flags(0x08000000);
    let result = command
        .args(["--check-update", tag])
        .current_dir(app)
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .await
        .map_err(|_| INVALID)?;
    if !result.status.success() {
        return Err(INVALID);
    }
    versions(&result.stdout)
}

fn check_upgrade(installed: &Versions, replacement: &Versions) -> Result<()> {
    if installed
        .iter()
        .any(|(id, old)| replacement.get(id).is_none_or(|new| new < old))
    {
        return Err(
            "新版应用包含较旧的 VPN 插件。为保留单独升级的插件，请核对发布说明后手动更新。",
        );
    }
    Ok(())
}

async fn preflight(staged: &Staged, tag: &str) -> Result<()> {
    let app = staged.work.path().join(ROOT);
    #[cfg(target_os = "macos")]
    check_bundle(&app, tag.strip_prefix('v').ok_or(INVALID)?, &staged.target).await?;
    // Each desktop validates its own embedded version and negotiates IPC with
    // its own plugins. A newer app may still contain an older plugin.
    let current = probe(&staged.target, concat!("v", env!("CARGO_PKG_VERSION"))).await?;
    let next = probe(&app, tag).await?;
    check_upgrade(&current, &next)
}

#[cfg(unix)]
fn command(work: &Path, _target: &Path) -> Result<Command> {
    let mut command = Command::new("/bin/sh");
    command
        .args(["-c", include_str!("install.sh"), "PagaLink"])
        .arg(work)
        .arg(std::process::id().to_string())
        .arg(ROOT);
    Ok(command)
}

#[cfg(windows)]
fn command(work: &Path, target: &Path) -> Result<Command> {
    use std::{os::windows::process::CommandExt, path::PathBuf};
    // Only the installed basename crosses the process boundary. Never let the
    // archive decide which sibling to replace.
    let name = target.file_name().ok_or(WATCHER)?;
    if target.parent() != work.parent() || target == work {
        return Err(WATCHER);
    }
    let windows = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or("无法确定 Windows 系统目录，已停止更新。")?;
    let mut command = Command::new(windows.join(r"System32\WindowsPowerShell\v1.0\powershell.exe"));
    command
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            include_str!("install.ps1"),
        ])
        .env("PAGALINK_UPDATE_WORK", work)
        .env("PAGALINK_UPDATE_ROOT", ROOT)
        .env("PAGALINK_UPDATE_NAME", name)
        .env("PAGALINK_UPDATE_PARENT", std::process::id().to_string())
        .creation_flags(0x08000000);
    Ok(command)
}

pub struct Handoff {
    child: Child,
    stage: Staged,
}

impl Handoff {
    pub fn commit(mut self) -> Result<()> {
        self.child
            .stdin
            .take()
            .ok_or(WATCHER)?
            .write_all(b"install\n")
            .map_err(|_| WATCHER)?;
        // The watcher now owns the workspace and the rollback copy.
        let _ = self.stage.work.keep();
        Ok(())
    }
}

pub async fn prepare(file: package::Archive, tag: String) -> Result<Handoff> {
    let target = package::current()?;
    prepare_at(file, tag, target).await
}

async fn prepare_at(
    file: package::Archive,
    tag: String,
    target: std::path::PathBuf,
) -> Result<Handoff> {
    let stage = tokio::task::spawn_blocking(move || package::stage(file, target))
        .await
        .map_err(|_| INVALID)??;
    timeout(Duration::from_secs(60), preflight(&stage, &tag))
        .await
        .map_err(|_| INVALID)??;
    let work = stage.work.path();
    let child = start_watcher(command(work, &stage.target)?, work, WATCHER_STARTUP).await?;
    Ok(Handoff { child, stage })
}

async fn start_watcher(mut cmd: Command, work: &Path, limit: Duration) -> Result<Child> {
    let mut child = cmd
        .env_remove("PAGALINK_ROLLED_BACK")
        .current_dir(work.parent().ok_or(WATCHER)?)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|err| {
            eprintln!(
                "update watcher spawn: {:?} (os={:?})",
                err.kind(),
                err.raw_os_error()
            );
            WATCHER
        })?;
    let ready = work.join("ready");
    let started = Instant::now();
    let failure = loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                eprintln!(
                    "update watcher exited before ready: {status} after {:?}",
                    started.elapsed()
                );
                return Err(WATCHER_EXITED);
            }
            Err(err) => {
                eprintln!(
                    "update watcher status: {:?} (os={:?})",
                    err.kind(),
                    err.raw_os_error()
                );
                break WATCHER;
            }
            Ok(None) => {}
        }
        if ready.is_file() {
            return Ok(child);
        }
        let remaining = limit.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            eprintln!("update watcher ready timeout after {:?}", started.elapsed());
            break WATCHER_TIMEOUT;
        }
        sleep(remaining.min(Duration::from_millis(50))).await;
    };
    // No install command has been sent. Reap only our uncommitted watcher.
    drop(child.stdin.take());
    if child.kill().is_ok() {
        let _ = child.wait();
    }
    Err(failure)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[tokio::test]
    async fn watcher_startup_distinguishes_exit_timeout_and_cancel() {
        let parent = tempfile::tempdir().unwrap();
        let work = parent.path().join(".pagalink-update-abc123.noindex");
        let target = parent.path().join(ROOT);
        let new = work.join(ROOT);
        fs::create_dir_all(&new).unwrap();
        // No installed app: the actual script must reject the layout before ready.
        let start = || command(&work, &target).unwrap();
        assert_eq!(
            start_watcher(start(), &work, WATCHER_STARTUP)
                .await
                .unwrap_err(),
            WATCHER_EXITED
        );
        fs::create_dir_all(target.join(EXE).parent().unwrap()).unwrap();
        fs::write(target.join(EXE), b"original").unwrap();
        fs::create_dir_all(new.join(EXE).parent().unwrap()).unwrap();
        fs::write(new.join(EXE), b"replacement").unwrap();
        // Watch the wrong marker to force a timeout without authorizing installation.
        let absent = parent.path().join("absent");
        assert_eq!(
            start_watcher(start(), &absent, Duration::from_millis(100))
                .await
                .unwrap_err(),
            WATCHER_TIMEOUT
        );
        if work.join("ready").exists() {
            fs::remove_file(work.join("ready")).unwrap();
        }
        let mut child = start_watcher(start(), &work, WATCHER_STARTUP)
            .await
            .unwrap();
        assert!(work.join("ready").is_file());
        drop(child.stdin.take());
        assert!(child.wait().unwrap().success());
        assert_eq!(fs::read(target.join(EXE)).unwrap(), b"original");
        assert!(new.is_dir());
        assert!(!work.join("previous").exists());
    }

    #[test]
    fn launch_receipt_is_local_and_never_overwrites_files() {
        let parent = tempfile::tempdir().unwrap();
        let name = ".pagalink-update-a1bc23.noindex";
        let work = parent.path().join(name);
        fs::create_dir_all(work.join("previous")).unwrap();
        acknowledge(parent.path(), name);
        assert!(!work.join("launched").exists());
        fs::write(work.join("ready"), "").unwrap();
        acknowledge(
            parent.path(),
            &format!(".pagalink-update-anything/../{name}"),
        );
        assert!(!work.join("launched").exists());
        acknowledge(parent.path(), name);
        assert!(work.join("launched").is_file());
        fs::write(work.join("launched"), "existing").unwrap();
        acknowledge(parent.path(), name);
        assert_eq!(fs::read(work.join("launched")).unwrap(), b"existing");
    }

    #[test]
    fn independent_plugin_upgrade_cannot_be_rolled_back_by_an_app_update() {
        let report: String = pagalink_contracts::Protocol::SUPPORTED
            .iter()
            .map(|p| format!("{} 0.1.7 IPC 21\n", p.plugin().id))
            .collect();
        let installed = versions(report.as_bytes()).unwrap();
        assert!(versions(report.lines().next().unwrap().as_bytes()).is_err());
        assert!(versions(format!("{report}{report}").as_bytes()).is_err());
        let mut newer = installed.clone();
        newer.insert("atrust".into(), semver::Version::new(0, 1, 10));
        assert!(check_upgrade(&installed, &newer).is_ok());
        assert!(check_upgrade(&newer, &installed).is_err());
    }

    #[tokio::test]
    #[ignore = "requires the native release folder and distribution archive"]
    async fn packaged_update_preflight() {
        use crate::update::release::{HOST, asset_name};
        let folder =
            std::path::PathBuf::from(std::env::var_os("PAGALINK_UPDATE_TEST_DIR").unwrap());
        let tag = concat!("v", env!("CARGO_PKG_VERSION"));
        let archive = folder.join(asset_name(tag, HOST).unwrap());
        let installed = folder.join(ROOT);
        let mut handoff = prepare_at(
            File::open(&archive).unwrap().into(),
            tag.into(),
            installed.clone(),
        )
        .await
        .unwrap();
        assert!(
            probe(&handoff.stage.work.path().join(ROOT), "v999.0.0")
                .await
                .is_err()
        );
        // Closing the authorization pipe must cancel even a fully verified installation.
        drop(handoff.child.stdin.take());
        assert!(handoff.child.wait().unwrap().success());
        assert!(handoff.stage.target.join(EXE).is_file());
        assert!(handoff.stage.work.path().join(ROOT).join(EXE).is_file());
        // Use the cancelled handoff's disposable copy, never rename the CI output.
        #[cfg(windows)]
        let installed = {
            let copy = handoff.stage.work.path().join("我的 VPN [test]");
            fs::rename(handoff.stage.work.path().join(ROOT), &copy).unwrap();
            let mut renamed = prepare_at(
                File::open(&archive).unwrap().into(),
                tag.into(),
                copy.clone(),
            )
            .await
            .unwrap();
            drop(renamed.child.stdin.take());
            assert!(renamed.child.wait().unwrap().success());
            assert!(copy.join(EXE).is_file());
            copy
        };
        if std::env::var_os("PAGALINK_COMPONENTS").is_some() {
            use sha2::{Digest, Sha256};
            let digest = |path: &Path| {
                let mut hash = Sha256::new();
                std::io::copy(&mut File::open(path).unwrap(), &mut hash).unwrap();
                format!("{:x}", hash.finalize())
            };
            let name = asset_name(tag, HOST).unwrap();
            let parts = folder.join(format!("{name}.parts"));
            let index = fs::read(folder.join(format!("{name}.json"))).unwrap();
            let plan = package::incremental::Plan::new(
                &installed,
                &index,
                &name,
                &digest(&archive),
                &digest(&parts),
                fs::metadata(&parts).unwrap().len(),
            )
            .unwrap();
            let assembled = plan.exercise_all(File::open(&parts).unwrap()).unwrap();
            let staged = package::stage(assembled, installed).unwrap();
            preflight(&staged, tag).await.unwrap();
        }
    }
}
