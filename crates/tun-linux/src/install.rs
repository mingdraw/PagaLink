//! Only invoked by the explicit install/remove UI. The running service never
//! accepts an install path or executes a command supplied over its socket.
use crate::{EXE, package::Package};
use pagalink_tun_protocol::digest;
use std::{
    fs,
    io::{self, ErrorKind, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
};

const DIR: &str = "/usr/libexec/pagalink";
const UNIT: &str = "pagalink-network.service";
const UNIT_PATH: &str = "/etc/systemd/system/pagalink-network.service";
const POLICY_PATH: &str = "/usr/share/polkit-1/actions/app.pagalink.network.policy";
const SYSTEMD: &str = include_str!("../../../packaging/linux/pagalink-network.service");
const POLICY: &str = include_str!("../../../packaging/linux/app.pagalink.network.policy");
const RECORD: &str = "client.json";

fn protect(path: &Path, directory: bool) -> io::Result<()> {
    let m = path.symlink_metadata()?;
    if m.uid() != 0 || m.mode() & 0o022 != 0 || !(if directory { m.is_dir() } else { m.is_file() })
    {
        return Err(ErrorKind::PermissionDenied.into());
    }
    Ok(())
}
fn directory(path: &Path) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        directory(parent)?;
    }
    if !path.try_exists()? {
        fs::create_dir(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    }
    protect(path, true)
}

pub struct Client {
    pub uid: u32,
    pub path: PathBuf,
    pub hash: String,
    pub tag: Option<String>,
}
pub fn client() -> io::Result<Client> {
    let file = Path::new(DIR).join(RECORD);
    protect(Path::new(DIR), true)?;
    protect(&file, false)?;
    let pin: serde_json::Value =
        serde_json::from_slice(&fs::read(file)?).map_err(io::Error::other)?;
    let uid = pin["uid"]
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .filter(|n| *n > 0)
        .ok_or(ErrorKind::InvalidData)?;
    Ok(Client {
        uid,
        path: pin["path"].as_str().ok_or(ErrorKind::InvalidData)?.into(),
        hash: pin["sha256"].as_str().ok_or(ErrorKind::InvalidData)?.into(),
        tag: pin["tag"].as_str().map(str::to_owned),
    })
}

fn systemctl(args: &[&str]) -> io::Result<()> {
    if !Command::new("/usr/bin/systemctl")
        .env_clear()
        .args(args)
        .status()?
        .success()
    {
        return Err(io::Error::other("systemd rejected component operation"));
    }
    Ok(())
}

struct Change {
    path: PathBuf,
    backup: Option<PathBuf>,
    active: bool,
}
impl Change {
    fn stage(path: &Path, mode: u32, source: Option<&mut dyn io::Read>) -> io::Result<Self> {
        let mut change = Self {
            path: path.into(),
            backup: None,
            active: false,
        };
        if path.try_exists()? {
            protect(path, false)?;
            let old = path.with_extension(uuid::Uuid::new_v4().to_string());
            fs::rename(path, &old)?;
            change.backup = Some(old);
        }
        if let Some(bytes) = source {
            let mut file = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(path)?;
            change.active = true;
            io::copy(bytes, &mut file)?;
            file.flush()?;
            // A restrictive umask must not hide the control policy from polkitd.
            file.set_permissions(fs::Permissions::from_mode(mode))?;
            file.sync_all()?;
        }
        Ok(change)
    }
    fn commit(mut self) {
        self.active = false;
        if let Some(old) = self.backup.take() {
            let _ = fs::remove_file(old);
        }
    }
}
impl Drop for Change {
    fn drop(&mut self) {
        if self.active {
            let _ = fs::remove_file(&self.path);
        }
        if let Some(old) = self.backup.take() {
            let _ = fs::rename(old, &self.path);
        }
    }
}

pub fn manage(install: bool) -> io::Result<()> {
    let denied = ErrorKind::PermissionDenied;
    let uid = std::env::var("PKEXEC_UID")
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|uid| *uid != 0)
        .ok_or(denied)?;
    let package = Package::verify(uid, true)?;
    let dir = Path::new(DIR);
    let unit = Path::new(UNIT_PATH);
    let policy = Path::new(POLICY_PATH);
    protect(unit.parent().unwrap(), true)?;
    protect(policy.parent().unwrap(), true)?;
    directory(dir)?;
    let record = dir.join(RECORD);
    let target = dir.join(EXE);
    let paths = [target.as_path(), record.as_path(), policy, unit];
    let installed = record.try_exists()?;
    if installed {
        if client()?.uid != uid {
            return Err(denied.into());
        }
        for path in paths {
            protect(path, false)?;
        }
        if !fs::read_to_string(unit)?
            .lines()
            .any(|line| line == "ExecStart=/usr/libexec/pagalink/pagalink-network-service serve")
            || !fs::read_to_string(policy)?
                .contains(r#"<action id="app.pagalink.network.control">"#)
        {
            return Err(denied.into());
        }
    } else if paths.iter().any(|p| p.symlink_metadata().is_ok()) {
        return Err(denied.into());
    } else if !install {
        return Ok(());
    }

    let pin = serde_json::to_vec(&serde_json::json!({
        "uid": uid,
        "path": package.desktop.to_str().ok_or(denied)?,
        "sha256": package.pair.client,
        "tag": package.tag,
    }))
    .map_err(io::Error::other)?;
    let mut changes = Vec::new();
    let result = (|| {
        if installed {
            systemctl(&["disable", "--now", UNIT])?;
        }
        if install {
            // Copy the running image itself, never a re-opened, replaceable sibling.
            changes.push(Change::stage(
                &target,
                0o755,
                Some(&mut fs::File::open("/proc/self/exe")?),
            )?);
            if digest(&target)? != package.pair.service
                || digest(&package.desktop)? != package.pair.client
            {
                return Err(denied.into());
            }
            changes.push(Change::stage(&record, 0o600, Some(&mut pin.as_slice()))?);
            changes.push(Change::stage(policy, 0o644, Some(&mut POLICY.as_bytes()))?);
            changes.push(Change::stage(unit, 0o644, Some(&mut SYSTEMD.as_bytes()))?);
        } else {
            for path in paths {
                changes.push(Change::stage(path, 0, None)?);
            }
        }
        systemctl(&["daemon-reload"])?;
        if install {
            systemctl(&["enable", "--now", UNIT])?;
        }
        Ok(())
    })();
    if let Err(error) = result {
        if install && unit.exists() {
            let _ = systemctl(&["disable", "--now", UNIT]);
        }
        drop(changes);
        let _ = systemctl(&["daemon-reload"]);
        if installed {
            let _ = systemctl(&["enable", "--now", UNIT]);
        }
        return Err(error);
    }
    for change in changes {
        change.commit();
    }
    if !install {
        let _ = fs::remove_dir(dir);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staged_files_have_explicit_modes_and_roll_back() {
        for mode in [0o600, 0o644, 0o755] {
            let name = format!("pagalink-stage-{}", uuid::Uuid::new_v4());
            let path = std::env::temp_dir().join(name);
            let change = Change::stage(&path, mode, Some(&mut &b"fixture"[..])).unwrap();
            assert_eq!(path.metadata().unwrap().mode() & 0o777, mode);
            drop(change);
            assert!(!path.exists());
        }
    }
}
