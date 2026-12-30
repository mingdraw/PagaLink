use std::{
    fs, io,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
};
use tokio::net::UnixStream;

fn uid() -> u32 {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() }
}

fn directory() -> PathBuf {
    PathBuf::from(format!("/tmp/pagalink-ssh-{}", uid()))
}

fn check_directory(dir: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(dir)?;
    if !meta.is_dir() || meta.uid() != uid() || meta.mode() & 0o077 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn image(pid: i32) -> io::Result<PathBuf> {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
    let mut buf = [0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: the fixed buffer remains valid for its exact byte length.
    let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
    if n <= 0 || n as usize >= buf.len() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(PathBuf::from(OsStr::from_bytes(&buf[..n as usize])))
}

#[cfg(target_os = "linux")]
fn image(pid: i32) -> io::Result<PathBuf> {
    fs::read_link(format!("/proc/{pid}/exe"))
}

pub(super) fn verify(stream: &UnixStream, fixture: Option<u32>) -> io::Result<()> {
    let denied = io::ErrorKind::PermissionDenied;
    let cred = stream.peer_cred()?;
    let pid = cred.pid().filter(|pid| *pid > 0).ok_or(denied)?;
    if cred.uid() != uid() {
        return Err(denied.into());
    }
    if let Some(expected) = fixture {
        return if expected == pid as u32 {
            Ok(())
        } else {
            Err(denied.into())
        };
    }
    let path = image(pid)?;
    let name = path.file_name().and_then(|v| v.to_str()).ok_or(denied)?;
    let meta = fs::symlink_metadata(&path)?;
    if !name.eq_ignore_ascii_case("pagashell")
        || !meta.is_file()
        || meta.mode() & 0o002 != 0
        || (meta.uid() != 0 && meta.uid() != uid())
    {
        return Err(denied.into());
    }
    Ok(())
}

use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use tokio::net::UnixListener;

pub(super) struct Listener {
    socket: UnixListener,
    path: PathBuf,
    inode: (u64, u64),
    _lock: fs::File,
    fixture: Option<u32>,
}

impl Listener {
    pub fn bind() -> io::Result<Self> {
        Self::at(&directory(), None)
    }

    #[cfg(feature = "integration-tests")]
    pub fn fixture(dir: &Path, child: u32) -> io::Result<Self> {
        Self::at(dir, Some(child))
    }

    pub(super) fn at(dir: &Path, fixture: Option<u32>) -> io::Result<Self> {
        match fs::DirBuilder::new().mode(0o700).create(dir) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        check_directory(dir)?;
        // Only the lock holder may remove a socket left by a crashed process.
        let lock = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .mode(0o600)
            .open(dir.join("v1.lock"))?;
        if !lock.metadata()?.is_file() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        lock.try_lock()?;
        let path = dir.join("v1.sock");
        match fs::symlink_metadata(&path) {
            Ok(m) if m.file_type().is_socket() && m.uid() == uid() => fs::remove_file(&path)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
            _ => return Err(io::ErrorKind::PermissionDenied.into()),
        }
        let socket = UnixListener::bind(&path)?;
        let m = fs::symlink_metadata(&path)?;
        Ok(Self {
            socket,
            path,
            inode: (m.dev(), m.ino()),
            _lock: lock,
            fixture,
        })
    }

    pub async fn accept(&mut self) -> io::Result<Option<UnixStream>> {
        let (stream, _) = self.socket.accept().await?;
        if verify(&stream, self.fixture).is_err() {
            return Ok(None);
        }
        // Darwin defaults to 8 KiB. Size only this verified SSH stream, in
        // both directions. A smaller OS limit remains usable.
        #[cfg(target_os = "macos")]
        {
            let socket = socket2::SockRef::from(&stream);
            let _ = socket.set_send_buffer_size(512 * 1024);
            let _ = socket.set_recv_buffer_size(512 * 1024);
        }
        Ok(Some(stream))
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.path)
            .is_ok_and(|m| m.file_type().is_socket() && (m.dev(), m.ino()) == self.inode)
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}
