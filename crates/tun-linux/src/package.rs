use crate::EXE;
use nix::libc::{O_NOFOLLOW, O_NONBLOCK};
use pagalink_tun_protocol::release::{Pair, proof_path};
use std::{
    fs::{File, OpenOptions},
    io::{self, ErrorKind},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

const DESKTOP: &str = "PagaLink";
const DENIED: ErrorKind = ErrorKind::PermissionDenied;

pub struct Package {
    #[cfg(feature = "client")]
    pub service: File,
    #[cfg(feature = "service")]
    pub desktop: std::path::PathBuf,
    #[cfg(feature = "service")]
    pub pair: Pair,
    #[cfg(feature = "service")]
    pub tag: String,
}

fn open(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(path)
}

fn executable(path: &Path, uid: u32) -> io::Result<File> {
    let file = open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || ![0, uid].contains(&meta.uid())
        || meta.mode() & 0o6022 != 0
        || meta.mode() & 0o111 == 0
    {
        return Err(DENIED.into());
    }
    Ok(file)
}

impl Package {
    pub fn verify(uid: u32, helper: bool) -> io::Result<Self> {
        let exe = std::env::current_exe()?;
        let current = if helper { EXE } else { DESKTOP };
        if exe.file_name() != Some(current.as_ref()) {
            return Err(DENIED.into());
        }
        let root = exe.parent().ok_or(DENIED)?;
        let desktop = root.join(DESKTOP);
        let client = executable(&desktop, uid)?;
        let service = executable(&root.join(EXE), uid)?;
        let running = std::fs::metadata("/proc/self/exe")?;
        let expected = if helper { &service } else { &client }.metadata()?;
        if (running.dev(), running.ino()) != (expected.dev(), expected.ino()) {
            return Err(DENIED.into());
        }
        let pair = Pair::from_files(client, service.try_clone()?)?;
        let (_, tag) = pair.verify_file(open(&proof_path(root)?)?)?;
        #[cfg(not(feature = "service"))]
        let _ = tag;
        Ok(Self {
            #[cfg(feature = "client")]
            service,
            #[cfg(feature = "service")]
            desktop,
            #[cfg(feature = "service")]
            pair,
            #[cfg(feature = "service")]
            tag,
        })
    }
}
