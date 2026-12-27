//! Extract only the package layout produced by scripts/archives.py. No archive-provided path
//! is joined to the staging directory until it has matched a known, exact filename.
use super::Result;
use pagalink_contracts::Protocol;
use std::{
    collections::HashMap,
    fs::{self, File},
    io::{self, Read, Seek},
    path::{Path, PathBuf},
};
use tempfile::TempDir;
use zip::ZipArchive;

pub const MAC: bool = cfg!(target_os = "macos");
pub const ROOT: &str = if MAC {
    "PagaLink.app"
} else {
    "PagaLink-Windows-x64"
};
pub const EXE: &str = if MAC {
    "Contents/MacOS/PagaLink"
} else {
    "PagaLink.exe"
};
const INVALID: &str = "安装包的目录、文件或架构不符，已停止更新。";
const LOCATION: &str = "请从可写目录中的完整 PagaLink 应用运行，或前往发布页手动更新。";
const EXTRA: &str = "应用目录中有额外文件或链接。为保留这些文件，请手动更新。";
const MAX_EXPANDED: u64 = 1024 * 1024 * 1024;

pub struct Staged {
    pub work: TempDir,
    pub target: PathBuf,
}

fn files(mac: bool) -> HashMap<String, bool> {
    let mut files = HashMap::new();
    let (resources, bin, ext) = if mac {
        files.insert("Contents/Info.plist".into(), false);
        files.insert("Contents/_CodeSignature/CodeResources".into(), false);
        files.insert("Contents/Resources/PagaLink.icns".into(), false);
        files.insert("Contents/MacOS/PagaLinkTunnel".into(), true);
        ("Contents/Resources/", "Contents/MacOS/", "")
    } else {
        ("Resources/", "", ".exe")
    };
    files.insert(format!("{bin}PagaLink{ext}"), true);
    for id in Protocol::SUPPORTED
        .iter()
        .map(|p| p.plugin().id)
        .chain(["demo"])
    {
        files.insert(format!("{bin}pagalink-session-{id}{ext}"), true);
    }
    for name in include_str!("../../../../packaging/notices.txt")
        .lines()
        .chain(["dependencies.tsv", "licenses.zip"])
    {
        files.insert(format!("{resources}{name}"), false);
    }
    files
}

pub fn current() -> Result<PathBuf> {
    let exe = std::env::current_exe().map_err(|_| LOCATION)?;
    let root = exe
        .ancestors()
        .nth(Path::new(EXE).components().count())
        .ok_or(LOCATION)?;
    if root.file_name() != Some(ROOT.as_ref())
        || root.join(EXE) != exe
        || !root.parent().is_some_and(Path::is_absolute)
    {
        return Err(LOCATION);
    }
    Ok(root.to_owned())
}

fn regular(path: &Path) -> Result<fs::Metadata> {
    let info = fs::symlink_metadata(path).map_err(|_| EXTRA)?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if info.file_attributes() & 0x400 != 0 {
            return Err(EXTRA);
        } // reparse point
    }
    if !info.is_file() && !info.is_dir() {
        return Err(EXTRA);
    }
    Ok(info)
}

// Never delete user files together with the application's old portable directory.
fn check_installed(root: &Path, mac: bool) -> Result<()> {
    let mut expected = files(mac);
    let mut pending = vec![root.to_path_buf()];
    if !regular(root)?.is_dir() {
        return Err(LOCATION);
    }
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(dir).map_err(|_| LOCATION)? {
            let path = entry.map_err(|_| LOCATION)?.path();
            let relative = path.strip_prefix(root).map_err(|_| EXTRA)?;
            let key = relative
                .to_str()
                .ok_or(EXTRA)?
                .replace(std::path::MAIN_SEPARATOR, "/");
            if regular(&path)?.is_dir() {
                let prefix = format!("{key}/");
                if !expected.keys().any(|f| f.starts_with(&prefix)) {
                    return Err(EXTRA);
                }
                pending.push(path);
            } else if expected.remove(&key).is_none() {
                return Err(EXTRA);
            }
        }
    }
    if !expected.is_empty() {
        return Err(LOCATION);
    }
    Ok(())
}

fn architecture(path: &Path, mac: bool) -> io::Result<bool> {
    let mut f = File::open(path)?;
    if mac {
        let mut header = [0; 8];
        f.read_exact(&mut header)?;
        return Ok(header == [0xcf, 0xfa, 0xed, 0xfe, 0x0c, 0, 0, 1]); // Mach-O arm64
    }
    let mut header = [0; 64];
    f.read_exact(&mut header)?;
    if &header[..2] != b"MZ" {
        return Ok(false);
    }
    let offset = u32::from_le_bytes(header[60..64].try_into().unwrap());
    f.seek(io::SeekFrom::Start(offset.into()))?;
    let mut machine = [0; 6];
    f.read_exact(&mut machine)?;
    Ok(&machine == b"PE\0\0\x64\x86")
}

fn extract(file: File, work: &Path, mac: bool) -> Result<()> {
    let root = if mac {
        "PagaLink.app"
    } else {
        "PagaLink-Windows-x64"
    };
    let prefix = format!("{root}/");
    let mut expected = files(mac);
    let mut zip = ZipArchive::new(file).map_err(|_| INVALID)?;
    if zip.len() != expected.len()
        || zip.offset() != 0
        || zip.has_duplicate_names()
        || zip.has_overlapping_entries().map_err(|_| INVALID)?
    {
        return Err(INVALID);
    }
    let mut budget = MAX_EXPANDED;
    for i in 0..zip.len() {
        let entry = zip.by_index(i).map_err(|_| INVALID)?;
        let name = std::str::from_utf8(entry.name_raw()).map_err(|_| INVALID)?;
        let relative = name.strip_prefix(&prefix).ok_or(INVALID)?;
        let binary = expected.remove(relative).ok_or(INVALID)?;
        let size = entry.size();
        if entry.encrypted()
            || !entry.is_file()
            || size == 0
            || size > budget
            || !matches!(entry.unix_mode(), Some(mode) if mode & 0o170000 == 0o100000)
        {
            return Err(INVALID);
        }
        budget -= size;
        let dest = work.join(root).join(relative);
        fs::create_dir_all(dest.parent().ok_or(INVALID)?).map_err(|_| LOCATION)?;
        let mut out = File::create_new(&dest).map_err(|_| LOCATION)?;
        if io::copy(&mut entry.take(size + 1), &mut out).map_err(|_| INVALID)? != size {
            return Err(INVALID);
        }
        if binary && !architecture(&dest, mac).map_err(|_| INVALID)? {
            return Err(INVALID);
        }
        #[cfg(unix)]
        if binary {
            use std::os::unix::fs::PermissionsExt;
            out.set_permissions(fs::Permissions::from_mode(0o755))
                .map_err(|_| LOCATION)?;
        }
    }
    if !expected.is_empty() {
        return Err(INVALID);
    }
    Ok(())
}

pub fn stage(file: File, target: PathBuf) -> Result<Staged> {
    check_installed(&target, MAC)?;
    let work = tempfile::Builder::new()
        .prefix(".pagalink-update-")
        .suffix(".noindex")
        .tempdir_in(target.parent().ok_or(LOCATION)?)
        .map_err(|_| LOCATION)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(work.path(), fs::Permissions::from_mode(0o700))
            .map_err(|_| LOCATION)?;
    }
    extract(file, work.path(), MAC)?;
    Ok(Staged { work, target })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::{ZipWriter, write::SimpleFileOptions};
    fn archive(mac: bool, bad: Option<&str>) -> File {
        let mut zip = ZipWriter::new(tempfile::tempfile().unwrap());
        let prefix = if mac {
            "PagaLink.app"
        } else {
            "PagaLink-Windows-x64"
        };
        let mut pe = vec![0; 70];
        pe[..2].copy_from_slice(b"MZ");
        pe[60] = 64;
        pe[64..].copy_from_slice(b"PE\0\0\x64\x86");
        for (i, (path, binary)) in files(mac).into_iter().enumerate() {
            let name = format!(
                "{prefix}/{}",
                if i == 0 { bad.unwrap_or(&path) } else { &path }
            );
            zip.start_file(name, SimpleFileOptions::default()).unwrap();
            let data: &[u8] = if !binary {
                b"text"
            } else if mac {
                &[0xcf, 0xfa, 0xed, 0xfe, 0x0c, 0, 0, 1]
            } else {
                &pe
            };
            zip.write_all(data).unwrap();
        }
        zip.finish().unwrap()
    }
    #[test]
    fn both_layouts_extract_and_unmanaged_data_blocks_replacement() {
        for mac in [true, false] {
            let tmp = tempfile::tempdir().unwrap();
            extract(archive(mac, None), tmp.path(), mac).unwrap();
            let installed = tmp.path().join(if mac {
                "PagaLink.app"
            } else {
                "PagaLink-Windows-x64"
            });
            check_installed(&installed, mac).unwrap();
            fs::write(installed.join("personal.txt"), "keep").unwrap();
            assert_eq!(check_installed(&installed, mac), Err(EXTRA));
            assert!(extract(archive(!mac, None), tmp.path(), mac).is_err());
        }
    }
    #[test]
    fn reject_unsafe_paths_and_unexpected_files() {
        for name in [
            "../outside",
            "/tmp/foreign",
            "Resources/../PagaLink.exe",
            "x:y",
            r"a\b",
            "unlisted.dll",
        ] {
            let tmp = tempfile::tempdir().unwrap();
            assert!(extract(archive(false, Some(name)), tmp.path(), false).is_err());
            assert!(!tmp.path().join("outside").exists());
        }
    }
    #[cfg(unix)]
    #[test]
    fn installed_link_is_not_followed() {
        let tmp = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(tmp.path(), tmp.path().join("Resources")).unwrap();
        assert_eq!(check_installed(tmp.path(), false), Err(EXTRA));
    }
}
