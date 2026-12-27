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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Layout {
    Mac,
    Windows,
    Linux,
}

impl Layout {
    const fn root(self, arm: bool) -> &'static str {
        match (self, arm) {
            (Self::Mac, _) => "PagaLink.app",
            (Self::Windows, false) => "PagaLink-Windows-x64",
            (Self::Windows, true) => "PagaLink-Windows-arm64",
            (Self::Linux, false) => "PagaLink-Linux-amd64",
            (Self::Linux, true) => "PagaLink-Linux-arm64",
        }
    }
}

const HOST: Layout = if cfg!(target_os = "macos") {
    Layout::Mac
} else if cfg!(windows) {
    Layout::Windows
} else {
    Layout::Linux
};
const ARM: bool = cfg!(target_arch = "aarch64");
pub const ROOT: &str = HOST.root(ARM);
pub const EXE: &str = match HOST {
    Layout::Mac => "Contents/MacOS/PagaLink",
    Layout::Windows => "PagaLink.exe",
    Layout::Linux => "PagaLink",
};
const INVALID: &str = "安装包的目录、文件或架构不符，已停止更新。";
const LOCATION: &str = "请从可写目录中的完整 PagaLink 应用运行，或前往发布页手动更新。";
const EXTRA: &str = "应用目录中有额外文件或链接。为保留这些文件，请手动更新。";
const MAX_EXPANDED: u64 = 1024 * 1024 * 1024;

pub struct Staged {
    pub work: TempDir,
    pub target: PathBuf,
}

fn files(layout: Layout) -> HashMap<String, bool> {
    let mut files = HashMap::new();
    let (resources, bin, ext) = if layout == Layout::Mac {
        files.insert("Contents/Info.plist".into(), false);
        files.insert("Contents/_CodeSignature/CodeResources".into(), false);
        files.insert("Contents/Resources/PagaLink.icns".into(), false);
        files.insert("Contents/MacOS/PagaLinkTunnel".into(), true);
        ("Contents/Resources/", "Contents/MacOS/", "")
    } else if layout == Layout::Windows {
        ("Resources/", "", ".exe")
    } else {
        files.insert("Resources/PagaLink.png".into(), false);
        ("Resources/", "", "")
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
fn check_installed(root: &Path, layout: Layout) -> Result<()> {
    let mut expected = files(layout);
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

fn architecture(path: &Path, layout: Layout, arm: bool) -> io::Result<bool> {
    let mut f = File::open(path)?;
    if layout == Layout::Mac {
        let mut header = [0; 8];
        f.read_exact(&mut header)?;
        return Ok(header == [0xcf, 0xfa, 0xed, 0xfe, if arm { 12 } else { 7 }, 0, 0, 1]);
    }
    if layout == Layout::Linux {
        let mut header = [0; 20];
        f.read_exact(&mut header)?;
        return Ok(
            &header[..6] == b"\x7fELF\x02\x01" && header[18..20] == [if arm { 183 } else { 62 }, 0]
        );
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
    Ok(&machine
        == if arm {
            b"PE\0\0\x64\xaa"
        } else {
            b"PE\0\0\x64\x86"
        })
}

struct Extractor<'a> {
    layout: Layout,
    work: &'a Path,
    remaining: HashMap<String, bool>,
    budget: u64,
}

impl<'a> Extractor<'a> {
    fn new(work: &'a Path, layout: Layout) -> Self {
        let root = layout.root(ARM);
        Self {
            layout,
            work,
            remaining: files(layout)
                .into_iter()
                .map(|(name, exe)| (format!("{root}/{name}"), exe))
                .collect(),
            budget: MAX_EXPANDED,
        }
    }

    fn write(&mut self, name: &str, size: u64, source: impl Read) -> Result<()> {
        let binary = self.remaining.remove(name).ok_or(INVALID)?;
        if size == 0 || size > self.budget {
            return Err(INVALID);
        }
        self.budget -= size;
        let dest = self.work.join(name);
        fs::create_dir_all(dest.parent().ok_or(INVALID)?).map_err(|_| LOCATION)?;
        let mut out = File::create_new(&dest).map_err(|_| LOCATION)?;
        if io::copy(&mut source.take(size + 1), &mut out).map_err(|_| INVALID)? != size {
            return Err(INVALID);
        }
        if binary && !architecture(&dest, self.layout, ARM).map_err(|_| INVALID)? {
            return Err(INVALID);
        }
        #[cfg(unix)]
        if binary {
            use std::os::unix::fs::PermissionsExt;
            out.set_permissions(fs::Permissions::from_mode(0o755))
                .map_err(|_| LOCATION)?;
        }
        Ok(())
    }

    fn finish(self) -> Result<()> {
        self.remaining.is_empty().then_some(()).ok_or(INVALID)
    }
}

#[cfg(any(windows, test))]
fn extract_zip(file: File, work: &Path) -> Result<()> {
    let mut output = Extractor::new(work, Layout::Windows);
    let mut zip = zip::ZipArchive::new(file).map_err(|_| INVALID)?;
    if zip.len() != output.remaining.len()
        || zip.offset() != 0
        || zip.has_duplicate_names()
        || zip.has_overlapping_entries().map_err(|_| INVALID)?
    {
        return Err(INVALID);
    }
    for i in 0..zip.len() {
        let entry = zip.by_index(i).map_err(|_| INVALID)?;
        let name = std::str::from_utf8(entry.name_raw())
            .map_err(|_| INVALID)?
            .to_owned();
        if entry.encrypted()
            || !entry.is_file()
            || !matches!(entry.unix_mode(), Some(mode) if mode & 0o170000 == 0o100000)
        {
            return Err(INVALID);
        }
        output.write(&name, entry.size(), entry)?;
    }
    output.finish()
}

#[cfg(any(target_os = "linux", test))]
fn extract_tar(file: File, work: &Path) -> Result<()> {
    use flate2::bufread::GzDecoder;
    let mut output = Extractor::new(work, Layout::Linux);
    let gzip = GzDecoder::new(io::BufReader::new(file));
    let mut tar = tar::Archive::new(gzip);
    for entry in tar.entries().map_err(|_| INVALID)?.raw(true) {
        let entry = entry.map_err(|_| INVALID)?;
        let header = entry.header();
        if header.as_ustar().is_none()
            || header.entry_type().as_byte() != b'0'
            || header.link_name_bytes().is_some()
        {
            return Err(INVALID);
        }
        let path = header.path_bytes().into_owned();
        output.write(
            std::str::from_utf8(&path).map_err(|_| INVALID)?,
            entry.size(),
            entry,
        )?;
    }
    // Read through the gzip CRC, allowing only the zero padding of one tar record.
    let mut gzip = tar.into_inner();
    let mut padding = Vec::new();
    gzip.by_ref()
        .take(10241)
        .read_to_end(&mut padding)
        .map_err(|_| INVALID)?;
    if !(512..=10240).contains(&padding.len())
        || !padding.len().is_multiple_of(512)
        || padding.iter().any(|&byte| byte != 0)
        || gzip.into_inner().read(&mut [0; 1]).map_err(|_| INVALID)? != 0
    {
        return Err(INVALID);
    }
    output.finish()
}

#[cfg(any(target_os = "macos", test))]
fn copy_bundle(volume: &Path, work: &Path) -> Result<()> {
    let layout = Layout::Mac;
    let root = volume.join(layout.root(ARM));
    check_installed(&root, layout)?;
    let mut output = Extractor::new(work, layout);
    // Only the app tree is copied. Ignore the volume's Applications shortcut.
    for name in files(layout).keys() {
        let path = root.join(name);
        let file = File::open(&path).map_err(|_| INVALID)?;
        output.write(
            &format!("PagaLink.app/{name}"),
            file.metadata().map_err(|_| INVALID)?.len(),
            file,
        )?;
    }
    output.finish()
}

#[cfg(target_os = "macos")]
fn extract_image(mut file: File, work: &Path) -> Result<()> {
    use std::process::{Command, Stdio};
    let temp = tempfile::tempdir().map_err(|_| LOCATION)?;
    let image = temp.path().join("update.dmg");
    let mount = temp.path().join("volume");
    fs::create_dir(&mount).map_err(|_| LOCATION)?;
    io::copy(
        &mut file,
        &mut File::create_new(&image).map_err(|_| LOCATION)?,
    )
    .map_err(|_| LOCATION)?;
    let mut attach = Command::new("/usr/bin/hdiutil");
    attach
        .args([
            "attach",
            "-quiet",
            "-readonly",
            "-nobrowse",
            "-noautoopen",
            "-mountpoint",
        ])
        .arg(&mount)
        .arg(&image)
        .stdin(Stdio::null());
    if !attach.status().is_ok_and(|s| s.success()) {
        return Err(INVALID);
    }
    let result = copy_bundle(&mount, work);
    for _ in 0..5 {
        if Command::new("/usr/bin/hdiutil")
            .args(["detach", "-quiet"])
            .arg(&mount)
            .status()
            .is_ok_and(|s| s.success())
        {
            return result;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    // Do not recursively clean a directory still holding a mounted filesystem.
    let _ = temp.keep();
    Err("未能卸载更新映像，请在访达中推出 PagaLink 后重试。")
}

pub fn stage(mut file: File, target: PathBuf) -> Result<Staged> {
    check_installed(&target, HOST)?;
    file.rewind().map_err(|_| INVALID)?;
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
    #[cfg(target_os = "macos")]
    extract_image(file, work.path())?;
    #[cfg(windows)]
    extract_zip(file, work.path())?;
    #[cfg(target_os = "linux")]
    extract_tar(file, work.path())?;
    Ok(Staged { work, target })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::{ZipWriter, write::SimpleFileOptions};
    fn binary(layout: Layout, arm: bool) -> Vec<u8> {
        let mut data = vec![0; 70];
        match layout {
            Layout::Windows => {
                data[..2].copy_from_slice(b"MZ");
                data[60] = 64;
                data[64..].copy_from_slice(if arm {
                    b"PE\0\0\x64\xaa"
                } else {
                    b"PE\0\0\x64\x86"
                });
            }
            Layout::Linux => {
                data[..6].copy_from_slice(b"\x7fELF\x02\x01");
                data[18] = if arm { 183 } else { 62 };
            }
            Layout::Mac => data[..8].copy_from_slice(&[
                0xcf,
                0xfa,
                0xed,
                0xfe,
                if arm { 12 } else { 7 },
                0,
                0,
                1,
            ]),
        }
        data
    }
    fn archive(bad: Option<&str>) -> File {
        let mut zip = ZipWriter::new(tempfile::tempfile().unwrap());
        let prefix = Layout::Windows.root(ARM);
        let pe = binary(Layout::Windows, ARM);
        for (i, (path, exe)) in files(Layout::Windows).into_iter().enumerate() {
            let name = format!(
                "{prefix}/{}",
                if i == 0 { bad.unwrap_or(&path) } else { &path }
            );
            zip.start_file(name, SimpleFileOptions::default()).unwrap();
            let data: &[u8] = if exe { &pe } else { b"text" };
            zip.write_all(data).unwrap();
        }
        zip.finish().unwrap()
    }
    fn tarball(bad: Option<tar::EntryType>, arm: bool) -> File {
        let gzip = flate2::write::GzEncoder::new(
            tempfile::tempfile().unwrap(),
            flate2::Compression::fast(),
        );
        let mut tar = tar::Builder::new(gzip);
        for (path, exe) in files(Layout::Linux) {
            let mut header = tar::Header::new_ustar();
            header.set_entry_type(bad.unwrap_or(tar::EntryType::Regular));
            let data = if exe {
                binary(Layout::Linux, arm)
            } else {
                vec![1]
            };
            header.set_size(data.len() as u64);
            header.set_mode(if exe { 0o755 } else { 0o644 });
            tar.append_data(
                &mut header,
                format!("{}/{path}", Layout::Linux.root(ARM)),
                &data[..],
            )
            .unwrap();
        }
        let mut file = tar.into_inner().unwrap().finish().unwrap();
        file.rewind().unwrap();
        file
    }
    #[test]
    fn each_layout_and_cpu_rejects_foreign_executables() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("exe");
        for layout in [Layout::Windows, Layout::Mac, Layout::Linux] {
            for arm in [true, false] {
                fs::write(&path, binary(layout, arm)).unwrap();
                for other in [Layout::Windows, Layout::Mac, Layout::Linux] {
                    for cpu in [true, false] {
                        assert_eq!(
                            architecture(&path, other, cpu).unwrap(),
                            layout == other && arm == cpu
                        );
                    }
                }
            }
        }
    }
    #[test]
    fn all_layouts_extract_and_unmanaged_data_blocks_replacement() {
        for layout in [Layout::Windows, Layout::Mac, Layout::Linux] {
            let tmp = tempfile::tempdir().unwrap();
            match layout {
                Layout::Mac => {
                    let image = tempfile::tempdir().unwrap();
                    for (name, exe) in files(layout) {
                        let path = image.path().join("PagaLink.app").join(name);
                        fs::create_dir_all(path.parent().unwrap()).unwrap();
                        fs::write(path, if exe { binary(layout, ARM) } else { vec![1] }).unwrap();
                    }
                    copy_bundle(image.path(), tmp.path()).unwrap();
                }
                Layout::Windows => extract_zip(archive(None), tmp.path()).unwrap(),
                Layout::Linux => extract_tar(tarball(None, ARM), tmp.path()).unwrap(),
            }
            let installed = tmp.path().join(layout.root(ARM));
            check_installed(&installed, layout).unwrap();
            fs::write(installed.join("personal.txt"), "keep").unwrap();
            assert_eq!(check_installed(&installed, layout), Err(EXTRA));
        }
    }
    #[test]
    fn tar_rejects_links_foreign_arch_and_trailing_data() {
        for entry in [
            tar::EntryType::Symlink,
            tar::EntryType::Link,
            tar::EntryType::Fifo,
        ] {
            let tmp = tempfile::tempdir().unwrap();
            assert!(extract_tar(tarball(Some(entry), ARM), tmp.path()).is_err());
        }
        let tmp = tempfile::tempdir().unwrap();
        assert!(extract_tar(tarball(None, !ARM), tmp.path()).is_err());
        let tmp = tempfile::tempdir().unwrap();
        let mut file = tarball(None, ARM);
        file.seek(io::SeekFrom::End(0)).unwrap();
        file.write_all(b"not part of the package").unwrap();
        file.rewind().unwrap();
        assert!(extract_tar(file, tmp.path()).is_err());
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
            assert!(extract_zip(archive(Some(name)), tmp.path()).is_err());
            assert!(!tmp.path().join("outside").exists());
        }
    }
    #[cfg(unix)]
    #[test]
    fn installed_link_is_not_followed() {
        let tmp = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(tmp.path(), tmp.path().join("Resources")).unwrap();
        assert_eq!(check_installed(tmp.path(), Layout::Windows), Err(EXTRA));
    }
}
