//! Executables and core files have fixed names. Admit bounded, inert resources
//! during staging only. Each desktop checks its own exact inventory before handoff.
use super::Result;
use pagalink_contracts::Protocol;
use std::{
    collections::{HashMap, HashSet},
    fs::{self, File},
    io::{self, Read, Seek},
    path::{Path, PathBuf},
};
use tempfile::TempDir;
#[path = "composition.rs"]
mod composition;
#[path = "incremental.rs"]
pub mod incremental;
pub use composition::{Plugin, Scope};
pub use incremental::Archive;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Layout {
    Mac,
    Windows,
    Linux,
}

impl Layout {
    fn resources(self) -> &'static str {
        if self == Self::Mac {
            "Contents/Resources/"
        } else {
            "Resources/"
        }
    }

    const fn root(self, arm: bool) -> &'static str {
        match (self, arm) {
            (Self::Mac, _) => "PagaLink.app",
            (Self::Windows, false) => "PagaLink-Windows-x64",
            (Self::Windows, true) => "PagaLink-Windows-arm64",
            (Self::Linux, false) => "PagaLink-Linux-amd64",
            (Self::Linux, true) => "PagaLink-Linux-arm64",
        }
    }

    const fn exe(self) -> &'static str {
        match self {
            Self::Mac => "Contents/MacOS/PagaLink",
            Self::Windows => "PagaLink.exe",
            Self::Linux => "PagaLink",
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
// Only the archive layout is fixed on Windows.
pub const ROOT: &str = HOST.root(ARM);
pub const EXE: &str = HOST.exe();
const INVALID: &str = "安装包的目录、文件或架构不符，已停止更新。";
const PATH: &str = "无法定位应用目录，请从完整解压的应用文件夹启动。";
const UNSAFE_NAME: &str = "安装目录名无效，请使用普通文件夹，名称不能以空格或句点结尾。";
const READ: &str = "无法读取应用目录或文件，请检查读取权限后重试。";
const EXTRA: &str = "应用目录中有额外文件或目录，请将个人文件移出后重试。";
const LINK: &str = "应用目录或其中的文件是链接或特殊文件，请在普通目录中重新解压。";
const MISSING_PLUGIN: &str = "应用缺少 VPN 插件，请检查安全软件隔离记录或重新解压完整安装包。";
const MISSING_SERVICE: &str = "应用缺少虚拟网卡组件，请重新解压完整安装包。";
const MISSING_RESOURCE: &str = "应用缺少资源文件，请重新解压完整安装包。";
const NO_SPACE: &str = "磁盘空间不足，无法保存更新，请清理空间后重试。";
pub(super) const NO_WRITE: &str = "没有权限在应用的上级目录写入更新，请将整个应用移至可写目录。";
const STAGING: &str = "无法在应用旁创建或写入更新文件，请检查磁盘和目录权限。";
const MAX_EXPANDED: u64 = 1024 * 1024 * 1024;
const MAX_ADDITIONAL_FILES: usize = 512;
const MAX_RESOURCE_DEPTH: usize = 10;
const MAX_RESOURCE_SIZE: u64 = 64 * 1024 * 1024;
const RESOURCE_LIST: &str = include_str!("../../../../packaging/resources.txt");
const NETWORK_PROOF: &str = "Resources/packaging/assets/network-release.json";

pub struct Staged {
    pub work: TempDir,
    pub target: PathBuf,
    pub scope: Scope,
}

fn files(layout: Layout) -> HashMap<String, bool> {
    let mut files = HashMap::new();
    let (bin, ext) = if layout == Layout::Mac {
        files.insert("Contents/Info.plist".into(), false);
        files.insert("Contents/_CodeSignature/CodeResources".into(), false);
        files.insert("Contents/Resources/PagaLink.icns".into(), false);
        files.insert("Contents/MacOS/PagaLinkTunnel".into(), true);
        ("Contents/MacOS/", "")
    } else if layout == Layout::Windows {
        files.insert("pagalink-network-service.exe".into(), true);
        ("", ".exe")
    } else {
        files.insert("pagalink-network-service".into(), true);
        files.insert("Resources/pagalink-network.service".into(), false);
        files.insert("Resources/app.pagalink.network.policy".into(), false);
        files.insert("Resources/PagaLink.png".into(), false);
        ("", "")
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
        files.insert(format!("{}{name}", layout.resources()), false);
    }
    files
}

// The path has to be safe on every supported filesystem, including Windows
// device names, alternate streams, trailing dots and short-name aliases.
fn resource_path(layout: Layout, path: &str, directory: bool) -> bool {
    let Some(relative) = path.strip_prefix(layout.resources()) else {
        return false;
    };
    if relative.len() > 200 || relative.split('/').count() > MAX_RESOURCE_DEPTH {
        return false;
    }
    for part in relative.split('/') {
        if part.is_empty()
            || part.starts_with('.')
            || part.ends_with('.')
            || !part
                .chars()
                .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return false;
        }
        let stem = part.split('.').next().unwrap().to_ascii_uppercase();
        let device_number = stem
            .strip_prefix("COM")
            .or_else(|| stem.strip_prefix("LPT"));
        if matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            || device_number
                .is_some_and(|n| n.chars().count() == 1 && n.chars().all(char::is_numeric))
        {
            return false;
        }
    }
    if directory && relative == "packaging" {
        return true;
    }
    if !["docs", "third_party", "packaging/assets"]
        .iter()
        .any(|base| {
            (directory && relative == *base)
                || relative
                    .strip_prefix(base)
                    .is_some_and(|s| s.starts_with('/'))
        })
    {
        return false;
    }
    if directory {
        return true;
    }
    let file = relative.rsplit('/').next().unwrap();
    if let Some((_, ext)) = file.rsplit_once('.') {
        const EXTENSIONS: &[&str] = &[
            "txt", "md", "json", "csv", "tsv", "png", "jpg", "jpeg", "webp", "gif", "ico", "icns",
            "ttf", "otf",
        ];
        EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str())
    } else {
        matches!(file, "LICENSE" | "NOTICE" | "COPYING" | "COPYRIGHT")
            || file.starts_with("LICENSE-")
    }
}

fn valid_windows_name(name: &str) -> bool {
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end()
        .to_ascii_uppercase();
    let device = stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"));
    !name.is_empty()
        && !name.ends_with(['.', ' '])
        && !name.chars().any(|c| c < ' ' || r#"\/:*?"<>|"#.contains(c))
        && !matches!(
            stem.as_str(),
            "CON" | "NUL" | "PRN" | "AUX" | "CONIN$" | "CONOUT$"
        )
        && !device.is_some_and(|n| n.chars().count() == 1 && n.chars().all(char::is_numeric))
}

fn installed_root(exe: &Path, layout: Layout) -> Result<&Path> {
    let root = exe
        .ancestors()
        .nth(Path::new(layout.exe()).components().count())
        .ok_or(PATH)?;
    if !root.parent().is_some_and(Path::is_absolute)
        || root
            .components()
            .any(|c| c == std::path::Component::ParentDir)
    {
        return Err(PATH);
    }
    if root.join(layout.exe()) != exe {
        return Err(if layout == Layout::Windows {
            "主程序名称不符，请恢复为 PagaLink.exe 后重试。"
        } else {
            "主程序名称或位置不符，请恢复安装包原有的目录结构。"
        });
    }
    let name = root.file_name().ok_or(PATH)?;
    if layout == Layout::Windows {
        if !name.to_str().is_some_and(valid_windows_name) {
            return Err(UNSAFE_NAME);
        }
    } else if name != layout.root(ARM) {
        return Err("应用目录名称不符，请恢复安装包中的原始目录名。");
    }
    Ok(root)
}

pub fn current() -> Result<PathBuf> {
    let exe = std::env::current_exe().map_err(|_| PATH)?;
    installed_root(&exe, HOST).map(Path::to_owned)
}

pub(super) fn temp_error(error: io::Error) -> &'static str {
    match error.kind() {
        io::ErrorKind::StorageFull => NO_SPACE,
        io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem => {
            "系统临时目录不可写，请检查临时目录权限。"
        }
        _ => "无法读写系统临时文件，请检查临时目录和磁盘状态。",
    }
}

fn stage_error(error: io::Error) -> &'static str {
    match error.kind() {
        io::ErrorKind::StorageFull => NO_SPACE,
        io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem => NO_WRITE,
        io::ErrorKind::NotFound => "应用的上级目录不存在，请重新打开应用。",
        _ => STAGING,
    }
}

fn regular(path: &Path) -> Result<fs::Metadata> {
    let info = fs::symlink_metadata(path).map_err(|_| READ)?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if info.file_attributes() & 0x400 != 0 {
            return Err(LINK);
        } // reparse point
    }
    if !info.is_file() && !info.is_dir() {
        return Err(LINK);
    }
    Ok(info)
}

// A data extension alone must not allow renamed native executables or scripts.
fn check_data(path: &Path) -> Result<()> {
    let mut magic = [0; 4];
    let mut file = File::open(path).map_err(|_| INVALID)?;
    let n = file.metadata().map_err(|_| INVALID)?.len().min(4) as usize;
    file.read_exact(&mut magic[..n]).map_err(|_| INVALID)?;
    if matches!(&magic[..2], b"MZ" | b"#!")
        || matches!(
            u32::from_be_bytes(magic),
            0x7f454c46
                | 0xfeedface
                | 0xfeedfacf
                | 0xcefaedfe
                | 0xcffaedfe
                | 0xcafebabe
                | 0xbebafeca
                | 0xcafebabf
                | 0xbfbafeca
        )
    {
        return Err(INVALID);
    }
    Ok(())
}

// Called by the candidate's --check-update as well as the running updater.
pub fn check_current_layout() -> Result<()> {
    check_installed(&current()?, HOST)
}

// Never delete user files together with the application's old portable directory.
fn check_installed(root: &Path, layout: Layout) -> Result<()> {
    check_declared(root, layout, RESOURCE_LIST)
}

fn check_declared(root: &Path, layout: Layout, list: &str) -> Result<()> {
    let mut expected = files(layout);
    // Generated only for official portable releases. A missing proof disables
    // component installation, but must not prevent updating an older desktop.
    if layout != Layout::Mac && root.join(NETWORK_PROOF).try_exists().map_err(|_| READ)? {
        let path = root.join(NETWORK_PROOF);
        let meta = regular(&path)?;
        if !meta.is_file() || !(1..=128 * 1024).contains(&meta.len()) {
            return Err(INVALID);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.mode() & 0o111 != 0 || meta.nlink() != 1 {
                return Err(INVALID);
            }
        }
        check_data(&path)?;
        expected.insert(NETWORK_PROOF.to_owned(), false);
    }
    let mut keys: HashSet<_> = expected.keys().map(|name| name.to_lowercase()).collect();
    for (i, item) in list
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
        .enumerate()
    {
        let key = format!("{}{item}", layout.resources());
        if i >= MAX_ADDITIONAL_FILES
            || !resource_path(layout, &key, false)
            || !keys.insert(key.to_lowercase())
        {
            return Err(INVALID);
        }
        expected.insert(key, false);
    }
    check_tree(root, layout, expected, false).map(|_| ())
}

fn check_tree(
    root: &Path,
    layout: Layout,
    mut expected: HashMap<String, bool>,
    incoming: bool,
) -> Result<Vec<String>> {
    let mut names = Vec::new();
    let mut extra_dirs = 0;
    let mut extra_files = 0;
    let mut pending = vec![root.to_path_buf()];
    if !regular(root)?.is_dir() {
        return Err(PATH);
    }
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(dir).map_err(|_| READ)? {
            let path = entry.map_err(|_| READ)?.path();
            let relative = path.strip_prefix(root).map_err(|_| EXTRA)?;
            let key = relative
                .to_str()
                .ok_or(EXTRA)?
                .replace(std::path::MAIN_SEPARATOR, "/");
            let meta = regular(&path)?;
            if meta.is_dir() {
                let prefix = format!("{key}/");
                if !expected.keys().any(|f| f.starts_with(&prefix)) {
                    extra_dirs += 1;
                    if !incoming
                        || extra_dirs > MAX_ADDITIONAL_FILES * MAX_RESOURCE_DEPTH
                        || !resource_path(layout, &key, true)
                    {
                        return Err(EXTRA);
                    }
                }
                pending.push(path);
            } else {
                if expected.remove(&key).is_none() {
                    extra_files += 1;
                    if !incoming
                        || extra_files > MAX_ADDITIONAL_FILES
                        || !resource_path(layout, &key, false)
                    {
                        return Err(EXTRA);
                    }
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::MetadataExt;
                        if meta.mode() & 0o111 != 0 || meta.nlink() != 1 {
                            return Err(INVALID);
                        }
                    }
                }
                if incoming {
                    names.push(key);
                }
            }
        }
    }
    if !expected.is_empty() {
        return Err(if incoming {
            INVALID
        } else if expected.contains_key(layout.exe()) {
            "安装目录缺少主程序，请重新解压完整安装包。"
        } else if expected.keys().any(|key| key.contains("pagalink-session-")) {
            MISSING_PLUGIN
        } else if expected.keys().any(|key| {
            key.starts_with("pagalink-network-service") || key == "Contents/MacOS/PagaLinkTunnel"
        }) {
            MISSING_SERVICE
        } else {
            MISSING_RESOURCE
        });
    }
    Ok(names)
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
    seen: HashSet<String>,
    extra: usize,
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
            seen: HashSet::new(),
            extra: 0,
            budget: MAX_EXPANDED,
        }
    }

    fn write(&mut self, name: &str, size: u64, executable: bool, source: impl Read) -> Result<()> {
        if size == 0 || size > self.budget {
            return Err(INVALID);
        }
        let known = self.remaining.remove(name);
        if known.is_none() {
            let (root, relative) = name.split_once('/').ok_or(INVALID)?;
            self.extra += 1;
            if root != self.layout.root(ARM)
                || self.extra > MAX_ADDITIONAL_FILES
                || size > MAX_RESOURCE_SIZE
                || executable
                || !resource_path(self.layout, relative, false)
            {
                return Err(INVALID);
            }
        }
        if !self.seen.insert(name.to_lowercase()) {
            return Err(INVALID);
        }
        let binary = known.unwrap_or(false);
        self.budget -= size;
        let dest = self.work.join(name);
        fs::create_dir_all(dest.parent().ok_or(INVALID)?).map_err(stage_error)?;
        let mut out = File::create_new(&dest).map_err(stage_error)?;
        if io::copy(&mut source.take(size + 1), &mut out).map_err(|error| match error.kind() {
            io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof => INVALID,
            _ => stage_error(error),
        })? != size
        {
            return Err(INVALID);
        }
        if binary && !architecture(&dest, self.layout, ARM).map_err(|_| INVALID)? {
            return Err(INVALID);
        }
        if known.is_none() {
            check_data(&dest)?;
        }
        #[cfg(unix)]
        if binary {
            use std::os::unix::fs::PermissionsExt;
            out.set_permissions(fs::Permissions::from_mode(0o755))
                .map_err(stage_error)?;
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
    if !(output.remaining.len()..=output.remaining.len() + MAX_ADDITIONAL_FILES)
        .contains(&zip.len())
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
        let mode = entry.unix_mode().ok_or(INVALID)?;
        if entry.encrypted() || !entry.is_file() || mode & 0o170000 != 0o100000 {
            return Err(INVALID);
        }
        output.write(&name, entry.size(), mode & 0o111 != 0, entry)?;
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
            header.mode().map_err(|_| INVALID)? & 0o111 != 0,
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
    let names = check_tree(&root, layout, files(layout), true)?;
    let mut output = Extractor::new(work, layout);
    // Only the app tree is copied. Ignore the volume's Applications shortcut.
    for name in names {
        let path = root.join(&name);
        let file = File::open(&path).map_err(|_| INVALID)?;
        output.write(
            &format!("PagaLink.app/{name}"),
            file.metadata().map_err(|_| INVALID)?.len(),
            false,
            file,
        )?;
    }
    output.finish()
}

#[cfg(target_os = "macos")]
fn extract_image(mut file: File, work: &Path) -> Result<()> {
    use std::process::{Command, Stdio};
    let temp = tempfile::tempdir().map_err(temp_error)?;
    let image = temp.path().join("update.dmg");
    let mount = temp.path().join("volume");
    fs::create_dir(&mount).map_err(temp_error)?;
    io::copy(
        &mut file,
        &mut File::create_new(&image).map_err(temp_error)?,
    )
    .map_err(temp_error)?;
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

fn workspace(target: &Path) -> Result<TempDir> {
    let work = tempfile::Builder::new()
        .prefix(".pagalink-update-")
        .suffix(".noindex")
        .tempdir_in(target.parent().ok_or(PATH)?)
        .map_err(stage_error)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(work.path(), fs::Permissions::from_mode(0o700)).map_err(stage_error)?;
    }
    Ok(work)
}

// Fail before requesting any bytes. Recheck at install as the directory can change.
pub fn download_target() -> Result<PathBuf> {
    let target = current()?;
    check_installed(&target, HOST)?;
    workspace(&target)?.close().map_err(stage_error)?;
    Ok(target)
}

pub fn stage(archive: Archive, target: PathBuf) -> Result<Staged> {
    check_installed(&target, HOST)?;
    let mut file = archive.file;
    file.rewind().map_err(temp_error)?;
    let work = workspace(&target)?;
    let scope = archive.scope;
    let candidate = work.path().join(ROOT);
    if let Some(entries) = archive.files {
        let mut output = Extractor::new(work.path(), HOST);
        for entry in entries.iter() {
            if scope.retains(&entry.path) {
                return Err(INVALID);
            }
            output.write(
                &format!("{ROOT}/{}", entry.path),
                entry.size,
                false,
                (&mut file).take(entry.size),
            )?;
        }
        if scope != Scope::Bundle {
            let names = check_tree(&target, HOST, files(HOST), true)?;
            for name in names.into_iter().filter(|name| scope.retains(name)) {
                let path = target.join(&name);
                output.write(
                    &format!("{ROOT}/{name}"),
                    regular(&path)?.len(),
                    false,
                    File::open(path).map_err(|_| READ)?,
                )?;
            }
        }
        output.finish()?;
    } else {
        if matches!(scope, Scope::Plugin(_)) {
            return Err(INVALID);
        }
        #[cfg(target_os = "macos")]
        extract_image(file, work.path())?;
        #[cfg(windows)]
        extract_zip(file, work.path())?;
        #[cfg(target_os = "linux")]
        extract_tar(file, work.path())?;
        if scope == Scope::Desktop {
            // A fallback archive is only a transport fallback. Never override a
            // user's explicit request to keep the installed production plugins.
            #[cfg(target_os = "macos")]
            composition::verify_adhoc(&candidate)?;
            let mut retained = Extractor::new(work.path(), HOST);
            retained.remaining.retain(|name, _| {
                name.split_once('/')
                    .is_some_and(|(_, rel)| scope.retains(rel))
            });
            for name in retained.remaining.keys().cloned().collect::<Vec<_>>() {
                let rel = name.split_once('/').ok_or(INVALID)?.1;
                let path = target.join(rel);
                fs::remove_file(candidate.join(rel)).map_err(stage_error)?;
                retained.write(
                    &name,
                    regular(&path)?.len(),
                    false,
                    File::open(path).map_err(|_| READ)?,
                )?;
            }
            retained.finish()?;
        }
    }
    if scope != Scope::Bundle {
        composition::merge_notices(&target, &candidate, &scope)?;
        #[cfg(target_os = "macos")]
        composition::seal(&target, &candidate)?;
    }
    Ok(Staged {
        work,
        target,
        scope,
    })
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
    #[test]
    fn incremental_reuses_local_files_and_validates_the_changed_stream() {
        use flate2::{Compression, write::GzEncoder};
        use incremental::Plan;
        use serde_json::json;
        use sha2::{Digest, Sha256};
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join(ROOT);
        let mut entries = Vec::new();
        let mut blob = Vec::new();
        let mut requested = 0..0;
        let mut new_desktop = vec![];
        for (name, exe) in files(HOST) {
            let path = root.join(&name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            let mut data = if exe {
                binary(HOST, ARM)
            } else {
                b"text".to_vec()
            };
            fs::write(&path, &data).unwrap();
            let start = blob.len();
            if name == EXE {
                data.push(1);
                new_desktop = data.clone();
            }
            let mut gzip = GzEncoder::new(&mut blob, Compression::fast());
            gzip.write_all(&data).unwrap();
            gzip.finish().unwrap();
            if name == EXE {
                requested = start as u64..blob.len() as u64;
            }
            entries.push(
                json!({"path":name,"size":data.len(),"sha256":format!("{:x}",Sha256::digest(&data)),
                               "offset":start,"length":blob.len()-start}),
            );
        }
        let index = json!({"format":1,"archive":"app","archive_sha256":"full","parts_sha256":"blob","files":entries});
        let plan = |index: &serde_json::Value| {
            Plan::new(
                &root,
                &serde_json::to_vec(index).unwrap(),
                "app",
                "full",
                "blob",
                blob.len() as u64,
            )
        };
        let valid = plan(&index).unwrap();
        assert_eq!(valid.ranges.len(), 1);
        assert_eq!(valid.ranges[0].range, requested);
        let changed = &blob[requested.start as usize..requested.end as usize];
        let part = |bytes: &[u8]| {
            let mut file = tempfile::tempfile().unwrap();
            file.write_all(bytes).unwrap();
            file
        };
        assert!(
            plan(&index)
                .unwrap()
                .assemble(part(&changed[..changed.len() - 1]), 1)
                .is_err()
        );
        let mut corrupt = changed.to_vec();
        corrupt[0] ^= 1;
        assert!(plan(&index).unwrap().assemble(part(&corrupt), 1).is_err());
        for (key, value) in [
            ("path", json!("../escape")),
            ("length", json!(0)),
            ("offset", json!(u64::MAX)),
            ("size", json!(MAX_EXPANDED)),
        ] {
            let mut bad = index.clone();
            bad["files"][0][key] = value;
            assert!(plan(&bad).is_err());
        }
        let archive = valid.assemble(part(changed), changed.len() as u64).unwrap();
        let staged = stage(archive, root.clone()).unwrap();
        assert_eq!(
            fs::read(staged.work.path().join(ROOT).join(EXE)).unwrap(),
            new_desktop
        );
        assert_eq!(fs::read(root.join(EXE)).unwrap(), binary(HOST, ARM));
        fs::write(root.join(EXE), new_desktop).unwrap();
        assert!(plan(&index).unwrap().ranges.is_empty());
    }
    fn archive(bad: Option<&str>) -> File {
        archive_with(bad, &[])
    }
    fn archive_with(bad: Option<&str>, extra: &[(&str, u32)]) -> File {
        let mut zip = ZipWriter::new(tempfile::tempfile().unwrap());
        // Match scripts/archives.py on every host. DOS entries lose Unix execute bits on read.
        let options = SimpleFileOptions::default().system(zip::System::Unix);
        let prefix = Layout::Windows.root(ARM);
        let pe = binary(Layout::Windows, ARM);
        for (i, (path, exe)) in files(Layout::Windows).into_iter().enumerate() {
            let name = format!(
                "{prefix}/{}",
                if i == 0 { bad.unwrap_or(&path) } else { &path }
            );
            zip.start_file(name, options).unwrap();
            let data: &[u8] = if exe { &pe } else { b"text" };
            zip.write_all(data).unwrap();
        }
        for (name, mode) in extra {
            zip.start_file(format!("{prefix}/{name}"), options.unix_permissions(*mode))
                .unwrap();
            zip.write_all(b"additional data").unwrap();
        }
        zip.finish().unwrap()
    }
    fn tarball(bad: Option<tar::EntryType>, arm: bool) -> File {
        tarball_with(bad, arm, None)
    }
    fn tarball_with(bad: Option<tar::EntryType>, arm: bool, extra: Option<(&str, u32)>) -> File {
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
        if let Some((path, mode)) = extra {
            let mut header = tar::Header::new_ustar();
            header.set_size(15);
            header.set_mode(mode);
            tar.append_data(
                &mut header,
                format!("{}/{path}", Layout::Linux.root(ARM)),
                &b"additional data"[..],
            )
            .unwrap();
        }
        let mut file = tar.into_inner().unwrap().finish().unwrap();
        file.rewind().unwrap();
        file
    }
    #[test]
    fn windows_uses_the_actual_install_folder_but_requires_the_original_exe() {
        let tmp = tempfile::tempdir().unwrap();
        let layout = Layout::Windows;
        for name in [
            "PagaLink",
            "工作 VPN [自用] & Bob's",
            layout.root(false),
            layout.root(true),
        ] {
            let target = tmp.path().join(name);
            let exe = target.join("PagaLink.exe");
            assert_eq!(installed_root(&exe, layout), Ok(target.as_path()));
            assert!(installed_root(&target.join("other.exe"), layout).is_err());
        }
        for name in [
            "",
            ".",
            "..",
            "../other",
            r"..\other",
            r"C:\other",
            "A:B",
            "NUL.txt",
            "LPT1",
            "a.",
            "a ",
        ] {
            assert!(!valid_windows_name(name), "{name:?}");
        }
        assert!(installed_root(Path::new("relative/PagaLink.exe"), layout).is_err());
        for layout in [Layout::Mac, Layout::Linux] {
            let target = tmp.path().join("renamed");
            assert!(installed_root(&target.join(layout.exe()), layout).is_err());
        }
    }

    #[test]
    fn renamed_windows_folder_still_requires_every_component_and_a_writable_parent() {
        let tmp = tempfile::tempdir().unwrap();
        let layout = Layout::Windows;
        extract_zip(archive(None), tmp.path()).unwrap();
        let installed = tmp.path().join("VPN [办公]");
        fs::rename(tmp.path().join(layout.root(ARM)), &installed).unwrap();
        check_installed(&installed, layout).unwrap();
        let work = workspace(&installed).unwrap();
        assert_eq!(work.path().parent(), installed.parent());
        work.close().unwrap();
        for (file, message) in [
            ("pagalink-session-atrust.exe", MISSING_PLUGIN),
            ("pagalink-network-service.exe", MISSING_SERVICE),
            ("Resources/licenses.zip", MISSING_RESOURCE),
        ] {
            let path = installed.join(file);
            let data = fs::read(&path).unwrap();
            fs::remove_file(&path).unwrap();
            assert_eq!(check_installed(&installed, layout), Err(message));
            fs::write(&path, data).unwrap();
        }
        fs::write(installed.join("personal.txt"), "keep").unwrap();
        assert_eq!(check_installed(&installed, layout), Err(EXTRA));
        assert_eq!(
            stage_error(io::ErrorKind::PermissionDenied.into()),
            NO_WRITE
        );
        assert_eq!(stage_error(io::ErrorKind::StorageFull.into()), NO_SPACE);
        assert_ne!(temp_error(io::ErrorKind::PermissionDenied.into()), NO_WRITE);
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
            check_declared(&installed, layout, "").unwrap();
            fs::write(installed.join("personal.txt"), "keep").unwrap();
            assert_eq!(check_declared(&installed, layout, ""), Err(EXTRA));
        }
    }
    #[test]
    fn portable_updates_preserve_the_generated_network_proof_as_data_only() {
        for layout in [Layout::Windows, Layout::Linux] {
            let tmp = tempfile::tempdir().unwrap();
            let extra = (NETWORK_PROOF, 0o644);
            if layout == Layout::Windows {
                extract_zip(archive_with(None, &[extra]), tmp.path()).unwrap();
            } else {
                extract_tar(tarball_with(None, ARM, Some(extra)), tmp.path()).unwrap();
            }
            let root = tmp.path().join(layout.root(ARM));
            let proof = root.join(NETWORK_PROOF);
            assert_eq!(fs::read(&proof).unwrap(), b"additional data");
            check_declared(&root, layout, "").unwrap();
            for bad in [b"MZBad".to_vec(), vec![], vec![0; 128 * 1024 + 1]] {
                fs::write(&proof, bad).unwrap();
                assert_eq!(check_declared(&root, layout, ""), Err(INVALID));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::write(&proof, b"fixture").unwrap();
                fs::set_permissions(&proof, fs::Permissions::from_mode(0o755)).unwrap();
                assert_eq!(check_declared(&root, layout, ""), Err(INVALID));
            }
        }
    }
    #[test]
    fn new_resources_are_staged_but_only_the_owning_version_accepts_them() {
        let add = "third_party/new-lib/LICENSE-MIT";
        for layout in [Layout::Windows, Layout::Mac, Layout::Linux] {
            let tmp = tempfile::tempdir().unwrap();
            let name = format!("{}{add}", layout.resources());
            match layout {
                Layout::Windows => {
                    extract_zip(archive_with(None, &[(&name, 0o644)]), tmp.path()).unwrap()
                }
                Layout::Linux => {
                    extract_tar(tarball_with(None, ARM, Some((&name, 0o644))), tmp.path()).unwrap()
                }
                Layout::Mac => {
                    let image = tempfile::tempdir().unwrap();
                    let root = image.path().join(layout.root(ARM));
                    for (rel, exe) in files(layout) {
                        let path = root.join(rel);
                        fs::create_dir_all(path.parent().unwrap()).unwrap();
                        fs::write(path, if exe { binary(layout, ARM) } else { vec![1] }).unwrap();
                    }
                    let path = root.join(&name);
                    fs::create_dir_all(path.parent().unwrap()).unwrap();
                    fs::write(&path, "additional data").unwrap();
                    copy_bundle(image.path(), tmp.path()).unwrap();
                }
            }
            let root = tmp.path().join(layout.root(ARM));
            assert_eq!(fs::read(root.join(&name)).unwrap(), b"additional data");
            assert_eq!(check_declared(&root, layout, ""), Err(EXTRA));
            check_declared(&root, layout, add).unwrap();
            assert!(check_declared(&root, layout, &format!("{add}\n{add}")).is_err());
            let personal = root.join(layout.resources()).join("personal.txt");
            fs::write(&personal, "keep").unwrap();
            assert_eq!(check_declared(&root, layout, add), Err(EXTRA));
            assert_eq!(fs::read(&personal).unwrap(), b"keep");
            fs::remove_file(personal).unwrap();
            fs::remove_file(root.join(&name)).unwrap();
            assert_eq!(check_declared(&root, layout, add), Err(MISSING_RESOURCE));
        }
    }
    #[test]
    fn additional_resources_are_bounded_non_executable_and_unambiguous() {
        let tmp = tempfile::tempdir().unwrap();
        let layout = Layout::Windows;
        let mut out = Extractor::new(tmp.path(), layout);
        let root = layout.root(ARM);
        for path in [
            "other.txt",
            "Resources/docs/../other.txt",
            "Resources/docs/a//b.txt",
            "Resources/docs/./a.md",
            "Resources/docs/.hidden.txt",
            "Resources/docs/COM1.txt",
            "Resources/docs/NUL/file.txt",
            "Resources/docs/dir./a.md",
            "Resources/docs/a:stream.md",
            "Resources/docs/lib.DLL",
            "Resources/docs/installer.exe",
            "Resources/docs/a.ps1",
            "Resources/docs/file.sh",
            "Resources/docs/test.pkg",
            "Resources/bad\\file.md",
        ] {
            assert_eq!(
                out.write(&format!("{root}/{path}"), 1, false, &b"x"[..]),
                Err(INVALID),
                "{path}"
            );
        }
        assert!(
            out.write("foreign/Resources/docs/file.md", 1, false, &b"x"[..])
                .is_err()
        );
        let name = format!("{root}/Resources/docs/说明.md");
        assert_eq!(
            out.write(&name, MAX_RESOURCE_SIZE + 1, false, io::empty()),
            Err(INVALID)
        );
        out.write(&name, 1, false, &b"x"[..]).unwrap();
        assert_eq!(
            out.write(&name.replace(".md", ".MD"), 1, false, &b"x"[..]),
            Err(INVALID)
        );
        for layout in [Layout::Mac, Layout::Linux, Layout::Windows] {
            let data = binary(layout, ARM);
            assert_eq!(
                out.write(
                    &format!("{root}/Resources/packaging/assets/{layout:?}.png"),
                    data.len() as u64,
                    false,
                    &data[..]
                ),
                Err(INVALID)
            );
        }
        out.extra = MAX_ADDITIONAL_FILES;
        assert_eq!(
            out.write(
                &format!("{root}/Resources/docs/new.png"),
                1,
                false,
                &b"x"[..]
            ),
            Err(INVALID)
        );
        assert!(out.finish().is_err());
        let file = "Resources/docs/guide.md";
        for (mode, expected) in [(0o644, Ok(())), (0o755, Err(INVALID))] {
            let zip_dir = tempfile::tempdir().unwrap();
            assert_eq!(
                extract_zip(archive_with(None, &[(file, mode)]), zip_dir.path()),
                expected,
                "ZIP resource mode {mode:o}"
            );
            let tar_dir = tempfile::tempdir().unwrap();
            assert_eq!(
                extract_tar(tarball_with(None, ARM, Some((file, mode))), tar_dir.path()),
                expected,
                "tar resource mode {mode:o}"
            );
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
        assert_eq!(check_installed(tmp.path(), Layout::Windows), Err(LINK));
    }
}
