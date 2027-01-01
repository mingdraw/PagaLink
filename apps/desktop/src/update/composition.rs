//! Ownership rules for composing an update in a private staging directory.
//! An independent release can never supply the host, another plugin or a service.
use super::{HOST, MAX_RESOURCE_SIZE, Protocol, Result, files, regular, stage_error};
use semver::Version;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fs::{self, File},
    io::{self, Read, Write},
    path::Path,
};
use zip::{ZipArchive, ZipWriter};

const NOTICES: &str = "无法合并插件的依赖和许可清单，请检查完整安装包。";
const HEADER: &str = "name\tversion\tlicense\trepository\tnotice_files\tcomponents";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plugin {
    pub id: &'static str,
    pub version: Version,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Scope {
    Bundle,
    #[default]
    Desktop,
    Plugin(Plugin),
}

pub(super) fn binary(id: &str) -> String {
    let prefix = if cfg!(target_os = "macos") {
        "Contents/MacOS/"
    } else {
        ""
    };
    format!(
        "{prefix}pagalink-session-{id}{}",
        std::env::consts::EXE_SUFFIX
    )
}

pub(super) fn component(path: &str) -> Option<&'static str> {
    if matches!(
        path,
        "Contents/MacOS/PagaLinkTunnel"
            | "pagalink-network-service"
            | "pagalink-network-service.exe"
    ) {
        return Some("network");
    }
    Protocol::SUPPORTED
        .iter()
        .map(|p| p.plugin().id)
        .chain(["demo"])
        .find(|id| binary(id) == path)
}

fn owner(path: &str) -> Option<&'static str> {
    if let Some(rel) = path.strip_prefix(HOST.resources()) {
        return match rel {
            name if name.starts_with("third_party/libreatrust-core/") => Some("atrust"),
            name if name.starts_with("third_party/ec-compat/") => Some("easyconnect"),
            name if name.starts_with("third_party/tailscale-rs/") => Some("tailscale"),
            _ => None,
        };
    }
    component(path).filter(|id| !matches!(*id, "demo" | "network"))
}

impl Scope {
    pub(super) fn retains(&self, path: &str) -> bool {
        if matches!(
            path.strip_prefix(HOST.resources()),
            Some("dependencies.tsv" | "licenses.zip")
        ) {
            return false;
        }
        match self {
            Scope::Bundle => false,
            Scope::Desktop => owner(path).is_some(),
            Scope::Plugin(plugin) => owner(path) != Some(plugin.id),
        }
    }

    pub(super) fn incoming_files(&self) -> HashMap<String, bool> {
        files(HOST)
            .into_iter()
            .filter(|(name, _)| !self.retains(name))
            .collect()
    }

    fn keep_owner(&self, id: &str) -> bool {
        match self {
            Scope::Desktop => id != "desktop" && id != "demo",
            Scope::Plugin(plugin) => id != plugin.id,
            Scope::Bundle => false,
        }
    }
}

struct Dependency {
    fields: String,
    owners: BTreeSet<String>,
    expected: usize,
    current: bool,
}

// Use the installed inventory for retained owners only. Multiple versions of
// one crate can coexist, and an old license disappears only with its last owner.
fn add_rows(
    file: &Path,
    scope: &Scope,
    current: bool,
    rows: &mut BTreeMap<String, Dependency>,
) -> Result<()> {
    if regular(file)?.len() > 4 * 1024 * 1024 {
        return Err(NOTICES);
    }
    let data = fs::read_to_string(file).map_err(|_| NOTICES)?;
    let mut lines = data.lines();
    if lines.next() != Some(HEADER) {
        return Err(NOTICES);
    }
    let mut seen = HashSet::new();
    let mut selected = false;
    for line in lines {
        let (fields, owners) = line.rsplit_once('\t').ok_or(NOTICES)?;
        let mut parts = fields.split('\t');
        let [
            Some(name),
            Some(version),
            Some(_),
            Some(_),
            Some(count),
            None,
        ] = std::array::from_fn(|_| parts.next())
        else {
            return Err(NOTICES);
        };
        let key = format!("{name}-{version}");
        let count = count.parse::<usize>().map_err(|_| NOTICES)?;
        if count == 0 || name.is_empty() || version.is_empty() || !seen.insert(key.clone()) {
            return Err(NOTICES);
        }
        for id in owners.split(',') {
            if !matches!(id, "demo" | "desktop")
                && !Protocol::SUPPORTED.iter().any(|p| p.plugin().id == id)
            {
                return Err(NOTICES);
            }
            if scope.keep_owner(id) != current {
                continue;
            }
            selected = true;
            let row = rows.entry(key.clone()).or_insert_with(|| Dependency {
                fields: fields.to_owned(),
                owners: BTreeSet::new(),
                expected: count,
                current,
            });
            if row.fields != fields || !row.owners.insert(id.to_owned()) {
                return Err(NOTICES);
            }
        }
    }
    selected.then_some(()).ok_or(NOTICES)
}

fn copy_licenses(
    file: &Path,
    current: bool,
    rows: &mut BTreeMap<String, Dependency>,
    output: &mut ZipWriter<File>,
    budget: &mut u64,
) -> Result<()> {
    if regular(file)?.len() > MAX_RESOURCE_SIZE {
        return Err(NOTICES);
    }
    let mut archive =
        ZipArchive::new(File::open(file).map_err(|_| NOTICES)?).map_err(|_| NOTICES)?;
    if archive.len() > 32768
        || archive.offset() != 0
        || archive.has_duplicate_names()
        || archive.has_overlapping_entries().map_err(|_| NOTICES)?
    {
        return Err(NOTICES);
    }
    for i in 0..archive.len() {
        let mut item = archive.by_index(i).map_err(|_| NOTICES)?;
        let name = std::str::from_utf8(item.name_raw()).map_err(|_| NOTICES)?;
        if name.len() > 1024
            || item.encrypted()
            || !item.is_file()
            || item.is_symlink()
            || name.contains(['\\', ':'])
            || name.split('/').any(|part| matches!(part, "" | "." | ".."))
        {
            return Err(NOTICES);
        }
        let (prefix, suffix) = name.split_once('/').ok_or(NOTICES)?;
        let Some(dep) = rows.get_mut(prefix).filter(|d| d.current == current) else {
            continue;
        };
        if suffix != "PACKAGE.txt" {
            dep.expected = dep.expected.checked_sub(1).ok_or(NOTICES)?;
        }
        let size = item.size();
        *budget = budget.checked_sub(size).ok_or(NOTICES)?;
        if io::copy(&mut item.by_ref().take(size + 1), &mut io::sink()).map_err(|_| NOTICES)?
            != size
        {
            return Err(NOTICES);
        }
        // Copy the original compressed data, after reading through its CRC.
        drop(item);
        output
            .raw_copy_file(archive.by_index(i).map_err(|_| NOTICES)?)
            .map_err(|_| NOTICES)?;
    }
    Ok(())
}

pub(super) fn merge_notices(current: &Path, candidate: &Path, scope: &Scope) -> Result<()> {
    let current = current.join(HOST.resources());
    let candidate = candidate.join(HOST.resources());
    let mut rows = BTreeMap::new();
    add_rows(&current.join("dependencies.tsv"), scope, true, &mut rows)?;
    add_rows(&candidate.join("dependencies.tsv"), scope, false, &mut rows)?;
    let mut budget = 256 * 1024 * 1024;
    let zip = candidate.join("merged-licenses.zip");
    let mut output = ZipWriter::new(File::create_new(&zip).map_err(stage_error)?);
    copy_licenses(
        &current.join("licenses.zip"),
        true,
        &mut rows,
        &mut output,
        &mut budget,
    )?;
    copy_licenses(
        &candidate.join("licenses.zip"),
        false,
        &mut rows,
        &mut output,
        &mut budget,
    )?;
    let archive = output.finish().map_err(|_| NOTICES)?;
    if archive.metadata().map_err(stage_error)?.len() > MAX_RESOURCE_SIZE {
        return Err(NOTICES);
    }
    drop(archive);
    let mut result = File::create(candidate.join("dependencies.tsv")).map_err(stage_error)?;
    writeln!(result, "{HEADER}").map_err(stage_error)?;
    for row in rows.into_values() {
        if row.expected != 0 {
            return Err(NOTICES);
        }
        writeln!(
            result,
            "{}\t{}",
            row.fields,
            row.owners.into_iter().collect::<Vec<_>>().join(",")
        )
        .map_err(stage_error)?;
    }
    fs::rename(zip, candidate.join("licenses.zip")).map_err(stage_error)?;
    Ok(())
}

#[cfg(target_os = "macos")]
const SIGNATURE: &str = "单独更新需要有效的临时签名。请使用原发布者签名的完整应用。";

#[cfg(target_os = "macos")]
fn adhoc(path: &Path) -> Result<()> {
    let output = std::process::Command::new("/usr/bin/codesign")
        .arg("-dv")
        .arg(path)
        .output()
        .map_err(|_| SIGNATURE)?;
    if !output.status.success()
        || !String::from_utf8_lossy(&output.stderr)
            .lines()
            .any(|line| line == "Signature=adhoc")
    {
        return Err(SIGNATURE);
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub(super) fn verify_adhoc(path: &Path) -> Result<()> {
    adhoc(path)?;
    let status = std::process::Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict"])
        .arg(path)
        .output()
        .map_err(|_| SIGNATURE)?;
    status.status.success().then_some(()).ok_or(SIGNATURE)
}

#[cfg(target_os = "macos")]
pub(super) fn seal(current: &Path, candidate: &Path) -> Result<()> {
    verify_adhoc(current)?;
    // Only refresh the outer ad-hoc seal for the mixed tree. Never re-sign a
    // nested executable or strip a developer identity to make a check pass.
    adhoc(candidate)?;
    for (name, executable) in files(HOST) {
        if executable && name != super::EXE {
            verify_adhoc(&candidate.join(name))?;
        }
    }
    let output = std::process::Command::new("/usr/bin/codesign")
        .args([
            "--force",
            "--sign",
            "-",
            "--options",
            "runtime",
            "--timestamp=none",
        ])
        .arg(candidate)
        .output()
        .map_err(|_| SIGNATURE)?;
    if !output.status.success() {
        return Err(SIGNATURE);
    }
    verify_adhoc(candidate)
}

#[cfg(test)]
mod tests {
    use super::*;
    use zip::write::SimpleFileOptions;

    fn prepare(root: &Path, rows: &[(&str, &str)]) {
        let folder = root.join(HOST.resources());
        fs::create_dir_all(&folder).unwrap();
        let mut table = File::create(folder.join("dependencies.tsv")).unwrap();
        let mut archive = ZipWriter::new(File::create(folder.join("licenses.zip")).unwrap());
        writeln!(table, "{HEADER}").unwrap();
        for (version, owners) in rows {
            writeln!(
                table,
                "shared\t{version}\tMIT\thttps://example.test\t1\t{owners}"
            )
            .unwrap();
            archive
                .start_file(
                    format!("shared-{version}/LICENSE"),
                    SimpleFileOptions::default(),
                )
                .unwrap();
            archive.write_all(version.as_bytes()).unwrap();
        }
        archive.finish().unwrap();
    }

    fn verify(root: &Path, rows: &[(&str, &str)]) {
        let folder = root.join(HOST.resources());
        let table = fs::read_to_string(folder.join("dependencies.tsv")).unwrap();
        let mut archive =
            ZipArchive::new(File::open(folder.join("licenses.zip")).unwrap()).unwrap();
        assert_eq!(archive.len(), rows.len());
        assert_eq!(table.lines().count(), rows.len() + 1);
        for (version, owners) in rows {
            assert!(table.contains(&format!(
                "\t{version}\tMIT\thttps://example.test\t1\t{owners}\n"
            )));
            let mut text = String::new();
            archive
                .by_name(&format!("shared-{version}/LICENSE"))
                .unwrap()
                .read_to_string(&mut text)
                .unwrap();
            assert_eq!(text, *version);
        }
    }

    #[test]
    fn successive_independent_upgrades_keep_other_licenses_and_retire_only_unused_versions() {
        let temp = tempfile::tempdir().unwrap();
        let dir = |name| temp.path().join(name);
        let original = dir("original");
        let first = dir("one");
        let second = dir("two");
        let desktop = dir("desktop");
        let scope = |id| {
            Scope::Plugin(Plugin {
                id,
                version: Version::new(2, 0, 0),
            })
        };
        prepare(&original, &[("1", "atrust,easyconnect"), ("2", "desktop")]);
        prepare(&first, &[("3", "atrust")]);
        merge_notices(&original, &first, &scope("atrust")).unwrap();
        verify(
            &first,
            &[("1", "easyconnect"), ("2", "desktop"), ("3", "atrust")],
        );
        prepare(&second, &[("3", "easyconnect"), ("4", "desktop,mihomo")]);
        merge_notices(&first, &second, &scope("easyconnect")).unwrap();
        verify(&second, &[("2", "desktop"), ("3", "atrust,easyconnect")]);
        prepare(
            &desktop,
            &[("1", "atrust,easyconnect"), ("4", "demo,desktop")],
        );
        merge_notices(&second, &desktop, &Scope::Desktop).unwrap();
        verify(
            &desktop,
            &[("3", "atrust,easyconnect"), ("4", "demo,desktop")],
        );
        verify(&original, &[("1", "atrust,easyconnect"), ("2", "desktop")]);
    }

    #[test]
    fn missing_wrong_or_conflicting_notices_stop_composition() {
        let temp = tempfile::tempdir().unwrap();
        let old = temp.path().join("old");
        prepare(&old, &[("1", "atrust,desktop")]);
        for change in ["unknown", "conflict", "missing"] {
            let new = temp.path().join(change);
            prepare(&new, &[("1", "desktop")]);
            let resources = new.join(HOST.resources());
            let table = resources.join("dependencies.tsv");
            let data = fs::read_to_string(&table).unwrap();
            match change {
                "unknown" => fs::write(table, data.replace("desktop", "unknown")).unwrap(),
                "conflict" => fs::write(table, data.replace("MIT", "BSD")).unwrap(),
                _ => fs::remove_file(resources.join("licenses.zip")).unwrap(),
            }
            assert!(merge_notices(&old, &new, &Scope::Desktop).is_err());
        }
    }

    #[test]
    fn plugin_scope_owns_exactly_one_executable_on_every_registered_protocol() {
        for protocol in Protocol::SUPPORTED {
            let id = protocol.plugin().id;
            let scope = Scope::Plugin(Plugin {
                id,
                version: Version::new(1, 0, 0),
            });
            let executables: Vec<_> = scope
                .incoming_files()
                .into_iter()
                .filter_map(|(name, exe)| exe.then_some(name))
                .collect();
            assert_eq!(executables, [binary(id)]);
            assert!(scope.retains(super::super::EXE));
            assert!(scope.retains(super::super::NETWORK_PROOF));
            assert!(scope.retains(&binary("demo")));
            assert!(Scope::Desktop.retains(&binary(id)));
        }
    }
}
