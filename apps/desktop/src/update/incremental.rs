//! A verified index describes independent gzip members, one per file. Materialize
//! an anonymous snapshot, never link the live install into a future release.
use super::{
    File, HOST, HashSet, INVALID, MAX_ADDITIONAL_FILES, MAX_EXPANDED, MAX_RESOURCE_SIZE, Path,
    Plugin, Read, Result, Scope, Seek, check_installed, composition, files, io, regular,
    resource_path, temp_error,
};
use flate2::bufread::GzDecoder;
use semver::Version;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{io::Write, ops::Range, sync::Arc};

pub struct Archive {
    pub(super) file: File,
    pub files: Option<Arc<[Entry]>>,
    pub transferred: Option<u64>,
    pub scope: Scope,
}

impl From<File> for Archive {
    fn from(file: File) -> Self {
        Self {
            file,
            files: None,
            transferred: None,
            scope: Scope::Desktop,
        }
    }
}

impl Archive {
    // Only release validation stages every component from the installer.
    #[cfg(test)]
    pub fn complete(file: File) -> Self {
        Self {
            scope: Scope::Bundle,
            ..file.into()
        }
    }

    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            file: self.file.try_clone()?,
            files: self.files.clone(),
            transferred: self.transferred,
            scope: self.scope.clone(),
        })
    }
}

#[derive(Deserialize)]
struct Index {
    format: u32,
    archive: String,
    #[serde(default)]
    archive_sha256: String,
    plugin: Option<String>,
    parts_sha256: String,
    files: Vec<Entry>,
}

#[derive(Deserialize)]
pub struct Entry {
    pub(super) path: String,
    pub(super) size: u64,
    sha256: String,
    offset: u64,
    length: u64,
    component: Option<String>,
    version: Option<String>,
    source: Option<Source>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    tag: String,
    base: Option<String>,
    offset: u64,
    length: u64,
    size: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Segment {
    pub remote: Option<(String, String)>,
    pub total: u64,
    pub range: Range<u64>,
}

fn stable(version: &str) -> Result<Version> {
    let parsed = Version::parse(version).map_err(|_| INVALID)?;
    if !parsed.pre.is_empty() || !parsed.build.is_empty() {
        return Err(INVALID);
    }
    Ok(parsed)
}

impl Source {
    fn segment(&self, archive: &str, item: &Entry) -> Result<Segment> {
        use crate::update::release::{HOST as target, asset_name, plugin_name};
        let end = self.offset.checked_add(self.length).ok_or(INVALID)?;
        let desktop = archive
            .strip_prefix("pagalink_v")
            .and_then(|s| s.split_once('_'))
            .ok_or(INVALID)?
            .0;
        let base = self.base.as_ref().unwrap_or(&self.tag);
        if self.length == 0
            || end > self.size
            || self.size > 512 * 1024 * 1024
            || stable(base.strip_prefix('v').ok_or(INVALID)?)? >= stable(desktop)?
        {
            return Err(INVALID);
        }
        // The manifest never supplies a URL or a path. Derive the exact
        // repository filename locally from a stable tag and this host.
        let name = if self.base.is_some() {
            let plugin = item.plugin().ok_or(INVALID)?;
            if self.tag != format!("plugin-{}-v{}", plugin.id, plugin.version) {
                return Err(INVALID);
            }
            plugin_name(base, &plugin, target)?
        } else {
            asset_name(&self.tag, target)?
        };
        Ok(Segment {
            remote: Some((self.tag.clone(), name)),
            total: self.size,
            range: self.offset..end,
        })
    }
}

pub struct Plan {
    snapshot: File,
    files: Vec<Entry>,
    missing: Vec<bool>,
    pub ranges: Vec<Segment>,
    scope: Scope,
}

fn validate(index: &Index, length: u64, scope: &Scope) -> Result<()> {
    let standalone = index.plugin.is_some();
    let mut expected = if standalone {
        let Scope::Plugin(plugin) = scope else {
            return Err(INVALID);
        };
        if index.format != 2
            || index.plugin.as_deref() != Some(plugin.id)
            || !index.archive_sha256.is_empty()
        {
            return Err(INVALID);
        }
        scope.incoming_files()
    } else {
        if index.archive_sha256.is_empty() {
            return Err(INVALID);
        }
        files(HOST)
    };
    let mut seen = HashSet::new();
    let mut budget = MAX_EXPANDED;
    let mut offset = 0;
    if index.files.len() > expected.len() + MAX_ADDITIONAL_FILES {
        return Err(INVALID);
    }
    for item in &index.files {
        if item.offset != offset
            || item.size == 0
            || item.sha256.len() != 64
            || !item.sha256.bytes().all(|b| b.is_ascii_hexdigit())
            || !seen.insert(item.path.to_lowercase())
            || (expected.remove(&item.path).is_none()
                && (standalone
                    || item.size > MAX_RESOURCE_SIZE
                    || !resource_path(HOST, &item.path, false)))
        {
            return Err(INVALID);
        }
        if index.format == 2 {
            let key = composition::component(&item.path);
            if item.component.as_deref() != key
                || key.is_some()
                    && item
                        .version
                        .as_deref()
                        .and_then(|s| stable(s).ok())
                        .is_none()
            {
                return Err(INVALID);
            }
        }
        match &item.source {
            Some(source)
                if index.format == 2
                    && item.length == 0
                    && !standalone
                    && item.component.is_some() =>
            {
                source.segment(&index.archive, item)?;
            }
            None if item.length != 0 => {}
            _ => return Err(INVALID),
        }
        offset = item.offset.checked_add(item.length).ok_or(INVALID)?;
        budget = budget.checked_sub(item.size).ok_or(INVALID)?;
    }
    if offset != length || !expected.is_empty() {
        return Err(INVALID);
    }
    if let Scope::Plugin(plugin) = scope
        && !index
            .files
            .iter()
            .any(|row| row.plugin().as_ref() == Some(plugin))
    {
        return Err(INVALID);
    }
    Ok(())
}

impl Entry {
    fn plugin(&self) -> Option<Plugin> {
        let id = composition::component(&self.path)?;
        if id == "demo" || id == "network" || self.component.as_deref() != Some(id) {
            return None;
        }
        Some(Plugin {
            id,
            version: stable(self.version.as_deref()?).ok()?,
        })
    }

    fn copy(&self, mut source: impl Read, dest: &mut File) -> Result<()> {
        let mut hash = Sha256::new();
        let mut left = self.size;
        let mut buffer = [0; 32 * 1024];
        while left != 0 {
            let len = buffer.len().min(left as usize);
            source.read_exact(&mut buffer[..len]).map_err(|_| INVALID)?;
            dest.write_all(&buffer[..len]).map_err(temp_error)?;
            hash.update(&buffer[..len]);
            left -= len as u64;
        }
        // Also drain the gzip trailer and reject a longer-than-declared stream.
        if source.read(&mut [0]).map_err(|_| INVALID)? != 0
            || format!("{:x}", hash.finalize()) != self.sha256
        {
            return Err(INVALID);
        }
        Ok(())
    }
}

pub struct Binding<'a> {
    pub name: &'a str,
    pub digest: &'a str,
    pub blob_hash: &'a str,
    pub length: u64,
}

impl Binding<'_> {
    fn index(&self, bytes: &[u8], scope: &Scope) -> Result<Index> {
        let index: Index = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
        if !matches!(index.format, 1 | 2)
            || index.archive != self.name
            || index.archive_sha256 != self.digest
            || index.parts_sha256 != self.blob_hash
        {
            return Err(INVALID);
        }
        validate(&index, self.length, scope)?;
        Ok(index)
    }

    pub fn plugins(&self, bytes: &[u8]) -> Result<Vec<(Plugin, u64)>> {
        let index = self.index(bytes, &Scope::Bundle)?;
        Ok(index
            .files
            .iter()
            .filter_map(Entry::plugin)
            .map(|plugin| {
                let scope = Scope::Plugin(plugin.clone());
                let size = index
                    .files
                    .iter()
                    .filter(|item| !scope.retains(&item.path))
                    .map(|item| item.source.as_ref().map_or(item.length, |s| s.length))
                    .sum();
                (plugin, size)
            })
            .collect())
    }
}

impl Plan {
    /// Release CI exercises every compressed member even when the local source
    /// is already a byte-for-byte copy of the new release.
    #[cfg(test)]
    pub fn exercise_all(mut self, blob: File) -> Result<Archive> {
        if !self.ranges.is_empty() {
            return Err(INVALID);
        }
        for (missing, item) in self.missing.iter_mut().zip(&self.files) {
            *missing = item.length != 0;
        }
        self.assemble(blob, 0)
    }

    #[cfg(test)]
    pub fn new(
        root: &Path,
        bytes: &[u8],
        name: &str,
        digest: &str,
        blob_hash: &str,
        length: u64,
    ) -> Result<Self> {
        Self::selected(
            root,
            bytes,
            Binding {
                name,
                digest,
                blob_hash,
                length,
            },
            Scope::Bundle,
        )
    }

    pub fn selected(root: &Path, bytes: &[u8], binding: Binding<'_>, scope: Scope) -> Result<Self> {
        let mut index = binding.index(bytes, &scope)?;
        check_installed(root, HOST)?;
        index.files.retain(|part| !scope.retains(&part.path));
        let mut snapshot = tempfile::tempfile().map_err(temp_error)?;
        let mut ranges: Vec<Segment> = Vec::new();
        let mut missing = Vec::new();
        let mut position = 0;
        for part in &index.files {
            let path = root.join(&part.path);
            let reused = regular(&path).is_ok_and(|m| m.is_file() && m.len() == part.size)
                && File::open(path).is_ok_and(|file| part.copy(file, &mut snapshot).is_ok());
            position += part.size;
            missing.push(!reused);
            if !reused {
                snapshot
                    .seek(io::SeekFrom::Start(position))
                    .map_err(temp_error)?;
                let segment = if let Some(source) = &part.source {
                    source.segment(&index.archive, part)?
                } else {
                    Segment {
                        remote: None,
                        total: binding.length,
                        range: part.offset..part.offset + part.length,
                    }
                };
                if let Some(last) = ranges.last_mut().filter(|r| {
                    r.remote == segment.remote
                        && r.total == segment.total
                        && r.range.end == segment.range.start
                }) {
                    last.range.end = segment.range.end;
                } else {
                    ranges.push(segment);
                }
            }
        }
        Ok(Self {
            snapshot,
            files: index.files,
            missing,
            ranges,
            scope,
        })
    }

    pub fn assemble(mut self, mut changed: File, transferred: u64) -> Result<Archive> {
        changed.rewind().map_err(temp_error)?;
        let mut position = 0;
        let mut source = io::BufReader::new(changed);
        for (part, missing) in self.files.iter().zip(self.missing) {
            if missing {
                self.snapshot
                    .seek(io::SeekFrom::Start(position))
                    .map_err(temp_error)?;
                let length = part.source.as_ref().map_or(part.length, |s| s.length);
                let mut gzip = GzDecoder::new(source.by_ref().take(length));
                part.copy(&mut gzip, &mut self.snapshot)?;
                if gzip.into_inner().limit() != 0 {
                    return Err(INVALID);
                }
            }
            position += part.size;
        }
        if source.read(&mut [0]).map_err(|_| INVALID)? != 0 {
            return Err(INVALID);
        }
        Ok(Archive {
            file: self.snapshot,
            files: Some(self.files.into()),
            transferred: Some(transferred),
            scope: self.scope,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::update::release::{HOST as PLATFORM, asset_name, plugin_name};
    use flate2::{Compression, write::GzEncoder};
    use serde_json::{Value, json};
    use std::fs;

    fn atrust() -> Plugin {
        Plugin {
            id: "atrust",
            version: Version::new(1, 2, 3),
        }
    }

    fn fixture(root: &Path, standalone: bool) -> (Value, Vec<u8>, Vec<u8>) {
        let plugin = atrust();
        let scope = if standalone {
            Scope::Plugin(plugin.clone())
        } else {
            Scope::Bundle
        };
        let mut parts = vec![];
        let mut old = vec![];
        let mut entries = vec![];
        for (name, _) in files(HOST) {
            let path = root.join(&name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, &name).unwrap();
            if scope.retains(&name) {
                continue;
            }
            let changed = name == composition::binary("atrust");
            let data = if changed { "new aTrust" } else { &name };
            let offset = parts.len();
            let mut gzip = GzEncoder::new(vec![], Compression::fast());
            gzip.write_all(data.as_bytes()).unwrap();
            let stream = gzip.finish().unwrap();
            let mut item = json!({"path":name,"size":data.len(),
                "sha256":format!("{:x}",Sha256::digest(data.as_bytes())),"offset":offset,"length":stream.len()});
            if let Some(id) = composition::component(&name) {
                item["component"] = json!(id);
                item["version"] = json!("1.2.3");
            }
            if changed && !standalone {
                item["source"] = json!({"tag":"v0.2.3","size":stream.len()+101,"offset":56,"length":stream.len()});
                item["length"] = json!(0);
                old = stream;
            } else {
                parts.extend_from_slice(&stream);
            }
            entries.push(item);
        }
        let mut index = json!({"format":2,"archive":asset_name("v0.3.0", PLATFORM).unwrap(),
            "archive_sha256":"full","parts_sha256":"parts","files":entries});
        if standalone {
            index["archive"] = json!(plugin_name("v0.3.0", &plugin, PLATFORM).unwrap());
            index["plugin"] = json!(plugin.id);
            index.as_object_mut().unwrap().remove("archive_sha256");
        }
        (index, parts, old)
    }

    fn plan(root: &Path, index: &Value, length: usize, scope: Scope) -> Result<Plan> {
        Plan::selected(
            root,
            &serde_json::to_vec(index).unwrap(),
            Binding {
                name: index["archive"].as_str().unwrap(),
                digest: index["archive_sha256"].as_str().unwrap_or_default(),
                blob_hash: "parts",
                length: length as u64,
            },
            scope,
        )
    }

    #[test]
    fn sparse_selection_fetches_a_skipped_plugin_from_its_original_member_only_when_needed() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let (mut index, parts, old) = fixture(root, false);
        let desktop = plan(root, &index, parts.len(), Scope::Desktop).unwrap();
        assert!(desktop.ranges.is_empty());
        assert!(
            desktop
                .files
                .iter()
                .all(|i| !Scope::Desktop.retains(&i.path))
        );
        for scope in [Scope::Bundle, Scope::Plugin(atrust())] {
            let update = plan(root, &index, parts.len(), scope.clone()).unwrap();
            assert_eq!(update.ranges.len(), 1);
            let segment = &update.ranges[0];
            assert_eq!(segment.range, 56..56 + old.len() as u64);
            assert_eq!(
                segment.remote.as_ref().unwrap().1,
                asset_name("v0.2.3", PLATFORM).unwrap()
            );
            let mut blob = tempfile::tempfile().unwrap();
            blob.write_all(&old).unwrap();
            let archive = update.assemble(blob, old.len() as u64).unwrap();
            assert_eq!(archive.scope, scope);
        }
        let pos = index["files"]
            .as_array()
            .unwrap()
            .iter()
            .position(|f| !f["source"].is_null())
            .unwrap();
        let mut changed = index.clone();
        changed["files"][pos]["source"]["tag"] = json!("plugin-atrust-v1.2.3");
        changed["files"][pos]["source"]["base"] = json!("v0.2.3");
        let standalone = plan(root, &changed, parts.len(), Scope::Plugin(atrust())).unwrap();
        assert_eq!(
            standalone.ranges[0].remote.as_ref().unwrap().1,
            plugin_name("v0.2.3", &atrust(), PLATFORM).unwrap()
        );
        for (field, value) in [
            ("tag", json!("v0.3.0")),
            ("tag", json!("../escape")),
            ("offset", json!(u64::MAX)),
            ("length", json!(0)),
            ("url", json!("https://example.invalid/")),
            ("base", json!("v0.1.0")),
        ] {
            let mut bad = index.clone();
            bad["files"][pos]["source"][field] = value;
            assert!(plan(root, &bad, parts.len(), Scope::Bundle).is_err());
        }
        fs::write(root.join(composition::binary("atrust")), "new aTrust").unwrap();
        assert!(
            plan(root, &index, parts.len(), Scope::Bundle)
                .unwrap()
                .ranges
                .is_empty()
        );
        index["files"][pos]["source"] = Value::Null;
        assert!(plan(root, &index, parts.len(), Scope::Bundle).is_err());
    }

    #[test]
    fn a_standalone_manifest_cannot_replace_the_desktop_switch_plugin_or_lie_about_version() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let (index, parts, _) = fixture(root, true);
        let read = |index: &Value| plan(root, index, parts.len(), Scope::Plugin(atrust()));
        let valid = read(&index).unwrap();
        assert_eq!(
            valid.files.len(),
            Scope::Plugin(atrust()).incoming_files().len()
        );
        assert!(plan(root, &index, parts.len(), Scope::Desktop).is_err());
        assert!(plan(root, &index, parts.len(), Scope::Bundle).is_err());
        let pos = index["files"]
            .as_array()
            .unwrap()
            .iter()
            .position(|f| f["component"] == "atrust")
            .unwrap();
        for (field, value) in [
            ("path", json!(super::super::EXE)),
            ("component", json!("mihomo")),
            ("path", json!(super::super::NETWORK_PROOF)),
            ("path", json!(composition::binary("mihomo"))),
            ("version", json!("1.2.2")),
            ("version", json!("1.2.3-beta")),
        ] {
            let mut bad = index.clone();
            bad["files"][pos][field] = value;
            assert!(read(&bad).is_err());
        }
    }
}
