//! A verified index describes independent gzip members, one per file. Materialize
//! an anonymous snapshot, never link the live install into a future release.
use super::{
    File, HOST, HashSet, INVALID, LOCATION, MAX_ADDITIONAL_FILES, MAX_EXPANDED, MAX_RESOURCE_SIZE,
    Path, Read, Result, Seek, check_installed, files, io, regular, resource_path,
};
use flate2::bufread::GzDecoder;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{io::Write, ops::Range, sync::Arc};

pub struct Archive {
    pub(super) file: File,
    pub files: Option<Arc<[Entry]>>,
    pub transferred: Option<u64>,
}

impl From<File> for Archive {
    fn from(file: File) -> Self {
        Self {
            file,
            files: None,
            transferred: None,
        }
    }
}

impl Archive {
    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            file: self.file.try_clone()?,
            files: self.files.clone(),
            transferred: self.transferred,
        })
    }
}

#[derive(Deserialize)]
struct Index {
    format: u32,
    archive: String,
    archive_sha256: String,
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
}

pub struct Plan {
    snapshot: File,
    files: Vec<Entry>,
    missing: Vec<bool>,
    pub ranges: Vec<Range<u64>>,
}

fn validate(index: &Index, length: u64) -> Result<()> {
    let mut expected = files(HOST);
    let mut seen = HashSet::new();
    let mut budget = MAX_EXPANDED;
    let mut offset = 0;
    if index.files.len() > expected.len() + MAX_ADDITIONAL_FILES {
        return Err(INVALID);
    }
    for item in &index.files {
        if item.offset != offset
            || item.length == 0
            || item.size == 0
            || item.sha256.len() != 64
            || !item.sha256.bytes().all(|b| b.is_ascii_hexdigit())
            || !seen.insert(item.path.to_lowercase())
            || (expected.remove(&item.path).is_none()
                && (item.size > MAX_RESOURCE_SIZE || !resource_path(HOST, &item.path, false)))
        {
            return Err(INVALID);
        }
        offset = item.offset.checked_add(item.length).ok_or(INVALID)?;
        budget = budget.checked_sub(item.size).ok_or(INVALID)?;
    }
    if offset != length || !expected.is_empty() {
        return Err(INVALID);
    }
    Ok(())
}

impl Entry {
    fn copy(&self, mut source: impl Read, dest: &mut File) -> Result<()> {
        let mut hash = Sha256::new();
        let mut left = self.size;
        let mut buffer = [0; 32 * 1024];
        while left != 0 {
            let len = buffer.len().min(left as usize);
            source.read_exact(&mut buffer[..len]).map_err(|_| INVALID)?;
            dest.write_all(&buffer[..len]).map_err(|_| LOCATION)?;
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

impl Plan {
    /// Release CI exercises every compressed member even when the local source
    /// is already a byte-for-byte copy of the new release.
    #[cfg(test)]
    pub fn exercise_all(mut self, blob: File) -> Result<Archive> {
        if !self.ranges.is_empty() {
            return Err(INVALID);
        }
        self.snapshot.set_len(0).map_err(|_| LOCATION)?;
        self.missing.fill(true);
        self.assemble(blob, 0)
    }

    pub fn new(
        root: &Path,
        bytes: &[u8],
        name: &str,
        digest: &str,
        blob_hash: &str,
        length: u64,
    ) -> Result<Self> {
        let index: Index = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
        if index.format != 1
            || index.archive != name
            || index.archive_sha256 != digest
            || index.parts_sha256 != blob_hash
        {
            return Err(INVALID);
        }
        validate(&index, length)?;
        check_installed(root, HOST)?;
        let mut snapshot = tempfile::tempfile().map_err(|_| LOCATION)?;
        let mut ranges: Vec<Range<u64>> = Vec::new();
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
                    .map_err(|_| LOCATION)?;
                if let Some(last) = ranges.last_mut().filter(|r| r.end == part.offset) {
                    last.end += part.length;
                } else {
                    ranges.push(part.offset..part.offset + part.length);
                }
            }
        }
        Ok(Self {
            snapshot,
            files: index.files,
            missing,
            ranges,
        })
    }

    pub fn assemble(mut self, mut changed: File, transferred: u64) -> Result<Archive> {
        changed.rewind().map_err(|_| LOCATION)?;
        let mut position = 0;
        let mut source = io::BufReader::new(changed);
        for (part, missing) in self.files.iter().zip(self.missing) {
            if missing {
                self.snapshot
                    .seek(io::SeekFrom::Start(position))
                    .map_err(|_| LOCATION)?;
                let mut gzip = GzDecoder::new(source.by_ref().take(part.length));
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
        })
    }
}
