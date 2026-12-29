//! The editor catalog intentionally contains no dialable secrets. Only a
//! validated pull may populate this separate, opaque, zeroizing archive.
use super::*;

const PART: usize = 1024 * 1024;

#[derive(Serialize, Deserialize)]
struct Header {
    version: u8,
    source: Uuid,
    hours: u8,
    mode: ClashMode,
    selected: Vec<u16>,
}

/// Not Debug, Serialize, or part of a profile, status or diagnostic report.
pub struct ClashCache {
    header: Header,
    start: usize,
    bytes: Zeroizing<Vec<u8>>,
}

impl ClashCache {
    // 8 MiB main document, 32 MiB providers, up to three public 64 MiB
    // geographic databases and bounded metadata. Each part fits MAX_FRAME.
    pub const MAX: usize = (8 + 32 + 3 * 64 + 1) * 1024 * 1024;

    pub fn new(
        source: Uuid,
        hours: u8,
        mode: ClashMode,
        selected: Vec<u16>,
        archive: &[u8],
    ) -> Result<Self> {
        if archive.is_empty() || archive.len() > Self::MAX || selected.len() > 256 {
            return Err(Fault::SubscriptionInvalid);
        }
        let header = Header {
            version: 1,
            source,
            hours,
            mode,
            selected,
        };
        let mut data = Zeroizing::new(postcard::to_allocvec(&header).map_err(|_| Fault::Protocol)?);
        data.reserve_exact(archive.len());
        data.extend_from_slice(archive);
        Self::decode(data)
    }

    pub fn decode(bytes: Zeroizing<Vec<u8>>) -> Result<Self> {
        if bytes.len() > Self::MAX {
            return Err(Fault::ClashCacheMissing);
        }
        let (header, archive) =
            postcard::take_from_bytes::<Header>(&bytes).map_err(|_| Fault::ClashCacheMissing)?;
        if header.version != 1
            || header.source.is_nil()
            || !(1..=24).contains(&header.hours)
            || header.selected.len() > 256
            || archive.is_empty()
        {
            return Err(Fault::ClashCacheMissing);
        }
        Ok(Self {
            header,
            start: bytes.len() - archive.len(),
            bytes,
        })
    }

    pub fn source(&self) -> Uuid {
        self.header.source
    }
    pub fn hours(&self) -> u8 {
        self.header.hours
    }
    pub fn archive(&self) -> &[u8] {
        &self.bytes[self.start..]
    }
    pub fn encoded(&self) -> &[u8] {
        &self.bytes
    }

    /// Live mode and choices can be temporary. Persist the upstream defaults,
    /// then overlay the user's saved choices by name as in a fresh preview.
    pub fn editor_state(&self, live: &ClashState) -> Result<ClashState> {
        if live.groups.len() != self.header.selected.len() || live.catalog.is_none() {
            return Err(Fault::Protocol);
        }
        let mut base = live.clone();
        base.warning = None;
        base.mode = self.header.mode;
        for (group, &member) in base.groups.iter_mut().zip(&self.header.selected) {
            group.selected = Some(member);
        }
        if !base.valid() {
            return Err(Fault::Protocol);
        }
        Ok(base)
    }

    pub fn parts(&self) -> impl Iterator<Item = Message> + '_ {
        self.bytes.chunks(PART).enumerate().map(|(index, bytes)| {
            Message::ClashCachePart(ClashCachePart {
                total: self.bytes.len() as u32,
                offset: (index * PART) as u32,
                data: bytes.to_vec(),
            })
        })
    }
}

#[derive(Serialize, Deserialize, Zeroize)]
#[zeroize(drop)]
pub struct ClashCachePart {
    total: u32,
    offset: u32,
    #[serde(with = "serde_bytes")]
    data: Vec<u8>,
}
impl ClashCachePart {
    pub(super) fn valid(&self) -> bool {
        let total = self.total as usize;
        let offset = self.offset as usize;
        total <= ClashCache::MAX
            && offset < total
            && offset.is_multiple_of(PART)
            && self.data.len() == PART.min(total - offset)
    }
}

/// One transfer per session direction, in frame order. A gap, duplicate,
/// partial transfer or mismatched subscription must never trigger a download.
#[derive(Default)]
pub struct ClashCacheReader {
    total: usize,
    bytes: Zeroizing<Vec<u8>>,
}
impl ClashCacheReader {
    pub fn push(&mut self, part: ClashCachePart) -> Result<()> {
        if !part.valid()
            || part.offset as usize != self.bytes.len()
            || self.total != 0 && part.total as usize != self.total
        {
            return Err(Fault::Protocol);
        }
        if self.total == 0 {
            self.total = part.total as usize;
            self.bytes.reserve_exact(self.total);
        }
        self.bytes.extend_from_slice(&part.data);
        Ok(())
    }

    pub fn finish(&mut self, source: Uuid) -> Result<Option<ClashCache>> {
        let transfer = std::mem::take(self);
        if transfer.total == 0 {
            return Ok(None);
        }
        if transfer.bytes.len() != transfer.total {
            return Err(Fault::Protocol);
        }
        let cache = ClashCache::decode(transfer.bytes)?;
        if cache.source() != source {
            return Err(Fault::Stale);
        }
        Ok(Some(cache))
    }
}
