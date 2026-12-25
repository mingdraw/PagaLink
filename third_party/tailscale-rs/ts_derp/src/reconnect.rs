//! Application-level protection below the region workers. A worker can be
//! replaced, or woken by outbound packets, without resetting the retry deadline.
use std::{
    collections::HashMap,
    sync::{LazyLock, Mutex, MutexGuard},
    time::{Duration, SystemTime},
};
use tokio::time::Instant;
use ts_keys::NodePublicKey;
use url::Url;

const STABLE: Duration = Duration::from_secs(30);
const IDLE: Duration = Duration::from_secs(900);
const MAX_ENTRIES: usize = 256;
const MAX_RETRY_AFTER: u32 = 24 * 60 * 60;

/// Safe to report to PagaLink. Never pass through a URL, a key, a response
/// header/body, an underlying error string, or a peer address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Retry {
    /// A non-101 HTTP response code, or None on transport/stream failure.
    pub status: Option<u16>,
    /// Whether the HTTP upgrade completed before the stream failed.
    pub upgraded: bool,
    /// Consecutive failed or short-lived connections, saturating at 255.
    pub failures: u8,
    /// Delay selected at the last failure, not a ticking countdown.
    pub wait_seconds: u32,
}

// Each PagaLink plugin process owns one Device. Keep the device identity
// in the in-memory key too so independent devices never share attempt budgets.
#[derive(Clone, PartialEq, Eq, Hash)]
struct Key(NodePublicKey, String, u16);

#[derive(Default)]
struct Entry {
    active: bool,
    refusals: u8,
    last: Option<(Instant, Retry)>,
}

impl Entry {
    fn next(&self) -> Option<Instant> {
        self.last
            .map(|(when, retry)| when + Duration::from_secs(retry.wait_seconds.into()))
    }
}

fn entries() -> MutexGuard<'static, HashMap<Key, Entry>> {
    static ENTRIES: LazyLock<Mutex<HashMap<Key, Entry>>> = LazyLock::new(Mutex::default);
    ENTRIES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Netcheck runs inside the same single-device plugin process. Its optional
/// probes must not contact a relay which is currently refusing upgrades.
pub fn cooling_down(url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return true;
    };
    let now = Instant::now();
    entries().iter().any(|(key, entry)| {
        key.1.eq_ignore_ascii_case(host.trim_end_matches('.'))
            && key.2 == url.port().unwrap_or(443)
            && entry.next().is_some_and(|next| next > now)
    })
}

/// Most recent outstanding relay warning for this device.
/// A healthy connection to a different relay cannot clear a refusal.
pub fn latest_retry(device: NodePublicKey) -> Option<Retry> {
    let now = Instant::now();
    entries()
        .iter()
        .filter(|(key, entry)| {
            key.0 == device && !entry.active && entry.next().is_some_and(|t| t > now)
        })
        .filter_map(|(_, entry)| entry.last)
        .max_by_key(|(when, _)| *when)
        .map(|(_, retry)| retry)
}

// Held across DNS, TCP, TLS, upgrade, key exchange and the client's lifetime.
// Drop also accounts for a cancelled task or a timed out partial handshake.
pub(crate) struct Attempt {
    key: Key,
    status: Option<u16>,
    retry_after: u32,
    upgraded: bool,
    connected: Option<Instant>,
}

impl Attempt {
    pub(crate) fn begin(device: NodePublicKey, url: &Url) -> Result<Self, Instant> {
        let host = url
            .host_str()
            .expect("DERP URL has a validated host")
            .trim_end_matches('.');
        let key = Key(device, host.to_ascii_lowercase(), url.port().unwrap_or(443));
        let mut entries = entries();
        let now = Instant::now();
        entries.retain(|_, e| e.active || e.next().is_some_and(|t| t + IDLE > now));
        // Do not evict a live cooldown on a noisy or unusually large map.
        if entries.len() >= MAX_ENTRIES && !entries.contains_key(&key) {
            return Err(now + Duration::from_secs(10));
        }
        let entry = entries.entry(key.clone()).or_default();
        if entry.active {
            return Err(now + Duration::from_secs(1));
        }
        if let Some(next) = entry.next()
            && next > now
        {
            return Err(next);
        }
        entry.active = true;
        Ok(Self {
            key,
            status: None,
            retry_after: 0,
            upgraded: false,
            connected: None,
        })
    }

    pub(crate) fn response(&mut self, status: u16, retry_after: Option<&str>) {
        if status == 101 {
            self.upgraded = true;
        } else {
            self.status = Some(status);
            self.retry_after = retry_after.and_then(parse_delay).unwrap_or(0);
        }
    }

    pub(crate) fn connected(&mut self) {
        self.connected = Some(Instant::now());
    }
}

fn parse_delay(value: &str) -> Option<u32> {
    let value = value.trim();
    let seconds = if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
        value.parse::<u64>().unwrap_or(u64::MAX)
    } else {
        let delay = httpdate::parse_http_date(value)
            .ok()?
            .duration_since(SystemTime::now())
            .ok()?;
        delay.as_secs() + u64::from(delay.subsec_nanos() > 0)
    };
    Some(seconds.min(MAX_RETRY_AFTER.into()) as u32)
}

impl Drop for Attempt {
    fn drop(&mut self) {
        let now = Instant::now();
        let mut entries = entries();
        if self
            .connected
            .is_some_and(|since| now.duration_since(since) >= STABLE)
        {
            entries.remove(&self.key);
            return;
        }
        let Some(entry) = entries.get_mut(&self.key) else {
            return;
        };
        entry.active = false;
        let failures = entry.last.map_or(1, |(_, r)| r.failures.saturating_add(1));
        // Any non-101 reply (including redirects and HTML challenge pages) is
        // a refusal. No redirects, response bodies or follow-up probes.
        let seconds = if self.status.is_some() {
            entry.refusals = entry.refusals.saturating_add(1);
            match entry.refusals {
                1 => 30,
                2 => 120,
                _ => 300,
            }
        } else {
            (3u32 << (failures - 1).min(5)).min(60)
        };
        entry.last = Some((
            now,
            Retry {
                status: self.status,
                upgraded: self.upgraded,
                failures,
                wait_seconds: seconds.max(self.retry_after),
            },
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ts_keys::NodeKeyPair;

    #[tokio::test(start_paused = true)]
    async fn queued_sends_cannot_clear_refusals_or_steal_another_devices_budget() {
        let device = NodeKeyPair::new().public;
        let other = NodeKeyPair::new().public;
        let url = Url::parse("https://relay.test/derp").unwrap();
        let alias = Url::parse("https://Relay.TEST.:443/derp").unwrap();
        let other_port = Url::parse("https://relay.test:444/derp").unwrap();
        for (status, after, wait) in [
            (403, None, 30),
            (429, Some("180"), 180),
            (200, None, 300),
            (503, None, 300),
        ] {
            let mut a = Attempt::begin(device, &url).unwrap();
            assert!(Attempt::begin(device, &alias).is_err());
            a.response(status, after);
            drop(a);
            let when = Instant::now() + Duration::from_secs(wait);
            for _ in 0..100 {
                assert_eq!(Attempt::begin(device, &alias).err(), Some(when));
            }
            if status == 403 {
                assert!(Attempt::begin(other, &url).is_ok());
                assert!(Attempt::begin(device, &other_port).is_ok());
            }
            tokio::time::advance(Duration::from_secs(wait)).await;
        }
        assert!(Attempt::begin(device, &url).is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn early_eof_even_after_success_is_penalized_until_stable() {
        let device = NodeKeyPair::new().public;
        let url = Url::parse("https://relay.test/derp").unwrap();
        for seconds in [3, 6, 12, 24, 48, 60, 60] {
            let mut a = Attempt::begin(device, &url).unwrap();
            a.response(101, None);
            a.connected();
            tokio::time::advance(Duration::from_millis(5)).await;
            drop(a);
            let delay = Duration::from_secs(seconds);
            assert_eq!(
                Attempt::begin(device, &url).err(),
                Some(Instant::now() + delay)
            );
            tokio::time::advance(delay).await;
        }
        let mut a = Attempt::begin(device, &url).unwrap();
        a.connected();
        tokio::time::advance(STABLE).await;
        drop(a);
        drop(Attempt::begin(device, &url).unwrap());
        assert_eq!(
            Attempt::begin(device, &url).err(),
            Some(Instant::now() + Duration::from_secs(3))
        );
    }

    #[test]
    fn honors_http_date_and_untrusted_retry_after() {
        let future = httpdate::fmt_http_date(SystemTime::now() + Duration::from_secs(600));
        assert!((599..=600).contains(&parse_delay(&future).unwrap()));
        assert_eq!(
            parse_delay("9999999999999999999999999999"),
            Some(MAX_RETRY_AFTER)
        );
        assert_eq!(parse_delay("-2"), None);
    }
}
