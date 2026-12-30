//! Per-process connection decisions. Never serialize these into the diagnostic
//! journal, a settings snapshot or the clipboard report.
use crate::Source;
use pagalink_contracts::{
    Pattern, Protocol, Result,
    wire::{self, ClashTrace},
};
use std::{
    collections::VecDeque,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

pub const MAX_CONNECTIONS: usize = 1_000;
// A subscription can have a long chain of nested policy groups.
const MAX_LABEL_BYTES: usize = 4 * 1024 * 1024;

pub use pagalink_contracts::Transport;

#[derive(Clone, Default)]
pub enum ConnectionRoute {
    Egress {
        alias: String,
        rule_index: Option<u32>,
    },
    Vpn {
        alias: String,
        protocol: Protocol,
        source: Source,
        pattern: Option<Pattern>,
    },
    /// No VPN claimed the destination and the original interface was chosen.
    Original,
    Local,
    /// No VPN matched and this entrance cannot fall through to the Internet.
    Unmatched,
    /// The request stopped before a single VPN or physical exit was chosen.
    #[default]
    Blocked,
    ExpiredAddress,
}

#[derive(Clone, Default)]
pub struct DialPath {
    pub route: ConnectionRoute,
    pub clash: Option<Arc<ClashTrace>>,
}

#[derive(Clone)]
pub struct Connection {
    pub id: u64,
    pub at: u64,
    pub target: String,
    pub transport: Transport,
    pub path: DialPath,
    pub result: Result<()>,
    bytes: usize,
}

impl DialPath {
    fn label_bytes(&self) -> usize {
        let vpn = match &self.route {
            ConnectionRoute::Vpn { alias, .. } | ConnectionRoute::Egress { alias, .. } => {
                alias.len()
            }
            _ => 0,
        };
        let Some(trace) = &self.clash else { return vpn };
        vpn + trace
            .groups
            .iter()
            .map(|s| s.len() + size_of::<String>())
            .sum::<usize>()
            + trace
                .rule
                .iter()
                .chain(&trace.sub_rule)
                .map(|r| r.table.len() + r.text.len())
                .sum::<usize>()
            + match &trace.exit {
                wire::ClashExit::Node(n) => n.len(),
                _ => 0,
            }
    }
}

#[derive(Default)]
struct Buffer {
    next: u64,
    bytes: usize,
    entries: VecDeque<Arc<Connection>>,
}

/// A connection belongs to the recording period in which it started, even
/// if the eventual result arrives after a manual clear or a new tunnel.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Recording(u64);

#[derive(Default)]
pub struct ConnectionLog {
    epoch: AtomicU64,
    buffer: Mutex<Buffer>,
}

impl ConnectionLog {
    pub fn begin(&self) -> Recording {
        Recording(self.epoch.load(Ordering::Acquire))
    }

    pub fn clear(&self) {
        let mut buffer = self.buffer.lock().unwrap();
        self.epoch.fetch_add(1, Ordering::AcqRel);
        buffer.bytes = 0;
        let old = std::mem::take(&mut buffer.entries);
        drop(buffer);
        drop(old);
    }

    /// Only pass a normalized target or a socket address, never a URL or a
    /// resolver payload. Store the outcome before relaying the first byte.
    pub fn record(
        &self,
        start: Recording,
        target: String,
        transport: Transport,
        path: DialPath,
        result: Result<()>,
    ) {
        self.record_tracked(start, target, transport, path, result);
    }

    pub(crate) fn record_tracked(
        &self,
        start: Recording,
        target: String,
        transport: Transport,
        path: DialPath,
        result: Result<()>,
    ) -> Option<u64> {
        let bytes = target.len() + path.label_bytes();
        let mut buffer = self.buffer.lock().unwrap();
        if start.0 != self.epoch.load(Ordering::Acquire) || bytes > MAX_LABEL_BYTES {
            return None;
        }
        buffer.next += 1;
        let id = buffer.next;
        while buffer.entries.len() >= MAX_CONNECTIONS || buffer.bytes + bytes > MAX_LABEL_BYTES {
            let Some(old) = buffer.entries.pop_back() else {
                break;
            };
            buffer.bytes -= old.bytes;
        }
        buffer.bytes += bytes;
        buffer.entries.push_front(Arc::new(Connection {
            id,
            at: wire::now(),
            target,
            transport,
            path,
            result,
            bytes,
        }));
        Some(id)
    }

    /// Preserve the exact original decision, and never resurrect an entry
    /// after a manual clear, eviction or start of another tunnel.
    pub(crate) fn udp_failed(&self, id: u64, reason: pagalink_contracts::Fault) {
        let mut buffer = self.buffer.lock().unwrap();
        if let Some(entry) = buffer
            .entries
            .iter_mut()
            .find(|e| e.id == id && e.transport == Transport::Udp)
        {
            Arc::make_mut(entry).result = Err(reason);
        }
    }

    /// Session histories cover VPN attempts. This lookup also covers the
    /// physical and blocked paths for which there is no VPN owner.
    pub fn latest_tcp(&self, target: &str) -> Option<Arc<Connection>> {
        self.latest_for(target, Transport::Tcp)
    }
    pub fn latest_for(&self, target: &str, transport: Transport) -> Option<Arc<Connection>> {
        self.buffer
            .lock()
            .unwrap()
            .entries
            .iter()
            .find(|e| e.transport == transport && e.target == target)
            .cloned()
    }

    /// Copy only references. Filtering and drawing never hold the writer lock.
    pub fn snapshot(&self) -> Vec<Arc<Connection>> {
        self.buffer
            .lock()
            .unwrap()
            .entries
            .iter()
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_failure_updates_its_own_entry_without_recreating_cleared_history() {
        let log = ConnectionLog::default();
        let id = log
            .record_tracked(
                log.begin(),
                "echo.test:443".into(),
                Transport::Udp,
                DialPath::default(),
                Ok(()),
            )
            .unwrap();
        let old = log.snapshot();
        log.record(
            log.begin(),
            "echo.test:443".into(),
            Transport::Tcp,
            DialPath::default(),
            Ok(()),
        );
        log.udp_failed(id, pagalink_contracts::Fault::AccessDenied);
        assert_eq!(old[0].result, Ok(()));
        assert_eq!(log.latest_tcp("echo.test:443").unwrap().result, Ok(()));
        assert_eq!(
            log.latest_for("echo.test:443", Transport::Udp)
                .unwrap()
                .result,
            Err(pagalink_contracts::Fault::AccessDenied)
        );
        log.clear();
        log.udp_failed(id, pagalink_contracts::Fault::Network);
        assert!(log.snapshot().is_empty());
    }

    #[test]
    fn history_is_bounded_newest_first_and_rejects_late_dials_after_clear() {
        let log = ConnectionLog::default();
        let add = |start, port| {
            log.record(
                start,
                format!("test.example:{port}"),
                Transport::Tcp,
                DialPath::default(),
                Ok(()),
            )
        };
        let old = log.begin();
        for port in 1..=MAX_CONNECTIONS + 2 {
            add(log.begin(), port);
        }
        assert!(log.latest_tcp("test.example:2").is_none());
        assert_eq!(log.latest_tcp("test.example:3").unwrap().id, 3);
        let snapshot = log.snapshot();
        assert_eq!(snapshot.len(), MAX_CONNECTIONS);
        assert_eq!(snapshot[0].id, MAX_CONNECTIONS as u64 + 2);
        assert_eq!(snapshot.last().unwrap().target, "test.example:3");
        log.clear();
        add(old, 80);
        assert!(log.snapshot().is_empty());
        add(log.begin(), 443);
        assert_eq!(log.snapshot()[0].target, "test.example:443");
        assert!(log.snapshot()[0].id > snapshot[0].id);
    }
}
