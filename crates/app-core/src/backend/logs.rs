//! Daily, local-only support logs. Only write values from the closed set of
//! session counters, states and sanitized faults. Never capture subprocess IO.
use super::{ProfileStatus, View};
use pagalink_contracts::{
    Fault, Profile, Protocol, Transport, Uuid,
    wire::{
        ATrustTcpClose, ATrustTcpPath, ATrustTcpReply, ATrustTcpReport, ATrustTcpState,
        ChallengeKind,
    },
};
use sha2::{Digest, Sha256};
use std::{
    collections::VecDeque,
    fs::{self, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    time::Duration,
};
use time::{Date, Month, OffsetDateTime};

const DAY: u64 = 86_400;
const RETAIN: i64 = 7;
const MAX_PENDING: usize = 128;
const MOBILE_PENDING: usize = 32;
const MOBILE_LINE: usize = 1024;
const MOBILE_DAILY: u64 = 1024 * 1024;

// A profile ID once doubled as a terminal ID. Keep it and the user-supplied
// alias out of folder names, even when users share a whole project folder.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Folder(u64);

impl Folder {
    pub fn of(profile: &Profile) -> Self {
        let gateway = profile.address().map(|g| g.to_string()).unwrap_or_default();
        let hash = Sha256::new()
            .chain_update(profile.id.as_bytes())
            .chain_update(profile.protocol.label().as_bytes())
            .chain_update(gateway.as_bytes())
            .finalize();
        Self(u64::from_be_bytes(hash[..8].try_into().unwrap()))
    }

    pub fn name(self) -> String {
        format!("vpn-{:016x}", self.0)
    }
}

fn real_folder(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    let created = {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(path)
    };
    #[cfg(not(unix))]
    let created = fs::create_dir(path);
    match created {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
        other => other?,
    }
    if !path.symlink_metadata()?.is_dir() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(())
}

pub fn folder(root: &Path, profile: Option<Folder>) -> io::Result<PathBuf> {
    real_folder(root)?;
    let Some(id) = profile else {
        return Ok(root.to_owned());
    };
    let path = root.join(id.name());
    real_folder(&path)?;
    Ok(path)
}

fn log_day(filename: &str) -> Option<Date> {
    let mut parts = filename.strip_suffix(".log")?.split('-');
    let year = parts.next()?.parse().ok()?;
    let month = Month::try_from(parts.next()?.parse::<u8>().ok()?).ok()?;
    let day = parts.next()?.parse().ok()?;
    let date = Date::from_calendar_date(year, month, day).ok()?;
    (filename == format!("{date}.log")).then_some(date)
}

// Include former projects. Never recursively delete directories, follow
// links, or remove unrelated files the user may have put next to a log.
fn prune(root: &Path, today: Date) -> io::Result<()> {
    real_folder(root)?;
    let mut error = None;
    for item in fs::read_dir(root)? {
        let item = item?;
        let filename = item.file_name();
        let Some(key) = filename.to_str().and_then(|s| s.strip_prefix("vpn-")) else {
            continue;
        };
        if key.len() != 16
            || !key.bytes().all(|b| b.is_ascii_hexdigit())
            || !item.file_type()?.is_dir()
        {
            continue;
        }
        let result = (|| -> io::Result<()> {
            for entry in fs::read_dir(item.path())? {
                let entry = entry?;
                if let Some(date) = entry.file_name().to_str().and_then(log_day)
                    && (today - date).whole_days() >= RETAIN
                    && entry.file_type()?.is_file()
                {
                    fs::remove_file(entry.path())?;
                }
            }
            Ok(())
        })();
        if let Err(e) = result {
            error = Some(e);
        }
    }
    error.map_or(Ok(()), Err)
}

fn append(
    root: &Path,
    profile: Folder,
    at: OffsetDateTime,
    line: &str,
    mobile: bool,
) -> io::Result<()> {
    let path = folder(root, Some(profile))?.join(format!("{}.log", at.date()));
    if let Ok(meta) = path.symlink_metadata()
        && !meta.is_file()
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if file.metadata()?.nlink() != 1 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
    }
    let (hour, minute, second) = at.to_hms();
    let record = format!("{}T{hour:02}:{minute:02}:{second:02}Z  {line}\n", at.date());
    // A full day's quota is not a transient I/O failure. Do not keep the
    // record in memory for a retry. UTC rollover starts a fresh file.
    if mobile && file.metadata()?.len().saturating_add(record.len() as u64) > MOBILE_DAILY {
        return Ok(());
    }
    file.write_all(record.as_bytes())
}

#[derive(Clone, Copy)]
pub(super) enum Probe {
    Gateway(Option<Fault>),
    Route {
        unified: bool,
        transport: Transport,
        result: pagalink_contracts::Result<Duration>,
    },
    Mapping(pagalink_contracts::Result<Duration>),
}

impl Probe {
    fn describe(self) -> String {
        let (kind, result) = match self {
            Self::Gateway(None) => return "网关检查成功".into(),
            Self::Gateway(err) => return format!("网关检查失败{}", fault(err)),
            Self::Route {
                unified,
                transport,
                result,
            } => {
                let scope = if unified {
                    "统一路由"
                } else {
                    "指定 VPN"
                };
                (format!("{scope} {} 验证", transport.label()), result)
            }
            Self::Mapping(result) => ("TCP 映射检查".to_owned(), result),
        };
        match result {
            Ok(elapsed) => format!("{kind}成功  {} ms", elapsed.as_millis()),
            Err(e) => format!("{kind}失败{}", fault(Some(e))),
        }
    }
}

#[derive(Default)]
pub(super) struct Journal {
    mobile: bool,
    day: Option<u64>,
    retry_at: Option<u64>,
    // Only sanitized entries are buffered. Stop retrying after seven days.
    backlog: VecDeque<(Folder, OffsetDateTime, String)>,
    // The controller publishes immediately after collecting each probe.
    pub(super) pending: Option<(Uuid, Probe)>,
}

fn login_changed(before: Option<&ProfileStatus>, after: &ProfileStatus) -> bool {
    before.is_none_or(|old| {
        old.id != after.id
            || old.phase != after.phase
            || old.error != after.error
            || old.attempts != after.attempts
            || old.authenticated != after.authenticated
            || old.login_path != after.login_path
            || old.challenge.as_ref().map(|x| x.id) != after.challenge.as_ref().map(|x| x.id)
    })
}

fn fault(error: Option<impl std::fmt::Display>) -> String {
    error.map(|err| format!("  错误={err}")).unwrap_or_default()
}

fn atrust_tcp(report: &ATrustTcpReport) -> String {
    use ATrustTcpState::*;
    let path = match report.path {
        ATrustTcpPath::Unselected => "未拨号",
        ATrustTcpPath::NativeName => "原生域名 ATYP=03 地址伪装=默认",
        ATrustTcpPath::FakeIpName => "原生域名 ATYP=03 地址伪装=开启",
        ATrustTcpPath::NativeStatic => "原生应用 静态 DNS → IPv4 ATYP=01 地址伪装=关闭",
        ATrustTcpPath::NativeDns => "原生应用 隧道 DNS → IPv4 ATYP=01 地址伪装=关闭",
        ATrustTcpPath::TunnelDns => "隧道 DNS → IPv4 ATYP=01",
        ATrustTcpPath::StaticDns => "静态 DNS → IPv4 ATYP=01",
    };
    let state = match report.state {
        SelectionFailed => "解析或授权失败",
        NodeFailed => "节点连接失败",
        InitFailed => "初始化失败",
        AddressFailed => "目标帧发送失败",
        AuthorizationFailed => "节点授权回执失败",
        ConnectFailed => "目标建连失败",
        Connected => "已建连",
        LocalClosed => "本地关闭",
        PeerClosed => "对端关闭",
        Interrupted => "通道中断",
        InvalidFrame => "帧异常",
    };
    let mut line = format!(
        "aTrust TCP #{}  {path}  {state}  耗时={}ms",
        report.sequence, report.elapsed_ms
    );
    if let Some(opened) = report.opened_ms {
        let status = match report.reply {
            None => "待判定",
            Some(ATrustTcpReply::Short) => "短回执",
            Some(ATrustTcpReply::Bound) => "完整回执",
            Some(ATrustTcpReply::Reusable) => "完整回执带复用标志",
        };
        let up = if report.uploaded { "已发送" } else { "无" };
        let reply = report
            .first_reply_ms
            .map_or_else(|| "未收到".to_owned(), |n| format!("{n}ms"));
        line.push_str(&format!(
            "  建连={opened}ms  回执={status}  上行={up}  首个业务回包={reply}"
        ));
        if report.upload_eof {
            line.push_str("  本地上行已结束");
        }
    }
    if let Some(frames) = report.frames {
        let outgoing = if frames.sent_empty {
            "已发送"
        } else {
            "未发送"
        };
        let wait = report
            .opened_ms
            .unwrap_or(report.elapsed_ms)
            .saturating_sub(frames.status_wait_started_ms);
        line.push_str(&format!("  等待建连回执={wait}ms  建连前空帧={outgoing}"));
        if let Some(ms) = frames.first_upload_ms {
            line.push_str(&format!("  首次业务上行={ms}ms"));
        }
        if frames.received_empty {
            line.push_str("  收到下行空帧");
        }
        if let Some(close) = frames.peer_close {
            line.push_str(match close {
                ATrustTcpClose::Frame => "  收到隧道关闭帧",
                ATrustTcpClose::TlsNotify => "  收到外层 TLS 关闭通知",
            });
        }
    }
    line
}

fn tunnel(status: pagalink_tun::Status) -> &'static str {
    use pagalink_tun::Status::*;
    match status {
        Off => "停用",
        Authorizing => "启动中",
        Recovering => "唤醒后恢复中",
        Running => "仅 VPN 流量",
        Full => "全部流量",
        Failed(_) => "启动失败",
        Fallback(_) => "已回退到仅 VPN 流量",
    }
}

impl Journal {
    pub(super) fn maintenance_due(&self, now: u64) -> bool {
        self.day != Some(now / DAY) || self.retry_at.is_some_and(|retry| now >= retry)
    }

    fn write(&mut self, root: &Path, key: Folder, at: OffsetDateTime, line: String) {
        let line = if self.mobile && line.len() > MOBILE_LINE {
            line[..line.floor_char_boundary(MOBILE_LINE)].to_owned()
        } else {
            line
        };
        if self.backlog.iter().any(|(id, _, _)| *id == key)
            || append(root, key, at, &line, self.mobile).is_err()
        {
            let limit = if self.mobile {
                MOBILE_PENDING
            } else {
                MAX_PENDING
            };
            while self.backlog.len() >= limit {
                self.backlog.pop_front();
            }
            self.backlog.push_back((key, at, line));
        }
    }

    // Called only by the control worker, never on the GUI or packet path.
    pub(super) fn update(&mut self, old: &View, view: &View, now: u64) -> bool {
        self.mobile = view.capabilities == crate::Capabilities::MOBILE;
        let Ok(at) = OffsetDateTime::from_unix_timestamp(now as i64) else {
            return true;
        };
        let first = self.day != Some(now / DAY);
        if self.maintenance_due(now) {
            self.day = Some(now / DAY);
            self.retry_at = prune(&view.log_root, at.date())
                .is_err()
                .then_some(now + 60);
            for (key, when, line) in std::mem::take(&mut self.backlog) {
                if (at.date() - when.date()).whole_days() < RETAIN {
                    self.write(&view.log_root, key, when, line);
                }
            }
        }
        let reconfigured = old.version != view.version;
        if reconfigured {
            for profile in &old.config.profiles {
                let key = Folder::of(profile);
                let replacement = view.config.profiles.iter().find(|p| p.id == profile.id);
                if replacement.map(Folder::of) != Some(key) {
                    let reason = if replacement.is_some() {
                        "已更换网关或协议"
                    } else {
                        "VPN 已移除"
                    };
                    let disconnected = if old.phase(profile.id).active() {
                        "已断开连接  "
                    } else {
                        ""
                    };
                    self.write(&view.log_root, key, at, format!("{disconnected}{reason}"));
                }
            }
        }
        let check = self.pending.take();
        for profile in &view.config.profiles {
            let id = profile.id;
            let key = std::cell::LazyCell::new(|| Folder::of(profile));
            let new_gateway = reconfigured
                && !old
                    .config
                    .profiles
                    .iter()
                    .any(|p| p.id == id && Folder::of(p) == *key);
            let before = old.sessions.get(&id).filter(|_| !new_gateway);
            let current = view.sessions.get(&id);
            let mut record = |msg: String| self.write(&view.log_root, *key, at, msg);
            let opened = first || new_gateway;
            if opened {
                record(format!(
                    "PagaLink {}  {}/{}  {}  {}",
                    crate::version_label(),
                    std::env::consts::OS,
                    std::env::consts::ARCH,
                    profile.protocol.label(),
                    view.phase_label(id)
                ));
            }
            if let Some((owner, probe)) = check
                && owner == id
            {
                record(probe.describe());
            }
            if let Some(err) = view.start_errors.get(&id)
                && old.start_errors.get(&id) != Some(err)
            {
                record(format!("启动连接失败  {err}"));
            }
            let Some(s) = current else {
                if before.is_some() {
                    record("已断开连接".into());
                }
                continue;
            };
            let login = opened || login_changed(before, s);
            let synced = before
                .and_then(|old| old.snapshot.as_ref())
                .map(|x| x.revision)
                != s.snapshot.as_ref().map(|x| x.revision);
            if login || synced {
                let revision = s.snapshot.as_ref().map_or(0, |snap| snap.revision);
                let details = if login {
                    View::attempt(s)
                } else {
                    format!("同步 {} 项授权  已建立 {} 次连接", s.last_grants, s.opened)
                };
                let mut msg = format!(
                    "{}  {details}  资源版本={revision}  重连={}  活动连接={}  发送={}B  接收={}B{}",
                    view.phase_label(id),
                    s.attempts,
                    s.flows,
                    s.sent,
                    s.received,
                    fault(view.session_error(s))
                );
                if let Some(challenge) = &s.challenge {
                    msg.push_str("  ");
                    if matches!(challenge.kind, ChallengeKind::Demo) {
                        msg.push_str("模拟验证");
                    } else {
                        msg.push_str(
                            &View::sms_receipt(s).unwrap_or_else(|| challenge.kind.label().into()),
                        );
                    }
                }
                if login
                    && profile.protocol == Protocol::ATrust
                    && let Some(summary) = super::terminal::login_summary(s)
                {
                    msg.push_str("  ");
                    msg.push_str(&summary);
                }
                record(msg);
            }
            if view.capabilities.supports_tunnel
                && s.phase.active()
                && (opened || old.tun != view.tun || before.is_none_or(|prev| prev.id != s.id))
            {
                record(format!("虚拟网卡  {}", tunnel(view.tun)));
            }
            if let Some(retry) = s.derp_retry
                && (opened
                    || before.filter(|p| p.id == s.id).and_then(|p| p.derp_retry) != Some(retry))
            {
                record(retry.to_string());
            }
            if profile.protocol == Protocol::ATrust
                && let Some(reports) = s.atrust_tcp.as_deref()
                && before
                    .filter(|p| p.id == s.id)
                    .and_then(|p| p.atrust_tcp.as_deref())
                    != Some(reports)
            {
                for report in reports {
                    record(atrust_tcp(report));
                }
            }
            // A burst of connections with the same result creates only one
            // entry. No host, address, target hash or request body is logged.
            if let Some(tcp) = s.last_tcp
                && tcp.changed_outcome(before.filter(|p| p.id == s.id).and_then(|p| p.last_tcp))
            {
                record(format!(
                    "{}  TCP {}  {} ms{}",
                    if tcp.unified {
                        "统一路由"
                    } else {
                        "指定 VPN"
                    },
                    if tcp.result.is_ok() {
                        "成功"
                    } else {
                        "失败"
                    },
                    tcp.elapsed.as_millis(),
                    fault(tcp.result.err())
                ));
            }
        }
        if !self.backlog.is_empty() {
            self.retry_at.get_or_insert(now + 60);
        }
        self.retry_at.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::ready_status;
    use pagalink_contracts::{Phase, Profile, Protocol, wire::Challenge};
    use std::sync::Arc;

    fn fixture(dir: &Path) -> (View, Uuid, Uuid) {
        let mut view = View {
            log_root: dir.join("logs"),
            ..View::default()
        };
        let mut a = Profile::demo(false);
        let mut b = Profile::demo(true);
        a.alias = "private-label/../".into();
        a.gateway = "https://internal.example".into();
        a.username = "private-user".into();
        a.realm = "private-realm".into();
        a.protocol = Protocol::ATrust;
        b.protocol = Protocol::EasyConnect;
        let ids = (a.id, b.id);
        view.config_mut().profiles.extend([a, b]);
        (view, ids.0, ids.1)
    }

    fn key(view: &View, id: Uuid) -> Folder {
        Folder::of(view.config.profiles.iter().find(|p| p.id == id).unwrap())
    }

    fn day_file(view: &View, id: Uuid, now: u64) -> PathBuf {
        let day = OffsetDateTime::from_unix_timestamp(now as i64)
            .unwrap()
            .date();
        view.log_root
            .join(key(view, id).name())
            .join(format!("{day}.log"))
    }

    #[test]
    fn mobile_limits_retries_and_daily_bytes_per_vpn_without_splitting_utf8() {
        let dir = tempfile::tempdir().unwrap();
        let (mut view, a, b) = fixture(dir.path());
        view.capabilities = crate::Capabilities::MOBILE;
        let first = 1_735_689_600;
        let mut journal = Journal::default();
        assert!(!journal.update(&View::default(), &view, first));
        let file = day_file(&view, a, first);
        let other = day_file(&view, b, first);
        OpenOptions::new()
            .write(true)
            .open(&file)
            .unwrap()
            .set_len(MOBILE_DAILY)
            .unwrap();
        let at = OffsetDateTime::from_unix_timestamp(first as i64).unwrap();
        let len = other.metadata().unwrap().len();
        journal.write(&view.log_root, key(&view, a), at, "跳过".into());
        journal.write(&view.log_root, key(&view, b), at, "写入".into());
        assert_eq!(file.metadata().unwrap().len(), MOBILE_DAILY);
        assert!(other.metadata().unwrap().len() > len);
        assert!(journal.backlog.is_empty());
        assert!(!journal.update(&view, &view, first + DAY));
        assert!(day_file(&view, a, first + DAY).metadata().unwrap().len() > 0);
        for _ in 0..MAX_PENDING {
            journal.write(&file, key(&view, a), at, "日志".repeat(1000));
        }
        assert_eq!(journal.backlog.len(), MOBILE_PENDING);
        assert!(
            journal
                .backlog
                .iter()
                .all(|(_, _, line)| line.len() <= MOBILE_LINE && line.capacity() <= MOBILE_LINE)
        );
    }

    #[test]
    fn a_relay_refusal_is_redacted_deduplicated_and_local_to_one_session() {
        use pagalink_contracts::{
            ConnectionOptions,
            wire::{DerpFailure, DerpRetry},
        };
        let dir = tempfile::tempdir().unwrap();
        let (mut view, a, b) = fixture(dir.path());
        let p = &mut view.config_mut().profiles[0];
        p.protocol = Protocol::Tailscale;
        p.realm.clear();
        p.options = ConnectionOptions::Tailnet {
            headscale: true,
            accept_routes: false,
        };
        let at = 1_735_689_600;
        let mut journal = Journal::default();
        let mut status = ready_status(a, 1, vec![]);
        status.derp_retry = Some(DerpRetry {
            failure: DerpFailure::Http(403),
            failures: 1,
            wait_seconds: 30,
        });
        view.sessions.insert(a, status);
        view.sessions.insert(b, ready_status(b, 1, vec![]));
        assert!(!journal.update(&View::default(), &view, at));
        assert!(!journal.update(&view, &view, at + 2));
        let log = fs::read_to_string(day_file(&view, a, at)).unwrap();
        for text in [log, view.report()] {
            assert_eq!(text.matches("HTTP 403").count(), 1);
            assert!(text.contains("暂停重试 30 秒"));
            assert!(!text.contains("internal.example") && !text.contains("private-"));
        }
        assert!(
            !fs::read_to_string(day_file(&view, b, at))
                .unwrap()
                .contains("DERP")
        );
    }

    #[test]
    fn atrust_tcp_logs_only_the_changed_session_batch_without_targets() {
        let dir = tempfile::tempdir().unwrap();
        let (mut view, a, b) = fixture(dir.path());
        let at = 1_735_689_600;
        let mut journal = Journal::default();
        let mut status = ready_status(a, 1, vec![]);
        let event = ATrustTcpReport {
            sequence: 1,
            path: ATrustTcpPath::NativeName,
            state: ATrustTcpState::PeerClosed,
            elapsed_ms: 94,
            opened_ms: Some(43),
            reply: Some(ATrustTcpReply::Short),
            first_reply_ms: None,
            uploaded: true,
            upload_eof: false,
            frames: None,
        };
        status.atrust_tcp = Some(Arc::from([
            event,
            ATrustTcpReport {
                sequence: 2,
                path: ATrustTcpPath::TunnelDns,
                state: ATrustTcpState::LocalClosed,
                reply: Some(ATrustTcpReply::Bound),
                first_reply_ms: Some(80),
                upload_eof: true,
                frames: Some(pagalink_contracts::wire::ATrustTcpFrames {
                    status_wait_started_ms: 32,
                    sent_empty: true,
                    received_empty: false,
                    first_upload_ms: Some(50),
                    peer_close: None,
                }),
                ..event
            },
            ATrustTcpReport {
                sequence: 3,
                path: ATrustTcpPath::FakeIpName,
                reply: Some(ATrustTcpReply::Reusable),
                frames: Some(pagalink_contracts::wire::ATrustTcpFrames {
                    status_wait_started_ms: 20,
                    sent_empty: false,
                    received_empty: true,
                    first_upload_ms: Some(47),
                    peer_close: Some(ATrustTcpClose::Frame),
                }),
                ..event
            },
        ]));
        view.sessions.insert(a, status);
        view.sessions.insert(b, ready_status(b, 1, vec![]));
        assert!(!journal.update(&View::default(), &view, at));
        assert!(!journal.update(&view, &view, at + 1));
        let log = fs::read_to_string(day_file(&view, a, at)).unwrap();
        assert_eq!(log.matches("aTrust TCP #").count(), 3);
        assert!(log.contains("原生域名 ATYP=03 地址伪装=开启  对端关闭"));
        assert!(log.contains("回执=完整回执带复用标志"));
        assert!(log.contains("原生域名 ATYP=03 地址伪装=默认  对端关闭"));
        assert!(log.contains("上行=已发送  首个业务回包=未收到"));
        assert!(log.contains("隧道 DNS → IPv4 ATYP=01  本地关闭"));
        assert!(log.contains("首个业务回包=80ms  本地上行已结束"));
        assert_eq!(log.matches("建连前空帧=").count(), 2);
        assert!(log.contains("等待建连回执=11ms  建连前空帧=已发送  首次业务上行=50ms"));
        assert!(log.contains("建连前空帧=未发送  首次业务上行=47ms  收到下行空帧  收到隧道关闭帧"));
        assert!(!log.contains("外层 TLS 关闭通知"));
        assert!(!log.contains("internal.example") && !log.contains("private-"));
        assert!(
            !fs::read_to_string(day_file(&view, b, at))
                .unwrap()
                .contains("aTrust TCP #")
        );
    }

    #[test]
    fn atrust_login_outcome_is_logged_once_even_if_resources_refresh() {
        let dir = tempfile::tempdir().unwrap();
        let (mut view, a, _) = fixture(dir.path());
        let at = 1_735_689_600;
        let mut journal = Journal::default();
        let mut status = ready_status(a, 1, vec![]);
        status.login_path = Some(pagalink_contracts::wire::LoginPath::SmsVerified);
        status.flows = 2;
        view.sessions.insert(a, status);
        assert!(!journal.update(&View::default(), &view, at));
        let previous = view.clone();
        let status = view.sessions.get_mut(&a).unwrap();
        Arc::make_mut(status.snapshot.as_mut().unwrap()).revision += 1;
        assert!(!journal.update(&previous, &view, at + 30));
        let log = fs::read_to_string(day_file(&view, a, at)).unwrap();
        assert_eq!(log.matches("本次已完成短信验证").count(), 1);
        assert_eq!(log.matches("最近一次登录").count(), 1);
        assert_eq!(log.matches("活动连接=2").count(), 2);
        assert_eq!(log.matches("资源版本=").count(), 2);
        assert!(!view.report().contains("终端授信"));
    }

    #[test]
    fn journals_are_private_per_vpn_and_append_on_restart() {
        let dir = tempfile::tempdir().unwrap();
        let (mut view, a, b) = fixture(dir.path());
        let at = 1_735_689_600;
        let mut journal = Journal::default();
        let q = Uuid::new_v4();
        let mut s = ready_status(a, 1, vec![]);
        s.phase = Phase::Waiting;
        s.authenticated = false;
        s.challenge = Some(Arc::new(Challenge {
            id: q,
            kind: ChallengeKind::ATrustSms {
                custom: true,
                previous: false,
                status: 200,
            },
            expires_at: at + 120,
            image: b"private-answer".to_vec(),
        }));
        view.sessions.insert(a, s);
        view.start_errors.insert(b, Fault::GatewayTimeout);
        assert!(!journal.update(&View::default(), &view, at));
        let file_a = day_file(&view, a, at);
        let file_b = day_file(&view, b, at);
        let read = |p: &Path| fs::read_to_string(p).unwrap();
        let first = read(&file_a);
        assert!(first.contains("HTTP 200") && first.contains("aTrust"));
        assert!(first.contains("暂无网关回执") && first.contains("本次需短信验证"));
        assert!(!first.contains("EasyConnect") && !first.contains("启动连接失败"));
        for hidden in [
            "private-",
            "internal.example",
            &a.to_string(),
            &q.to_string(),
        ] {
            assert!(!first.contains(hidden));
        }
        let second = read(&file_b);
        assert!(second.contains("EasyConnect") && second.contains("启动连接失败"));
        assert!(!second.contains("HTTP 200") && !second.contains("aTrust"));
        let mut renamed = view.clone();
        renamed.version += 1;
        renamed.config_mut().profiles[0].alias = "other".into();
        assert!(!journal.update(&view, &renamed, at + 5));
        assert_eq!(read(&file_a), first);
        journal.pending = Some((
            b,
            Probe::Route {
                unified: true,
                transport: Transport::Tcp,
                result: Err(Fault::NoRoute),
            },
        ));
        assert!(!journal.update(&renamed, &renamed, at + 6));
        assert!(read(&file_b).contains("统一路由 TCP 验证失败"));
        journal.pending = Some((
            b,
            Probe::Route {
                unified: false,
                transport: Transport::Udp,
                result: Ok(Duration::from_millis(14)),
            },
        ));
        assert!(!journal.update(&renamed, &renamed, at + 7));
        assert!(read(&file_b).contains("指定 VPN UDP 验证成功  14 ms"));
        assert_eq!(read(&file_a), first);
        assert!(!Journal::default().update(&View::default(), &renamed, at + 10));
        let later = read(&file_a);
        assert!(later.starts_with(&first) && later.len() > first.len());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for path in [&view.log_root, file_a.parent().unwrap(), &file_a] {
                assert_eq!(fs::metadata(path).unwrap().permissions().mode() & 0o077, 0);
            }
        }
    }

    #[test]
    fn changed_gateways_get_separate_logs_and_close_the_previous_record() {
        let dir = tempfile::tempdir().unwrap();
        let (mut original, a, _) = fixture(dir.path());
        let at = 1_735_689_600;
        original.sessions.insert(a, ready_status(a, 1, vec![]));
        let mut journal = Journal::default();
        assert!(!journal.update(&View::default(), &original, at));
        let first = day_file(&original, a, at);
        let mut next = original.clone();
        next.version += 1;
        next.config_mut().profiles[0].gateway = "https://INTERNAL.example:443/".into();
        assert_eq!(first, day_file(&next, a, at));
        next.config_mut().profiles[0].gateway = "https://other.example".into();
        let second = day_file(&next, a, at);
        assert_ne!(first, second);
        assert!(!journal.update(&original, &next, at + 1));
        let mut removed = next.clone();
        removed.version += 1;
        removed.sessions.remove(&a);
        removed.config_mut().profiles.remove(0);
        assert!(!journal.update(&next, &removed, at + 2));
        let old_text = fs::read_to_string(&first).unwrap();
        let new_text = fs::read_to_string(&second).unwrap();
        assert!(old_text.contains("已更换网关或协议") && !old_text.contains("VPN 已移除"));
        assert!(new_text.contains("已断开连接  VPN 已移除") && !new_text.contains("other.example"));
    }

    #[test]
    fn rollover_prunes_only_our_dated_logs_including_old_projects() {
        let dir = tempfile::tempdir().unwrap();
        let (mut view, a, b) = fixture(dir.path());
        let first = 1_735_689_600 - 5 * DAY; // cross a calendar year boundary
        let mut journal = Journal::default();
        assert!(!journal.update(&View::default(), &view, first));
        let old_b = day_file(&view, b, first);
        let old = view.clone();
        view.config_mut().profiles.pop();
        view.version += 1;
        assert!(!journal.update(&old, &view, first + 1));
        let unrelated = view.log_root.join("other");
        fs::create_dir(&unrelated).unwrap();
        let extras = [
            unrelated.join("2011-01-01.log"),
            old_b.with_file_name("2021-02-29.log"),
            day_file(&view, a, first).with_file_name("2020-01-02.log.bak"),
        ];
        for file in &extras {
            fs::write(file, b"keep").unwrap();
        }
        for i in 1..10 {
            let today = first + i * DAY;
            assert!(!journal.maintenance_due(today - 1));
            assert!(journal.maintenance_due(today));
            assert!(!journal.update(&view, &view, today));
            assert_eq!(old_b.exists(), i < 7);
        }
        for i in 0..10 {
            assert_eq!(day_file(&view, a, first + i * DAY).exists(), i >= 3);
        }
        assert!(extras.iter().all(|p| p.exists()));
        assert!(!Journal::default().update(&View::default(), &view, first + 22 * DAY));
        assert!(!day_file(&view, a, first + 9 * DAY).exists());
    }

    #[cfg(unix)]
    #[test]
    fn linked_paths_are_neither_written_nor_pruned_and_failure_is_retried() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let (view, a, b) = fixture(dir.path());
        let at = 1_735_689_600;
        let mut journal = Journal::default();
        let root = folder(&view.log_root, None).unwrap();
        let outside = dir.path().join("outside");
        fs::create_dir(&outside).unwrap();
        let keep = outside.join("2020-01-01.log");
        fs::write(&keep, b"keep").unwrap();
        let link_a = root.join(key(&view, a).name());
        symlink(&outside, &link_a).unwrap();
        let file_b = day_file(&view, b, at);
        folder(&root, Some(key(&view, b))).unwrap();
        symlink(&keep, &file_b).unwrap();
        assert!(journal.update(&View::default(), &view, at));
        journal.pending = Some((a, Probe::Gateway(Some(Fault::GatewayTimeout))));
        assert!(journal.update(&view, &view, at + 2));
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 1);
        assert_eq!(fs::read(&keep).unwrap(), b"keep");
        assert!(!journal.maintenance_due(at + 5));
        fs::remove_file(link_a).unwrap();
        fs::remove_file(&file_b).unwrap();
        assert!(journal.maintenance_due(at + 60));
        assert!(!journal.update(&view, &view, at + 60));
        assert!(day_file(&view, a, at).exists() && file_b.exists());
        let recovered = fs::read_to_string(day_file(&view, a, at)).unwrap();
        assert!(recovered.contains("00:00:02Z  网关检查失败"));
        assert!(journal.backlog.is_empty());
    }
}
