//! Desktop-only state, separate from login jobs and persisted VPN configurations.
mod install;
mod package;
mod release;

pub use install::confirm_launch;
use package::Archive;
pub use package::check_current_layout;
use pagalink_app_core::update as api;
pub use pagalink_app_core::update::{Command, Driver, Phase, Progress};
pub use release::RELEASES;
use release::{Check, Release};
use std::sync::Arc;
use tokio::{sync::watch, task::JoinSet};

type Result<T> = std::result::Result<T, &'static str>;
pub const BUSY: &str = "请先断开 VPN，等待网关检查和网卡组件操作完成后再安装。";

type Status = api::Status<Release>;

#[cfg(any(test, all(feature = "visual-check", debug_assertions)))]
pub fn preview() -> api::Status {
    let mut controller = Controller::new(true);
    controller.finish(
        Ok(Event::Checked(Check::Available(release::preview()))),
        true,
    );
    api::Status {
        phase: Phase::Available,
        prompt: true,
        ..controller.status()
    }
}

pub enum Event {
    Checked(Check),
    Progress(Progress),
    Downloaded(Archive),
    Prepared(install::Handoff),
}

pub struct Controller {
    pub status: Status,
    display: Option<Arc<api::Release>>,
    startup_checked: bool,
    automatic_check: bool,
    jobs: JoinSet<Result<Event>>,
    progress: watch::Receiver<Progress>,
    archive: Option<Archive>,
    handoff: Option<install::Handoff>,
}

impl Controller {
    pub fn with_proxy(automatic: bool, use_system_proxy: bool) -> Self {
        Self {
            display: None,
            status: Status {
                automatic,
                use_system_proxy,
                ..Default::default()
            },
            startup_checked: false,
            automatic_check: false,
            jobs: JoinSet::new(),
            progress: watch::channel(Progress::default()).1,
            archive: None,
            handoff: None,
        }
    }

    #[cfg(any(test, all(feature = "visual-check", debug_assertions)))]
    pub fn new(automatic: bool) -> Self {
        Self::with_proxy(automatic, false)
    }

    fn phase(&mut self, phase: Phase, message: &'static str) {
        // Keep the displayed download size in sync without changing the trusted
        // full-package length used by verification and fallback.
        if let (Some(display), Some(full)) = (&mut self.display, &self.status.release) {
            let size = self.status.progress.map_or(full.size, |p| p.total);
            if display.size != size {
                Arc::make_mut(display).size = size;
            }
        }
        self.status.phase = phase;
        self.status.message = message;
        self.status.error = false;
        self.status.prompt = false;
    }

    fn failed(&mut self, message: &'static str) {
        let phase = if self.archive.is_some() {
            Phase::Ready
        } else if self.status.release.is_some() {
            Phase::Available
        } else {
            Phase::Idle
        };
        if !matches!(phase, Phase::Ready | Phase::Downloading(_)) {
            self.status.progress = None;
        }
        self.phase(phase, message);
        self.status.error = true;
    }
}

impl Driver for Controller {
    type Event = Result<Event>;

    fn status(&self) -> api::Status {
        api::Status {
            automatic: self.status.automatic,
            use_system_proxy: self.status.use_system_proxy,
            phase: self.status.phase,
            release: self.display.clone(),
            prompt: self.status.prompt,
            message: self.status.message,
            error: self.status.error,
            progress: self.status.progress,
        }
    }

    fn handle(&mut self, command: Command, can_install: bool) {
        let phase = self.status.phase;
        match command {
            Command::Automatic(enabled) => {
                self.status.automatic = enabled;
                if !enabled {
                    self.status.prompt = false;
                    if self.automatic_check && phase == Phase::Checking {
                        self.jobs = JoinSet::new();
                        self.phase(Phase::Idle, "");
                    }
                }
            }
            Command::UseSystemProxy(enabled) => {
                self.status.use_system_proxy = enabled;
            }
            Command::Dismiss => self.status.prompt = false,
            Command::Startup | Command::Check => {
                let startup = matches!(command, Command::Startup);
                if startup
                    && (std::mem::replace(&mut self.startup_checked, true)
                        || !self.status.automatic)
                {
                    return;
                }
                if !matches!(phase, Phase::Idle | Phase::Available) {
                    return;
                }
                self.automatic_check = startup;
                self.display = None;
                self.status.release = None;
                self.status.progress = None;
                let use_proxy = self.status.use_system_proxy;
                self.phase(
                    Phase::Checking,
                    if use_proxy {
                        "正在经系统代理检查 GitHub 正式版…"
                    } else {
                        "正在检查 GitHub 正式版…"
                    },
                );
                self.jobs
                    .spawn(async move { release::check(use_proxy).await.map(Event::Checked) });
            }
            Command::Download(tag) if phase == Phase::Available => {
                let Some(release) = self.status.release.clone().filter(|r| r.tag == tag) else {
                    return;
                };
                let initial = Progress {
                    percent: 0,
                    downloaded: 0,
                    total: release.size,
                    bytes_per_sec: 0,
                };
                self.status.progress = Some(initial);
                self.phase(Phase::Downloading(0), "");
                let (progress, rx) = watch::channel(initial);
                self.progress = rx;
                let use_proxy = self.status.use_system_proxy;
                self.jobs.spawn(async move {
                    let root = package::current()?;
                    release::download(&release, root, use_proxy, progress)
                        .await
                        .map(Event::Downloaded)
                });
            }
            Command::Cancel if matches!(phase, Phase::Downloading(_) | Phase::Ready) => {
                // A new job set and progress receiver prevent an already-complete
                // result from a cancelled download from reappearing on the next try.
                self.jobs = JoinSet::new();
                self.archive = None;
                self.status.progress = None;
                self.phase(Phase::Available, "已取消更新。");
            }
            Command::Install(tag) if phase == Phase::Ready => {
                if !self.status.release.as_ref().is_some_and(|r| r.tag == tag) {
                    return;
                }
                if !can_install {
                    self.failed(BUSY);
                    return;
                }
                let Some(file) = self.archive.as_ref().and_then(|f| f.try_clone().ok()) else {
                    self.failed("无法读取已下载的安装包，请取消后重新下载。");
                    return;
                };
                self.phase(Phase::Installing, "正在验证应用和插件，验证通过后将重启…");
                self.jobs
                    .spawn(async move { install::prepare(file, tag).await.map(Event::Prepared) });
            }
            _ => {}
        }
    }

    async fn next(&mut self) -> Result<Event> {
        if self.jobs.is_empty() {
            return std::future::pending().await;
        }
        tokio::select! {
            Some(result) = self.jobs.join_next() => result.unwrap_or(Err("更新任务中断，请重试。")),
            Ok(()) = self.progress.changed(), if matches!(self.status.phase, Phase::Downloading(_)) =>
                Ok(Event::Progress(*self.progress.borrow_and_update())),
        }
    }

    /// Return true only when an explicitly confirmed, verified update can exit normally.
    fn finish(&mut self, result: Result<Event>, can_install: bool) -> bool {
        match result {
            Err(message) => {
                if self.status.phase == Phase::Installing
                    && self.archive.as_ref().is_some_and(|a| a.files.is_some())
                {
                    // A retry must not keep selecting a candidate that failed native preflight.
                    self.archive = None;
                    if let Some(release) = &mut self.status.release {
                        Arc::make_mut(release).incremental = None;
                    }
                }
                self.failed(message);
            }
            Ok(Event::Checked(Check::Current)) => {
                self.status.progress = None;
                self.phase(Phase::Idle, "当前已是最新版本。");
            }
            Ok(Event::Checked(Check::Unpublished)) => {
                self.status.progress = None;
                self.phase(Phase::Idle, "GitHub 暂未提供可用的正式版。");
            }
            Ok(Event::Checked(Check::Available(release))) => {
                self.status.progress = None;
                self.phase(Phase::Available, "");
                self.display = Some(Arc::new(api::Release {
                    tag: release.tag.clone(),
                    notes: release.notes.clone(),
                    size: release.size,
                    published_at: release.published_at.clone(),
                    truncated: release.truncated,
                }));
                self.status.release = Some(Arc::new(release));
                self.status.prompt = self.automatic_check && self.status.automatic;
            }
            Ok(Event::Progress(progress)) => {
                self.status.progress = Some(progress);
                self.phase(Phase::Downloading(progress.percent), "");
            }
            Ok(Event::Downloaded(file)) => {
                if let Some(release) = &self.status.release {
                    let prev_speed = self.status.progress.map_or(0, |p| p.bytes_per_sec);
                    let size = file.transferred.unwrap_or(release.size);
                    self.status.progress = Some(Progress {
                        percent: 100,
                        downloaded: size,
                        total: size,
                        bytes_per_sec: prev_speed,
                    });
                }
                let incremental = file.files.is_some();
                self.archive = Some(file);
                self.phase(
                    Phase::Ready,
                    if incremental {
                        "增量下载完成，已校验并复用未变文件。"
                    } else {
                        "下载完成，SHA-256 校验通过。"
                    },
                );
            }
            Ok(Event::Prepared(handoff)) if can_install => {
                self.handoff = Some(handoff);
                self.phase(Phase::Restarting, "正在关闭本机入口并重启…");
                return true;
            }
            Ok(Event::Prepared(_)) => self.failed(BUSY),
        }
        false
    }

    fn shutdown(&mut self) {
        self.jobs = JoinSet::new();
        self.archive = None;
        if let Some(handoff) = self.handoff.take()
            && handoff.commit().is_err()
        {
            eprintln!("PagaLink · 更新交接失败，原应用保持不变。");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn disabled_startup_is_once_and_does_not_block_manual_checks() {
        let mut updater = Controller::new(false);
        updater.handle(Command::Startup, true);
        updater.handle(Command::Automatic(true), true);
        updater.handle(Command::Startup, true);
        assert!(updater.jobs.is_empty());
        updater.handle(Command::Check, true);
        updater.handle(Command::Check, true);
        assert_eq!(updater.jobs.len(), 1);
        updater.handle(Command::Automatic(false), true);
        assert_eq!(updater.jobs.len(), 1);
        updater.shutdown(); // no runtime yield, no external request
    }
    #[tokio::test]
    async fn disabling_in_flight_startup_and_cancelling_download_discard_results() {
        let mut updater = Controller::new(true);
        updater.handle(Command::Startup, true);
        updater.handle(Command::Automatic(false), true);
        assert_eq!(updater.status.phase, Phase::Idle);
        assert!(updater.jobs.is_empty());
        updater.finish(
            Ok(Event::Checked(Check::Available(release::preview()))),
            true,
        );
        updater.handle(Command::Dismiss, true);
        assert!(!updater.status.prompt);
        updater.handle(Command::Download("v0.2.0".into()), true);
        assert!(updater.jobs.is_empty());
        updater.handle(Command::Download("v0.1.1".into()), true);
        assert_eq!(updater.jobs.len(), 1);
        updater.handle(Command::Cancel, true);
        assert!(updater.jobs.is_empty());
        assert_eq!(updater.status.phase, Phase::Available);
        assert!(updater.status.progress.is_none());
    }
    #[test]
    fn displayed_size_tracks_incremental_progress_and_full_retry() {
        let mut updater = Controller::new(true);
        let release = release::preview();
        let full = release.size;
        updater.finish(Ok(Event::Checked(Check::Available(release))), true);
        for size in [128, full, 128] {
            let progress = Progress {
                total: size,
                ..Progress::default()
            };
            updater.finish(Ok(Event::Progress(progress)), true);
            assert_eq!(updater.status().release.unwrap().size, size);
            assert_eq!(updater.status.release.as_ref().unwrap().size, full);
        }
        updater.handle(Command::Cancel, true);
        assert_eq!(updater.status().release.unwrap().size, full);
    }
    #[test]
    fn only_matching_confirmed_download_can_prepare_and_never_with_active_sessions() {
        let mut updater = Controller::new(true);
        updater.finish(
            Ok(Event::Checked(Check::Available(release::preview()))),
            true,
        );
        updater.finish(
            Ok(Event::Downloaded(tempfile::tempfile().unwrap().into())),
            false,
        );
        updater.handle(Command::Install("v0.1.1".into()), false);
        assert_eq!(updater.status.message, BUSY);
        updater.handle(Command::Install("v0.1.2".into()), true);
        assert_eq!(updater.status.phase, Phase::Ready);
        assert!(updater.archive.is_some() && updater.jobs.is_empty());
        updater.handle(Command::Cancel, true);
        assert!(updater.archive.is_none());
    }
    #[test]
    fn toggling_system_proxy_preserves_ready_archive() {
        let mut updater = Controller::with_proxy(true, false);
        assert!(!updater.status().use_system_proxy);
        updater.finish(
            Ok(Event::Checked(Check::Available(release::preview()))),
            true,
        );
        updater.finish(
            Ok(Event::Downloaded(tempfile::tempfile().unwrap().into())),
            true,
        );
        updater.handle(Command::UseSystemProxy(true), true);
        assert!(updater.status().use_system_proxy);
        assert_eq!(updater.status.phase, Phase::Ready);
        assert!(updater.archive.is_some());
        updater.handle(Command::UseSystemProxy(false), true);
        assert!(!updater.status().use_system_proxy);
        assert_eq!(updater.status.phase, Phase::Ready);
        assert!(updater.archive.is_some());
    }
}
