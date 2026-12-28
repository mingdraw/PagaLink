//! Desktop-only state, separate from login jobs and persisted VPN configurations.
mod install;
mod package;
mod release;

pub use install::confirm_launch;
pub use package::check_current_layout;
pub use release::RELEASES;
use release::{Check, Release};
use std::{fs::File, sync::Arc};
use tokio::{sync::watch, task::JoinSet};

type Result<T> = std::result::Result<T, &'static str>;
pub const BUSY: &str = "请先断开 VPN，等待网关检查和网卡组件操作完成后再安装。";

pub enum Command {
    Startup,
    Automatic(bool),
    Check,
    Dismiss,
    Download(String),
    Cancel,
    Install(String),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Phase {
    #[default]
    Idle,
    Checking,
    Available,
    Downloading(u8),
    Ready,
    Installing,
    Restarting,
}

#[derive(Clone)]
pub struct Status {
    pub automatic: bool,
    pub phase: Phase,
    pub release: Option<Arc<Release>>,
    pub prompt: bool,
    pub message: &'static str,
    pub error: bool,
}

impl Default for Status {
    fn default() -> Self {
        Self {
            automatic: true,
            phase: Phase::Idle,
            release: None,
            prompt: false,
            message: "",
            error: false,
        }
    }
}

#[cfg(any(test, all(feature = "visual-check", debug_assertions)))]
impl Status {
    pub fn preview() -> Self {
        Self {
            phase: Phase::Available,
            release: Some(Arc::new(release::preview())),
            prompt: true,
            ..Default::default()
        }
    }
}

pub enum Event {
    Checked(Check),
    Progress(u8),
    Downloaded(File),
    Prepared(install::Handoff),
}

pub struct Controller {
    pub status: Status,
    startup_checked: bool,
    automatic_check: bool,
    jobs: JoinSet<Result<Event>>,
    progress: watch::Receiver<u8>,
    archive: Option<File>,
    handoff: Option<install::Handoff>,
}

impl Controller {
    pub fn new(automatic: bool) -> Self {
        Self {
            status: Status {
                automatic,
                ..Default::default()
            },
            startup_checked: false,
            automatic_check: false,
            jobs: JoinSet::new(),
            progress: watch::channel(0).1,
            archive: None,
            handoff: None,
        }
    }

    fn phase(&mut self, phase: Phase, message: &'static str) {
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
        self.phase(phase, message);
        self.status.error = true;
    }

    pub fn handle(&mut self, command: Command, can_install: bool) {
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
                self.status.release = None;
                self.phase(Phase::Checking, "正在检查 GitHub 正式版…");
                self.jobs
                    .spawn(async { release::check().await.map(Event::Checked) });
            }
            Command::Download(tag) if phase == Phase::Available => {
                let Some(release) = self.status.release.clone().filter(|r| r.tag == tag) else {
                    return;
                };
                self.phase(Phase::Downloading(0), "");
                let (progress, rx) = watch::channel(0);
                self.progress = rx;
                self.jobs.spawn(async move {
                    package::current()?;
                    release::download(&release, progress)
                        .await
                        .map(Event::Downloaded)
                });
            }
            Command::Cancel if matches!(phase, Phase::Downloading(_) | Phase::Ready) => {
                // A new job set and progress receiver prevent an already-complete
                // result from a cancelled download from reappearing on the next try.
                self.jobs = JoinSet::new();
                self.archive = None;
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

    pub async fn next(&mut self) -> Result<Event> {
        if self.jobs.is_empty() {
            return std::future::pending().await;
        }
        tokio::select! {
            Some(result) = self.jobs.join_next() => result.unwrap_or(Err("更新任务中断，请重试。")),
            Ok(()) = self.progress.changed(), if matches!(self.status.phase,Phase::Downloading(_)) =>
                Ok(Event::Progress(*self.progress.borrow_and_update())),
        }
    }

    /// Return true only when an explicitly confirmed, verified update can exit normally.
    pub fn finish(&mut self, result: Result<Event>, can_install: bool) -> bool {
        match result {
            Err(message) => self.failed(message),
            Ok(Event::Checked(Check::Current)) => self.phase(Phase::Idle, "当前已是最新版本。"),
            Ok(Event::Checked(Check::Unpublished)) => {
                self.phase(Phase::Idle, "GitHub 暂未提供可用的正式版。")
            }
            Ok(Event::Checked(Check::Available(release))) => {
                self.phase(Phase::Available, "");
                self.status.release = Some(Arc::new(release));
                self.status.prompt = self.automatic_check && self.status.automatic;
            }
            Ok(Event::Progress(percent)) => self.phase(Phase::Downloading(percent), ""),
            Ok(Event::Downloaded(file)) => {
                self.archive = Some(file);
                self.phase(Phase::Ready, "下载完成，SHA-256 校验通过。");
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

    pub fn shutdown(&mut self) {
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
        updater.status = Status::preview();
        updater.handle(Command::Dismiss, true);
        assert!(!updater.status.prompt);
        updater.handle(Command::Download("v0.2.0".into()), true);
        assert!(updater.jobs.is_empty());
        updater.handle(Command::Download("v0.1.1".into()), true);
        assert_eq!(updater.jobs.len(), 1);
        updater.handle(Command::Cancel, true);
        assert!(updater.jobs.is_empty());
        assert_eq!(updater.status.phase, Phase::Available);
    }
    #[test]
    fn only_matching_confirmed_download_can_prepare_and_never_with_active_sessions() {
        let mut updater = Controller::new(true);
        updater.status = Status::preview();
        updater.finish(Ok(Event::Downloaded(tempfile::tempfile().unwrap())), false);
        updater.handle(Command::Install("v0.1.1".into()), false);
        assert_eq!(updater.status.message, BUSY);
        updater.handle(Command::Install("v0.1.2".into()), true);
        assert_eq!(updater.status.phase, Phase::Ready);
        assert!(updater.archive.is_some() && updater.jobs.is_empty());
        updater.handle(Command::Cancel, true);
        assert!(updater.archive.is_none());
    }
}
