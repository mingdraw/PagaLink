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
use release::{Check, PluginCatalog, Release};
use std::sync::Arc;
use tokio::{sync::watch, task::JoinSet};

type Result<T> = std::result::Result<T, &'static str>;
pub const BUSY: &str = "请先断开 VPN，等待网关检查和网卡组件操作完成后再安装。";

#[cfg(any(test, all(feature = "visual-check", debug_assertions)))]
pub fn preview() -> api::Status {
    let mut controller = Controller::new(true);
    controller.automatic_check = true;
    controller.finish(
        Ok(Event::Checked(Ok(Check::Available(release::preview())))),
        true,
    );
    controller.status()
}

#[cfg(all(feature = "visual-check", debug_assertions))]
pub fn preview_blocked() -> api::Status {
    let mut status = preview();
    status.desktop.error = true;
    status.desktop.message = package::NO_WRITE;
    status
}

#[cfg(any(test, all(feature = "visual-check", debug_assertions)))]
pub fn preview_plugins(selected: bool) -> api::Status {
    let mut updater = Controller::new(true);
    let mut release = release::preview();
    release.plugin = Some(package::Plugin {
        id: "atrust",
        version: semver::Version::new(0, 3, 1),
    });
    release.tag = release.key();
    release.notes = "### aTrust\n\n- 优化连接稳定性。".into();
    release.size = 4_200_000;
    updater.finish(
        Ok(Event::Plugins(PluginCatalog {
            releases: vec![release.clone()],
            error: None,
        })),
        true,
    );
    if selected {
        updater.handle(Command::SelectPlugin(release.offer().unwrap()), true);
    }
    updater.status()
}

pub enum Event {
    Checked(Result<Check>),
    Plugins(PluginCatalog),
    Progress(Progress),
    Downloaded(Archive),
    Prepared(install::Handoff),
}

#[derive(Default)]
struct Update {
    release: Option<Arc<Release>>,
    view: api::Task,
}

impl Update {
    fn available(release: Release) -> Self {
        let display = api::Release {
            tag: release.tag.clone(),
            notes: release.notes.clone(),
            size: release.size,
            published_at: release.published_at.clone(),
            truncated: release.truncated,
            plugin: release.offer(),
        };
        Self {
            release: Some(Arc::new(release)),
            view: api::Task {
                release: Some(Arc::new(display)),
                phase: Phase::Available,
                ..Default::default()
            },
        }
    }

    fn phase(&mut self, phase: Phase, message: &'static str) {
        // Progress changes the displayed size, never the trusted archive length.
        if let (Some(display), Some(full)) = (&mut self.view.release, &self.release) {
            let size = self.view.progress.map_or(full.size, |p| p.total);
            if display.size != size {
                Arc::make_mut(display).size = size;
            }
        }
        self.view.phase = phase;
        self.view.message = message;
        self.view.error = false;
    }
}

pub struct Controller {
    desktop: Update,
    plugin: Option<Update>,
    automatic: bool,
    prompt: bool,
    catalog: api::PluginUpdates,
    startup_checked: bool,
    automatic_check: bool,
    automatic_plugins: bool,
    checks: JoinSet<Result<Check>>,
    jobs: JoinSet<Result<Event>>,
    plugin_jobs: JoinSet<PluginCatalog>,
    plugins: Vec<Release>,
    progress: watch::Receiver<Progress>,
    archive: Option<Archive>,
    handoff: Option<install::Handoff>,
}

impl Controller {
    pub fn new(automatic: bool) -> Self {
        Self {
            desktop: Update::default(),
            plugin: None,
            automatic,
            prompt: false,
            catalog: api::PluginUpdates::default(),
            startup_checked: false,
            automatic_check: false,
            automatic_plugins: false,
            checks: JoinSet::new(),
            jobs: JoinSet::new(),
            plugin_jobs: JoinSet::new(),
            plugins: Vec::new(),
            progress: watch::channel(Progress::default()).1,
            archive: None,
            handoff: None,
        }
    }

    // Discovery is independent. The staged archive and restart handoff have
    // exactly one owner, which cannot change while an update is in progress.
    fn active(&self) -> &Update {
        self.plugin.as_ref().unwrap_or(&self.desktop)
    }

    fn active_mut(&mut self) -> &mut Update {
        self.plugin.as_mut().unwrap_or(&mut self.desktop)
    }

    fn failed(&mut self, message: &'static str) {
        let phase = if self.archive.is_some() {
            Phase::Ready
        } else if self.active().release.is_some() {
            Phase::Available
        } else {
            Phase::Idle
        };
        let active = self.active_mut();
        if phase != Phase::Ready {
            active.view.progress = None;
        }
        active.phase(phase, message);
        active.view.error = true;
    }
}

impl Driver for Controller {
    type Event = Result<Event>;

    fn status(&self) -> api::Status {
        api::Status {
            automatic: self.automatic,
            prompt: self.prompt,
            desktop: self.desktop.view.clone(),
            plugin: self.plugin.as_ref().map(|p| p.view.clone()),
            plugins: self.catalog.clone(),
        }
    }

    fn handle(&mut self, command: Command, can_install: bool) {
        let phase = self.active().view.phase;
        match command {
            Command::Automatic(enabled) => {
                self.automatic = enabled;
                if !enabled {
                    self.prompt = false;
                    if self.automatic_check && self.desktop.view.phase == Phase::Checking {
                        self.checks = JoinSet::new();
                        self.desktop.phase(Phase::Idle, "");
                    }
                    if self.automatic_plugins && self.catalog.checking {
                        self.plugin_jobs = JoinSet::new();
                        self.catalog.checking = false;
                        self.automatic_plugins = false;
                    }
                }
            }
            Command::Dismiss => self.prompt = false,
            Command::CheckPlugins if !self.catalog.checking => {
                self.automatic_plugins = false;
                self.catalog = api::PluginUpdates {
                    checking: true,
                    ..Default::default()
                };
                self.plugins.clear();
                self.plugin_jobs.spawn(release::check_plugins());
            }
            Command::SelectPlugin(offer) if !self.active().view.busy() => {
                if let Some(release) = self
                    .plugins
                    .iter()
                    .find(|r| r.offer().as_ref() == Some(&offer))
                {
                    self.plugin = Some(Update::available(release.clone()));
                }
            }
            Command::LeavePlugin(key)
                if phase == Phase::Available
                    && self
                        .plugin
                        .as_ref()
                        .and_then(|p| p.release.as_ref())
                        .is_some_and(|r| r.key() == key) =>
            {
                self.plugin = None;
            }
            Command::Startup | Command::Check => {
                let startup = matches!(command, Command::Startup);
                if startup
                    && (std::mem::replace(&mut self.startup_checked, true) || !self.automatic)
                {
                    return;
                }
                if startup && !self.catalog.checking {
                    self.automatic_plugins = true;
                    self.catalog = api::PluginUpdates {
                        checking: true,
                        ..Default::default()
                    };
                    self.plugin_jobs.spawn(release::check_plugins());
                }
                if !matches!(self.desktop.view.phase, Phase::Idle | Phase::Available) {
                    return;
                }
                self.automatic_check = startup;
                self.prompt = false;
                self.desktop = Update::default();
                self.desktop.phase(Phase::Checking, "正在检查主程序新版本…");
                self.checks.spawn(release::check());
            }
            Command::Download(tag) if phase == Phase::Available => {
                let Some(release) = self.active().release.clone().filter(|r| r.key() == tag) else {
                    return;
                };
                if self.plugin.is_none() {
                    self.prompt = false;
                }
                let initial = Progress {
                    percent: 0,
                    downloaded: 0,
                    total: release.size,
                    bytes_per_sec: 0,
                };
                self.active_mut().view.progress = Some(initial);
                self.active_mut().phase(Phase::Downloading(0), "");
                let (progress, rx) = watch::channel(initial);
                self.progress = rx;
                self.jobs.spawn(async move {
                    let root = tokio::task::spawn_blocking(package::download_target)
                        .await
                        .map_err(|_| "更新前的应用目录检查中断，请重试。")??;
                    release::download(&release, root, progress)
                        .await
                        .map(Event::Downloaded)
                });
            }
            Command::Cancel if matches!(phase, Phase::Downloading(_) | Phase::Ready) => {
                // A new job set and progress receiver prevent an already-complete
                // result from a cancelled download from reappearing on the next try.
                self.jobs = JoinSet::new();
                self.archive = None;
                self.active_mut().view.progress = None;
                self.active_mut().phase(Phase::Available, "已取消更新。");
            }
            Command::Install(tag) if phase == Phase::Ready => {
                if !self
                    .active()
                    .release
                    .as_ref()
                    .is_some_and(|r| r.key() == tag)
                {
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
                self.active_mut()
                    .phase(Phase::Installing, "正在验证应用和插件，验证通过后将重启…");
                self.jobs
                    .spawn(async move { install::prepare(file, tag).await.map(Event::Prepared) });
            }
            _ => {}
        }
    }

    async fn next(&mut self) -> Result<Event> {
        if self.jobs.is_empty() && self.plugin_jobs.is_empty() && self.checks.is_empty() {
            return std::future::pending().await;
        }
        tokio::select! {
            Some(result) = self.checks.join_next() =>
                Ok(Event::Checked(result.unwrap_or(Err("主程序检查中断，请重试。")))),
            Some(result) = self.jobs.join_next() => result.unwrap_or(Err("更新任务中断，请重试。")),
            Some(result) = self.plugin_jobs.join_next() =>
                Ok(Event::Plugins(result.unwrap_or_else(|_| PluginCatalog {
                    releases: vec![],
                    error: Some("检查插件更新中断，请重试。"),
                }))),
            Ok(()) = self.progress.changed(), if matches!(self.active().view.phase, Phase::Downloading(_)) =>
                Ok(Event::Progress(*self.progress.borrow_and_update())),
        }
    }

    /// Return true only when an explicitly confirmed, verified update can exit normally.
    fn finish(&mut self, result: Result<Event>, can_install: bool) -> bool {
        match result {
            Err(message) => {
                if self.active().view.phase == Phase::Installing
                    && self.archive.as_ref().is_some_and(|a| a.files.is_some())
                {
                    // A retry must not keep selecting a candidate that failed native preflight.
                    self.archive = None;
                    if self.plugin.is_none()
                        && let Some(release) = &mut self.desktop.release
                    {
                        Arc::make_mut(release).incremental = None;
                    }
                }
                self.failed(message);
            }
            Ok(Event::Plugins(catalog)) => {
                let silent_error = std::mem::take(&mut self.automatic_plugins);
                self.catalog = api::PluginUpdates {
                    checking: false,
                    checked: catalog.error.is_none(),
                    error: if silent_error { None } else { catalog.error },
                    offers: catalog.releases.iter().filter_map(Release::offer).collect(),
                };
                self.plugins = catalog.releases;
            }
            Ok(Event::Checked(Ok(Check::Current))) => {
                self.desktop.phase(Phase::Idle, "当前已是最新版本。");
            }
            Ok(Event::Checked(Ok(Check::Unpublished))) => {
                self.desktop
                    .phase(Phase::Idle, "GitHub 暂未提供可用的正式版。");
            }
            Ok(Event::Checked(Ok(Check::Available(release)))) => {
                self.desktop = Update::available(release);
                self.prompt = self.automatic_check && self.automatic;
            }
            Ok(Event::Checked(Err(message))) => {
                self.desktop.phase(Phase::Idle, message);
                self.desktop.view.error = true;
            }
            Ok(Event::Progress(progress)) => {
                self.active_mut().view.progress = Some(progress);
                self.active_mut()
                    .phase(Phase::Downloading(progress.percent), "");
            }
            Ok(Event::Downloaded(file)) => {
                let active = self.active_mut();
                if let Some(release) = &active.release {
                    let prev_speed = active.view.progress.map_or(0, |p| p.bytes_per_sec);
                    let size = file.transferred.unwrap_or(release.size);
                    active.view.progress = Some(Progress {
                        percent: 100,
                        downloaded: size,
                        total: size,
                        bytes_per_sec: prev_speed,
                    });
                }
                let incremental = file.files.is_some();
                self.archive = Some(file);
                self.active_mut().phase(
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
                self.active_mut()
                    .phase(Phase::Restarting, "正在关闭本机入口并重启…");
                return true;
            }
            Ok(Event::Prepared(_)) => self.failed(BUSY),
        }
        false
    }

    fn shutdown(&mut self) {
        self.checks = JoinSet::new();
        self.jobs = JoinSet::new();
        self.plugin_jobs = JoinSet::new();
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
    async fn discovery_results_never_switch_or_cancel_the_other_download() {
        let mut updater = Controller::new(true);
        let mut plugin = release::preview();
        plugin.plugin = Some(package::Plugin {
            id: "atrust",
            version: semver::Version::new(0, 1, 17),
        });
        plugin.tag = plugin.key();
        let offer = plugin.offer().unwrap();
        updater.plugins.push(plugin.clone());

        // A desktop check can finish or fail while an independent plugin downloads.
        updater.handle(Command::Startup, true);
        updater.handle(Command::SelectPlugin(offer.clone()), true);
        updater.handle(Command::Download(offer.key()), true);
        assert_eq!(updater.jobs.len(), 1);
        assert_eq!(updater.checks.len(), 1);
        updater.handle(Command::Automatic(false), true);
        assert!(updater.checks.is_empty());
        assert_eq!(updater.jobs.len(), 1);
        updater.handle(Command::Check, true);
        updater.checks = JoinSet::new();
        updater.finish(Ok(Event::Checked(Err("检查失败"))), true);
        let state = updater.status();
        assert!(state.desktop.error);
        assert_eq!(state.plugin.unwrap().phase, Phase::Downloading(0));
        updater.handle(Command::Check, true);
        updater.checks = JoinSet::new();
        updater.finish(
            Ok(Event::Checked(Ok(Check::Available(release::preview())))),
            true,
        );
        assert_eq!(
            updater.active().release.as_ref().unwrap().key(),
            offer.key()
        );
        updater.handle(Command::Cancel, true);
        updater.handle(Command::LeavePlugin(offer.key()), true);
        assert_eq!(updater.desktop.view.phase, Phase::Available);
        assert_eq!(updater.desktop.view.message, "");

        // Plugin discovery is independent, but it cannot steal a desktop handoff.
        updater.handle(Command::Download("v0.1.1".into()), true);
        updater.handle(Command::CheckPlugins, true);
        assert_eq!(updater.plugin_jobs.len(), 1);
        updater.plugin_jobs = JoinSet::new();
        updater.finish(
            Ok(Event::Plugins(PluginCatalog {
                releases: vec![plugin],
                error: Some("插件检查失败"),
            })),
            true,
        );
        assert!(updater.catalog.error.is_some());
        assert!(!updater.desktop.view.error);
        assert_eq!(updater.desktop.view.phase, Phase::Downloading(0));
        updater.handle(Command::SelectPlugin(offer), true);
        assert!(updater.plugin.is_none());
        assert_eq!(updater.jobs.len(), 1);
        updater.shutdown();
    }

    #[tokio::test]
    async fn checking_plugins_does_not_discard_a_desktop_release_or_accept_unlisted_offers() {
        let mut updater = Controller::new(false);
        updater.desktop = Update::available(release::preview());
        updater.prompt = true;
        updater.handle(Command::CheckPlugins, true);
        updater.handle(Command::CheckPlugins, true);
        assert_eq!(updater.plugin_jobs.len(), 1);
        assert!(updater.catalog.checking);
        updater.plugin_jobs = JoinSet::new(); // no network in a unit test
        let mut next = release::preview();
        next.plugin = Some(package::Plugin {
            id: "mihomo",
            version: semver::Version::new(0, 3, 0),
        });
        updater.finish(
            Ok(Event::Plugins(PluginCatalog {
                releases: vec![next],
                error: Some("随包清单暂时不可用"),
            })),
            true,
        );
        assert!(!updater.catalog.checked);
        assert!(updater.catalog.error.is_some());
        assert_eq!(updater.desktop.release.as_ref().unwrap().tag, "v0.1.1");
        assert!(updater.prompt);
        let mut offer = updater.catalog.offers[0].clone();
        offer.version = "0.3.1".into();
        updater.handle(Command::SelectPlugin(offer), true);
        assert!(updater.plugin.is_none());
        let offer = updater.catalog.offers[0].clone();
        updater.handle(Command::SelectPlugin(offer.clone()), true);
        assert!(updater.prompt);
        assert_eq!(updater.status().desktop.release.unwrap().key(), "v0.1.1");
        assert_eq!(
            updater
                .status()
                .plugin
                .unwrap()
                .release
                .unwrap()
                .plugin
                .as_ref(),
            Some(&offer)
        );
        updater.handle(Command::Download("v0.1.1".into()), true);
        assert!(updater.jobs.is_empty());
        updater.handle(Command::Download(offer.key()), true);
        assert_eq!(updater.jobs.len(), 1);
        updater.handle(Command::LeavePlugin(offer.key()), true);
        assert_eq!(updater.active().view.phase, Phase::Downloading(0));
        assert_eq!(updater.status().desktop.phase, Phase::Available);
        updater.handle(Command::Cancel, true);
        assert!(updater.jobs.is_empty());
        assert_eq!(updater.active().view.phase, Phase::Available);
        updater.handle(Command::LeavePlugin("plugin-other-v0.1.0".into()), true);
        assert!(updater.plugin.is_some());
        updater.handle(Command::LeavePlugin(offer.key()), true);
        assert!(updater.plugin.is_none());
        assert_eq!(updater.status().desktop.release.unwrap().key(), "v0.1.1");
        assert!(updater.prompt);
    }

    #[tokio::test]
    async fn disabled_startup_is_once_and_does_not_block_manual_checks() {
        let mut updater = Controller::new(false);
        updater.handle(Command::Startup, true);
        updater.handle(Command::Automatic(true), true);
        updater.handle(Command::Startup, true);
        assert!(updater.checks.is_empty());
        updater.handle(Command::Check, true);
        updater.handle(Command::Check, true);
        assert_eq!(updater.checks.len(), 1);
        updater.handle(Command::Automatic(false), true);
        assert_eq!(updater.checks.len(), 1);
        updater.shutdown(); // no runtime yield, no external request
    }
    #[tokio::test]
    async fn disabling_in_flight_startup_and_cancelling_download_discard_results() {
        let mut updater = Controller::new(true);
        updater.handle(Command::Startup, true);
        assert_eq!(updater.plugin_jobs.len(), 1);
        assert!(updater.catalog.checking);
        updater.handle(Command::Automatic(false), true);
        assert_eq!(updater.desktop.view.phase, Phase::Idle);
        assert!(updater.checks.is_empty());
        assert!(updater.plugin_jobs.is_empty());
        assert!(!updater.catalog.checking);
        updater.finish(
            Ok(Event::Checked(Ok(Check::Available(release::preview())))),
            true,
        );
        updater.handle(Command::Dismiss, true);
        assert!(!updater.prompt);
        updater.handle(Command::Download("v0.2.0".into()), true);
        assert!(updater.jobs.is_empty());
        updater.handle(Command::Download("v0.1.1".into()), true);
        assert_eq!(updater.jobs.len(), 1);
        updater.handle(Command::Cancel, true);
        assert!(updater.jobs.is_empty());
        assert_eq!(updater.desktop.view.phase, Phase::Available);
        assert!(updater.desktop.view.progress.is_none());
    }
    #[tokio::test]
    async fn startup_plugin_check_hides_silent_error_but_manual_check_reports_it() {
        let mut updater = Controller::new(true);
        updater.handle(Command::Startup, true);
        assert_eq!(updater.plugin_jobs.len(), 1);
        updater.plugin_jobs = JoinSet::new();
        updater.finish(
            Ok(Event::Plugins(PluginCatalog {
                releases: vec![],
                error: Some("检查插件更新失败"),
            })),
            true,
        );
        assert!(!updater.catalog.checked);
        assert!(updater.catalog.error.is_none());

        updater.handle(Command::CheckPlugins, true);
        assert_eq!(updater.plugin_jobs.len(), 1);
        updater.handle(Command::Automatic(false), true);
        assert_eq!(updater.plugin_jobs.len(), 1);
        assert!(updater.catalog.checking);
        updater.plugin_jobs = JoinSet::new();
        updater.finish(
            Ok(Event::Plugins(PluginCatalog {
                releases: vec![],
                error: Some("检查插件更新失败"),
            })),
            true,
        );
        assert!(!updater.catalog.checked);
        assert_eq!(updater.catalog.error, Some("检查插件更新失败"));
    }
    #[test]
    fn displayed_size_tracks_incremental_progress_and_full_retry() {
        let mut updater = Controller::new(true);
        let release = release::preview();
        let full = release.size;
        updater.finish(Ok(Event::Checked(Ok(Check::Available(release)))), true);
        for size in [128, full, 128] {
            let progress = Progress {
                total: size,
                ..Progress::default()
            };
            updater.finish(Ok(Event::Progress(progress)), true);
            assert_eq!(updater.status().desktop.release.unwrap().size, size);
            assert_eq!(updater.desktop.release.as_ref().unwrap().size, full);
        }
        updater.handle(Command::Cancel, true);
        assert_eq!(updater.status().desktop.release.unwrap().size, full);
    }
    #[test]
    fn only_matching_confirmed_download_can_prepare_and_never_with_active_sessions() {
        let mut updater = Controller::new(true);
        updater.finish(
            Ok(Event::Checked(Ok(Check::Available(release::preview())))),
            true,
        );
        updater.finish(
            Ok(Event::Downloaded(tempfile::tempfile().unwrap().into())),
            false,
        );
        updater.handle(Command::Install("v0.1.1".into()), false);
        assert_eq!(updater.desktop.view.message, BUSY);
        updater.handle(Command::Install("v0.1.2".into()), true);
        assert_eq!(updater.desktop.view.phase, Phase::Ready);
        assert!(updater.archive.is_some() && updater.jobs.is_empty());
        updater.handle(Command::Cancel, true);
        assert!(updater.archive.is_none());
    }
}
