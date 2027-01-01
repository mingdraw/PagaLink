//! Only the command and display contracts cross the host boundary. Release
//! retrieval, validation, temporary archives and restart live on desktop.
use std::sync::Arc;

pub enum Command {
    Startup,
    Automatic(bool),
    Check,
    CheckPlugins,
    SelectPlugin(PluginOffer),
    LeavePlugin(String),
    Dismiss,
    Download(String),
    Cancel,
    Install(String),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Progress {
    pub percent: u8,
    pub downloaded: u64,
    pub total: u64,
    pub bytes_per_sec: u64,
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

#[derive(Debug, Clone)]
pub struct Release {
    pub tag: String,
    pub notes: String,
    pub size: u64,
    pub published_at: Option<String>,
    pub truncated: bool,
    pub plugin: Option<PluginOffer>,
}

impl Release {
    pub fn key(&self) -> String {
        self.plugin
            .as_ref()
            .map_or_else(|| self.tag.clone(), PluginOffer::key)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PluginOffer {
    pub id: &'static str,
    pub version: String,
    pub tag: String,
}

impl PluginOffer {
    pub fn key(&self) -> String {
        format!("plugin-{}-v{}", self.id, self.version)
    }
}

#[derive(Clone, Default)]
pub struct PluginUpdates {
    pub checking: bool,
    pub checked: bool,
    pub error: Option<&'static str>,
    pub offers: Arc<[PluginOffer]>,
}

#[derive(Clone, Default)]
pub struct Task {
    pub phase: Phase,
    pub release: Option<Arc<Release>>,
    pub message: &'static str,
    pub error: bool,
    pub progress: Option<Progress>,
}

impl Task {
    pub fn busy(&self) -> bool {
        !matches!(self.phase, Phase::Idle | Phase::Checking | Phase::Available)
    }
}

#[derive(Clone)]
pub struct Status {
    pub automatic: bool,
    pub prompt: bool,
    pub desktop: Task,
    pub plugin: Option<Task>,
    pub plugins: PluginUpdates,
}

impl Default for Status {
    fn default() -> Self {
        Self {
            automatic: true,
            prompt: false,
            desktop: Task::default(),
            plugin: None,
            plugins: PluginUpdates::default(),
        }
    }
}

pub trait Driver: Send + 'static {
    type Event;
    fn status(&self) -> Status;
    fn handle(&mut self, command: Command, can_install: bool);
    fn next(&mut self) -> impl Future<Output = Self::Event>;
    fn finish(&mut self, event: Self::Event, can_install: bool) -> bool;
    fn shutdown(&mut self);
}

impl Driver for () {
    type Event = std::convert::Infallible;
    fn status(&self) -> Status {
        Status {
            automatic: false,
            ..Default::default()
        }
    }
    fn handle(&mut self, _: Command, _: bool) {}
    fn next(&mut self) -> impl Future<Output = Self::Event> {
        std::future::pending()
    }
    fn finish(&mut self, event: Self::Event, _: bool) -> bool {
        match event {}
    }
    fn shutdown(&mut self) {}
}
