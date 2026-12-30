//! Only the command and display contracts cross the host boundary. Release
//! retrieval, validation, temporary archives and restart live on desktop.
use std::sync::Arc;

pub enum Command {
    Startup,
    Automatic(bool),
    UseSystemProxy(bool),
    Check,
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
}

#[derive(Clone)]
pub struct Status<R = Release> {
    pub automatic: bool,
    pub use_system_proxy: bool,
    pub phase: Phase,
    pub release: Option<Arc<R>>,
    pub prompt: bool,
    pub message: &'static str,
    pub error: bool,
    pub progress: Option<Progress>,
}

impl<R> Default for Status<R> {
    fn default() -> Self {
        Self {
            automatic: true,
            use_system_proxy: false,
            phase: Phase::Idle,
            release: None,
            prompt: false,
            message: "",
            error: false,
            progress: None,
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
