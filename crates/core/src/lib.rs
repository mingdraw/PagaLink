#![forbid(unsafe_code)]
pub mod connections;
mod listener;
mod manager;
pub mod route;

pub use listener::{DEFAULT_UNIFIED_PORT, Entrances, LocalAuth, suggest_unified_port};
pub use manager::{
    ClashUpdate, Diagnosis, Engine, IdleSchedule, InProcessLauncher, LaunchedSession, NodeQuestion,
    PasswordSource, PathAttempt, PathAttempt as TcpAttempt, PathVerification,
    PathVerification as TcpVerification, PreparedConfig, ProcessLauncher, ProfileStatus,
    SessionLauncher, SessionUpdate,
};
pub use route::{Decision, EgressHit, EgressMatch, LocalNetworks, Router, Source};
