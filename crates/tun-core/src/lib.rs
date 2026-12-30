//! Transparent packet forwarding and route policy, independent of device framing.
#![forbid(unsafe_code)]
pub mod dns;
pub mod driver;
pub mod forward;
pub mod service;
pub mod split;

pub use split::RoutePlan;
use std::io;

pub use pagalink_tun_protocol::MTU;
pub const BATCH: usize = 32;

/// A driver consumes/produces whole, unframed IP packets. The read and write
/// halves are polled concurrently. EOF is an error, never an empty busy loop.
pub trait PacketDevice: Send + Sync {
    fn read_batch(&self) -> impl Future<Output = io::Result<Vec<Vec<u8>>>> + Send;
    fn write_batch(&self, packets: &[Vec<u8>]) -> impl Future<Output = io::Result<()>> + Send;
}

#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryProfile {
    #[default]
    Desktop,
    MobileLowMem,
}

#[derive(Clone, Copy)]
pub struct Limits {
    pub max_tcp_flows: usize,
    pub max_udp_flows: usize,
    pub tcp_window: u32,
    pub tcp_staging: usize,
    pub packets: usize,
    pub udp_queue: usize,
    pub names: usize,
}

impl MemoryProfile {
    pub const fn limits(self) -> Limits {
        match self {
            Self::Desktop => Limits {
                max_tcp_flows: 512,
                max_udp_flows: 512,
                tcp_window: 65535,
                tcp_staging: 65535,
                packets: 1024,
                udp_queue: 16,
                names: 32768,
            },
            Self::MobileLowMem => Limits {
                max_tcp_flows: 96,
                max_udp_flows: 64,
                tcp_window: 65536,
                tcp_staging: 8192,
                packets: 128,
                udp_queue: 4,
                names: 1024,
            },
        }
    }
}

#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    #[default]
    Off,
    Authorizing,
    Recovering,
    Running,
    Full,
    Fallback(&'static str),
    Failed(&'static str),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ServiceState {
    #[default]
    Checking,
    Missing,
    Update,
    Ready,
    Installing,
    Removing,
    Unavailable,
    UntrustedPackage,
    UnsupportedDns,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceAction {
    Check,
    Install,
    Remove,
}

impl ServiceState {
    pub fn busy(self) -> bool {
        matches!(self, Self::Checking | Self::Installing | Self::Removing)
    }
}

#[derive(Clone, Copy)]
pub enum Power {
    Active,
    Sleeping,
    Waking(tokio::time::Instant),
}
