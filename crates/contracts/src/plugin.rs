//! The host owns the allow-list. A component can report its build, but it
//! cannot choose an executable path, enable a new privilege or select a profile.
use crate::{Fault, Protocol, Resource, Result, wire::IpcOffer};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum DataPlane {
    ManagedTcp,
    Userspace,
    Fixture,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum GatewayProbe {
    LoginMethods,
    PasswordSetup,
    Tls,
    None,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Capabilities {
    pub data_plane: DataPlane,
    pub probe: GatewayProbe,
    pub resume: bool,
    pub node_review: bool,
    pub manual_ip: bool,
    pub manual_domain: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PluginSpec {
    pub id: &'static str,
    pub capabilities: Capabilities,
    /// Per-type host policy. Never populated from a plugin, a gateway or a profile.
    pub ipc: IpcOffer,
}

/// Frozen IPC 20 identity. New optional features belong in IpcOffer.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PluginInfo {
    pub id: String,
    pub version: String,
    pub capabilities: Capabilities,
}

/// A local observation, not a part of the serialized plugin identity.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PluginBuild {
    pub version: String,
    pub ipc: u16,
}

impl Protocol {
    /// Protocols offered for user-created profiles. Fixtures never appear here.
    pub const SUPPORTED: &'static [Self] = &[
        Self::ATrust,
        Self::EasyConnect,
        Self::FortiClient,
        Self::AnyConnect,
        Self::Tailscale,
        Self::PagaGateway,
    ];

    pub const fn plugin(self) -> PluginSpec {
        match self {
            Self::ATrust => PluginSpec {
                id: "atrust",
                ipc: IpcOffer::CURRENT,
                capabilities: Capabilities {
                    data_plane: DataPlane::ManagedTcp,
                    probe: GatewayProbe::LoginMethods,
                    resume: true,
                    node_review: true,
                    manual_ip: false,
                    manual_domain: true,
                },
            },
            Self::EasyConnect => PluginSpec {
                id: "easyconnect",
                ipc: IpcOffer::CURRENT,
                capabilities: Capabilities {
                    data_plane: DataPlane::Userspace,
                    probe: GatewayProbe::PasswordSetup,
                    resume: false,
                    node_review: false,
                    manual_ip: true,
                    manual_domain: true,
                },
            },
            Self::FortiClient | Self::AnyConnect => PluginSpec {
                ipc: IpcOffer::CURRENT,
                id: if matches!(self, Self::FortiClient) {
                    "forticlient"
                } else {
                    "anyconnect"
                },
                capabilities: Capabilities {
                    data_plane: DataPlane::Userspace,
                    probe: GatewayProbe::Tls,
                    resume: false,
                    node_review: false,
                    manual_ip: true,
                    manual_domain: true,
                },
            },
            Self::Tailscale => PluginSpec {
                id: "tailscale",
                ipc: IpcOffer::CURRENT,
                capabilities: Capabilities {
                    data_plane: DataPlane::Userspace,
                    probe: GatewayProbe::Tls,
                    resume: true,
                    node_review: false,
                    manual_ip: false,
                    manual_domain: false,
                },
            },
            Self::PagaGateway => PluginSpec {
                id: "pagagateway",
                ipc: IpcOffer::CURRENT,
                capabilities: Capabilities {
                    data_plane: DataPlane::ManagedTcp,
                    probe: GatewayProbe::None,
                    resume: false,
                    node_review: false,
                    manual_ip: true,
                    manual_domain: true,
                },
            },
            Self::DemoA | Self::DemoB => PluginSpec {
                id: "demo",
                ipc: IpcOffer::CURRENT,
                capabilities: Capabilities {
                    data_plane: DataPlane::Fixture,
                    probe: GatewayProbe::None,
                    resume: false,
                    node_review: false,
                    manual_ip: false,
                    manual_domain: false,
                },
            },
        }
    }
}

impl PluginSpec {
    pub fn executable(self) -> String {
        format!(
            "pagalink-session-{}{}",
            self.id,
            std::env::consts::EXE_SUFFIX
        )
    }

    pub fn info(self, version: &str) -> PluginInfo {
        PluginInfo {
            id: self.id.into(),
            version: version.into(),
            capabilities: self.capabilities,
        }
    }

    pub fn verify(self, info: &PluginInfo) -> Result<()> {
        if self.id != info.id
            || self.capabilities != info.capabilities
            || info.version.len() > 64
            || semver::Version::parse(&info.version).is_err()
        {
            return Err(Fault::PluginMismatch);
        }
        Ok(())
    }

    pub fn accepts_route(self, route: &Resource) -> bool {
        route.manual()
            && if route.dns_only() {
                self.capabilities.manual_domain
            } else {
                self.capabilities.manual_ip
            }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plugin_names_are_unique_and_versions_are_independent() {
        let mut names = std::collections::HashSet::new();
        for &protocol in Protocol::SUPPORTED {
            let spec = protocol.plugin();
            assert!(!protocol.is_demo());
            assert!(
                spec.id
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            );
            assert!(names.insert(spec.executable()));
            for version in ["0.1.0", "2.3.4-rc.1+build"] {
                assert_eq!(spec.verify(&spec.info(version)), Ok(()));
            }
            for version in ["", "alpha", "1.0", "one\nmore", &"1".repeat(65)] {
                assert_eq!(spec.verify(&spec.info(version)), Err(Fault::PluginMismatch));
            }
            let mut wrong = spec.info("1.0.0");
            wrong.capabilities.resume = !wrong.capabilities.resume;
            assert_eq!(spec.verify(&wrong), Err(Fault::PluginMismatch));
            assert_eq!(
                spec.verify(&Protocol::DemoA.plugin().info("1.0.0")),
                Err(Fault::PluginMismatch)
            );
        }
        assert_eq!(Protocol::DemoA.plugin(), Protocol::DemoB.plugin());
    }
}
