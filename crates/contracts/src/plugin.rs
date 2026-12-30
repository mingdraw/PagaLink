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
    pub ipv6_tcp: bool,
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
    /// Enterprise VPNs offered in the connection matrix.
    pub const MATRIX_SUPPORTED: &'static [Self] = &[
        Self::ATrust,
        Self::EasyConnect,
        Self::FortiClient,
        Self::AnyConnect,
        Self::Tailscale,
        Self::PagaGateway,
    ];
    /// Installed plugins, including the separate traffic egress.
    pub const SUPPORTED: &'static [Self] = &[
        Self::ATrust,
        Self::EasyConnect,
        Self::FortiClient,
        Self::AnyConnect,
        Self::Tailscale,
        Self::PagaGateway,
        Self::Mihomo,
    ];

    pub const fn plugin(self) -> PluginSpec {
        use DataPlane::{Fixture, ManagedTcp, Userspace};
        use GatewayProbe::{LoginMethods, PasswordSetup, Tls};
        use Protocol::*;
        let (id, data_plane, probe) = match self {
            ATrust => ("atrust", ManagedTcp, LoginMethods),
            EasyConnect => ("easyconnect", Userspace, PasswordSetup),
            FortiClient => ("forticlient", Userspace, Tls),
            AnyConnect => ("anyconnect", Userspace, Tls),
            Tailscale => ("tailscale", Userspace, Tls),
            PagaGateway => ("pagagateway", ManagedTcp, GatewayProbe::None),
            Mihomo => ("mihomo", ManagedTcp, Tls),
            DemoA | DemoB => ("demo", Fixture, GatewayProbe::None),
        };
        // Keep each capability opt-in, including when adding another protocol.
        PluginSpec {
            id,
            ipv6_tcp: matches!(self, Mihomo),
            ipc: match self {
                ATrust => IpcOffer::ATRUST,
                Mihomo => IpcOffer::MIHOMO,
                _ => IpcOffer::CURRENT,
            },
            capabilities: Capabilities {
                data_plane,
                probe,
                resume: matches!(self, ATrust | Tailscale),
                node_review: matches!(self, ATrust),
                manual_ip: matches!(
                    self,
                    EasyConnect | FortiClient | AnyConnect | PagaGateway | Mihomo
                ),
                manual_domain: matches!(
                    self,
                    ATrust | EasyConnect | FortiClient | AnyConnect | PagaGateway | Mihomo
                ),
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
        self.id != Protocol::Mihomo.plugin().id
            && route.manual()
            && (self.ipv6_tcp || !matches!(route.pattern, crate::Pattern::Network6(_)))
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
