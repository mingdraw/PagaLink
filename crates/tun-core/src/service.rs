//! Client side only. An interrupted exchange invalidates this connection.
#![cfg(any(windows, target_os = "linux"))]
use crate::{
    RoutePlan,
    driver::{CLOSED, DNS, Driver, NO_EXIT, Outcome, ROUTES},
    forward::Link,
};
use pagalink_tun_protocol::{self as wire, Plan, Reply, Request};
use std::{num::NonZeroU32, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite},
    time::timeout,
};

pub struct Service<S> {
    stream: S,
    index: NonZeroU32,
    complete: bool,
}
impl<S: AsyncRead + AsyncWrite + Unpin + Send> Service<S> {
    pub fn new(stream: S, index: NonZeroU32) -> Self {
        Self {
            stream,
            index,
            complete: true,
        }
    }
    async fn request(&mut self, req: Request) -> Outcome<Reply> {
        if !self.complete {
            return Err(CLOSED);
        }
        self.complete = false;
        let result = timeout(Duration::from_secs(20), async {
            wire::write(&mut self.stream, &req).await?;
            wire::read(&mut self.stream).await
        })
        .await
        .map_err(|_| CLOSED)?
        .map_err(|_| CLOSED)?;
        self.complete = true;
        match result {
            Reply::UnsupportedDns => Err(DNS),
            Reply::NetworkChanged => Err(NO_EXIT),
            Reply::RouteConflict => Err(ROUTES),
            other => Ok(other),
        }
    }
}

#[async_trait::async_trait]
impl<S: AsyncRead + AsyncWrite + Unpin + Send> Driver for Service<S> {
    #[cfg(windows)]
    fn route_plan(
        &self,
        policy: &crate::dns::Policy,
        link: &Link,
        full: bool,
    ) -> Outcome<RoutePlan> {
        RoutePlan::with_domains(policy, link, full, policy.nrpt_domains(full))
    }
    async fn link(&mut self) -> Outcome<Link> {
        let tunnel = self.index;
        let (link, bound) = tokio::task::spawn_blocking(move || {
            let uplink = |v6| match pagalink_underlay::default_route(v6) {
                Ok(route) => Ok(Some(route)),
                Err(e) if e.kind() == std::io::ErrorKind::NetworkUnreachable => Ok(None),
                Err(_) => Err(NO_EXIT),
            };
            let v4 = uplink(false)?;
            let v6 = uplink(true)?;
            let dns = pagalink_transport::egress::physical_resolvers().map_err(|_| DNS)?;
            let link = Link {
                v4: v4.map(|r| r.interface),
                v6: v6.map(|r| r.interface),
                router: v4.and_then(|r| match r.gateway? {
                    std::net::IpAddr::V4(v) => Some(v),
                    _ => None,
                }),
                dns,
                attached: pagalink_underlay::connected_prefixes().map_err(|_| NO_EXIT)?,
                tunnel: Some(tunnel),
                ..Default::default()
            };
            if link.v4.is_none() && link.v6.is_none() {
                return Err(NO_EXIT);
            }
            let bound = link.check_bindings().is_ok();
            Ok((link, bound))
        })
        .await
        .map_err(|_| NO_EXIT)??;
        if bound {
            return Ok(link);
        }
        // A DHCP handoff can change the source on an unchanged ifindex.
        // Only the helper may install the matching physical source rules.
        #[cfg(target_os = "linux")]
        if self.request(Request::RefreshSources).await? == Reply::Applied {
            return tokio::task::spawn_blocking(move || {
                link.check_bindings().map_err(|_| NO_EXIT)?;
                Ok(link)
            })
            .await
            .map_err(|_| NO_EXIT)?;
        }
        Err(NO_EXIT)
    }
    async fn apply(&mut self, plan: &RoutePlan, link: &Link) -> Outcome<()> {
        if !plan.domains.is_empty() && link.dns.is_empty() {
            return Err(DNS);
        }
        let plan = Plan {
            full: plan.full,
            routes: plan.included.clone(),
            domains: plan.domains.clone(),
            v4: link.v4.map(NonZeroU32::get),
            v6: link.v6.map(NonZeroU32::get),
        };
        plan.validate(true).map_err(|_| ROUTES)?;
        if self.request(Request::Apply(plan)).await? != Reply::Applied {
            return Err(ROUTES);
        }
        self.check().await
    }
    async fn check(&mut self) -> Outcome<()> {
        if self.request(Request::Check).await? == Reply::Applied {
            Ok(())
        } else {
            Err(ROUTES)
        }
    }
    async fn disconnected(&mut self) {
        // No unsolicited data is part of this protocol. A byte, EOF, or a
        // read error therefore all invalidate the connection.
        let _ = self.stream.read(&mut [0]).await;
        self.complete = false;
    }
    async fn keep_alive(&mut self) -> Outcome<()> {
        if self.request(Request::KeepAlive).await? == Reply::Applied {
            Ok(())
        } else {
            Err(CLOSED)
        }
    }
    async fn stop(&mut self) {
        let _ = self.request(Request::Stop).await;
    }
}

#[tokio::test]
async fn sleep_lease_is_cancel_safe_and_detects_service_exit_without_a_timer() {
    let (a, mut b) = tokio::io::duplex(256);
    let mut service = Service::new(a, NonZeroU32::MIN);
    assert!(
        timeout(Duration::from_millis(5), service.disconnected())
            .await
            .is_err()
    );
    let peer = async {
        assert!(matches!(
            wire::read(&mut b).await.unwrap(),
            Request::KeepAlive
        ));
        wire::write(&mut b, &Reply::Applied).await.unwrap();
        drop(b);
    };
    let (result, ()) = tokio::join!(service.keep_alive(), peer);
    result.unwrap();
    timeout(Duration::from_secs(1), service.disconnected())
        .await
        .unwrap();
    assert_eq!(service.check().await, Err(CLOSED));
}
