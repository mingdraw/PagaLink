//! Common split-first lifecycle for packet devices with atomic route plans.
use crate::{
    MemoryProfile, PacketDevice, Power, RoutePlan, Status,
    dns::{Names, Policy},
    forward::{self, Health, Link},
};
use async_trait::async_trait;
use pagalink_core::Engine;
use std::{sync::Arc, time::Duration};
use tokio::{
    sync::{Notify, mpsc, watch},
    time::{MissedTickBehavior, interval, timeout},
};

pub type Outcome<T> = Result<T, &'static str>;
pub const CLOSED: &str = "虚拟网卡通道已关闭，请重新启用";
pub const NO_EXIT: &str = "未找到可用的物理网络出口，已停止接管";
pub const DNS: &str = "系统不支持分域 DNS 或未能应用设置，已停止接管";
pub const ROUTES: &str = "路由冲突或分流检查失败，已停止接管";
pub const FALLBACK: &str = "全部流量检查失败，已恢复仅 VPN 流量";

#[async_trait]
pub trait Driver: Send {
    async fn link(&mut self) -> Outcome<Link>;
    fn route_plan(&self, policy: &Policy, link: &Link, full: bool) -> Outcome<RoutePlan> {
        RoutePlan::new(policy, link, full)
    }
    async fn apply(&mut self, plan: &RoutePlan, link: &Link) -> Outcome<()>;
    async fn check(&mut self) -> Outcome<()>;
    /// Cancel-safe idle watch. Drivers with a separate control channel must
    /// also close the packet device on loss of that channel, even in sleep.
    async fn disconnected(&mut self) {
        std::future::pending().await
    }
    async fn keep_alive(&mut self) -> Outcome<()> {
        Ok(())
    }
    async fn stop(&mut self);
}

struct Installed {
    names: Arc<Names>,
    current: Option<RoutePlan>,
    fallback: bool,
    exit_active: bool,
}
impl Installed {
    async fn sync(
        &mut self,
        driver: &mut impl Driver,
        policy: &Policy,
        link: &Link,
        force: bool,
    ) -> Outcome<Status> {
        if link.v4.is_none() && link.v6.is_none() {
            return Err(NO_EXIT);
        }
        if !policy.all_traffic || self.exit_active != policy.clash {
            self.fallback = false;
        }
        self.exit_active = policy.clash;
        let split = driver.route_plan(policy, link, false)?;
        let initial = self.current.is_none();
        if initial {
            driver.apply(&split, link).await?;
            self.current = Some(split.clone());
        }
        let attempt_full = policy.all_traffic && !self.fallback;
        if attempt_full {
            if (!policy.clash || link.dns.iter().any(|r| r.matches("")))
                && let Ok(all) = driver.route_plan(policy, link, true)
            {
                // The system can send us a root query before the helper's
                // acknowledgment. Be ready before applying the full plan.
                self.names.set_full(policy.clash);
                if (!force && self.current.as_ref() == Some(&all))
                    || driver.apply(&all, link).await.is_ok()
                {
                    self.current = Some(all);
                    return Ok(Status::Full);
                }
            }
            self.fallback = true;
        }
        // Always reapply after a failed full update, including partial driver failures.
        if (force && !initial) || attempt_full || self.current.as_ref() != Some(&split) {
            driver.apply(&split, link).await?;
        }
        self.names.set_full(false);
        self.current = Some(split);
        Ok(if self.fallback {
            Status::Fallback(FALLBACK)
        } else {
            Status::Running
        })
    }
}

pub struct Session<'a> {
    pub engine: Engine,
    pub policy: watch::Receiver<Policy>,
    pub status: &'a watch::Sender<Status>,
    pub retry: &'a Notify,
    pub power: watch::Receiver<Power>,
    pub memory: MemoryProfile,
}

pub async fn run(
    mut driver: impl Driver,
    device: impl PacketDevice,
    session: Session<'_>,
) -> Outcome<()> {
    let Session {
        engine,
        mut policy,
        status,
        retry,
        mut power,
        memory,
    } = session;
    let names = Arc::new(Names::new(memory));
    let mut installed = Installed {
        names: names.clone(),
        current: None,
        fallback: false,
        exit_active: false,
    };
    let (reports, mut observations) = mpsc::channel(64);
    let parked = || {
        Arc::new(Link {
            tunnel: Some(std::num::NonZeroU32::MAX),
            ..Default::default()
        })
    };
    let (links, rx) = watch::channel(parked());
    let pump = forward::run(device, engine, policy.clone(), rx, reports, names);
    let control = async {
        let mut health = Health::default();
        let mut tick = interval(Duration::from_secs(5));
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        tick.tick().await;
        let mut force = false;
        let mut dirty = true;
        let mut sleeping = false;
        loop {
            if dirty && !sleeping {
                let next = policy.borrow_and_update().clone();
                let current = driver.link().await?;
                let state = installed.sync(&mut driver, &next, &current, force).await?;
                if !power.has_changed().map_err(|_| CLOSED)? {
                    links.send_if_modified(|old| {
                        if **old == current {
                            return false;
                        }
                        *old = Arc::new(current);
                        true
                    });
                    status.send_replace(state);
                }
                dirty = false;
                force = false;
            }
            tokio::select! {
                biased;
                _=driver.disconnected()=>return Err(CLOSED),
                changed=power.changed()=>{
                    changed.map_err(|_|CLOSED)?;
                    links.send_replace(parked());
                    pagalink_transport::egress::invalidate();
                    sleeping=matches!(*power.borrow_and_update(),Power::Sleeping);
                    status.send_replace(Status::Recovering);
                    health=Health::default();
                    while observations.try_recv().is_ok() {}
                    dirty=true;
                    force=true;
                }
                changed=policy.changed()=>{changed.map_err(|_|CLOSED)?;dirty=true;}
                _=retry.notified(), if !sleeping=>{
                    installed.fallback=false; dirty=true; force=true;
                    health=Health::default();
                }
                _=tick.tick()=>{
                    if sleeping {
                        driver.keep_alive().await?;
                        continue;
                    }
                    let current=driver.link().await?;
                    if current != **links.borrow() {
                        links.send_replace(parked());
                        pagalink_transport::egress::invalidate();
                        status.send_replace(Status::Recovering);
                        health=Health::default();
                        force=true;
                    } else if let Err(error)=driver.check().await {
                        if *status.borrow() != Status::Full {return Err(error);}
                        installed.fallback=true;
                        force=true;
                    }
                    dirty=force;
                }
                Some(sample)=observations.recv()=>{
                    if !sleeping && *status.borrow()==Status::Full && health.failed(sample) {
                        installed.fallback=true;
                        dirty=true;
                        health=Health::default();
                    }
                }
            }
        }
    };
    let result = tokio::select! {
        biased;
        _=status.closed()=>Ok(()),
        result=control=>result,
        _=pump=>Err(CLOSED),
    };
    let _ = timeout(Duration::from_secs(4), driver.stop()).await;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[derive(Default)]
    struct Fake {
        calls: Vec<bool>,
        split_fails: bool,
        full_fails: bool,
        dns_probe: Option<(Arc<Names>, Policy)>,
    }
    #[async_trait]
    impl Driver for Fake {
        async fn link(&mut self) -> Outcome<Link> {
            Ok(Link {
                v4: std::num::NonZeroU32::new(3),
                ..Default::default()
            })
        }
        async fn apply(&mut self, p: &RoutePlan, _: &Link) -> Outcome<()> {
            self.calls.push(p.full);
            if p.domains.iter().any(|name| name == ".") {
                let (names, policy) = self.dns_probe.as_ref().unwrap();
                assert!(names.managed(policy, "during-update.example"));
            }
            if (p.full && self.full_fails) || (!p.full && self.split_fails) {
                return Err(DNS);
            }
            Ok(())
        }
        async fn check(&mut self) -> Outcome<()> {
            Ok(())
        }
        async fn stop(&mut self) {}
    }
    #[tokio::test]
    async fn changing_exit_retries_once_and_manages_root_dns_during_installation() {
        let mut driver = Fake {
            full_fails: true,
            ..Default::default()
        };
        let mut link = driver.link().await.unwrap();
        link.dns.push(
            crate::dns::Resolver::physical("192.0.2.53".parse().unwrap(), link.v4.unwrap())
                .unwrap(),
        );
        let mut installed = Installed {
            names: Arc::default(),
            current: None,
            fallback: false,
            exit_active: false,
        };
        let mut policy = Policy::default();
        policy.user_all = true;
        policy.all_traffic = true;
        installed
            .sync(&mut driver, &policy, &link, false)
            .await
            .unwrap();
        assert!(installed.fallback);
        policy.clash = true;
        driver.dns_probe = Some((installed.names.clone(), policy.clone()));
        for _ in 0..2 {
            assert_eq!(
                installed
                    .sync(&mut driver, &policy, &link, false)
                    .await
                    .unwrap(),
                Status::Fallback(FALLBACK)
            );
            assert!(!installed.names.managed(&policy, "during-update.example"));
        }
        assert_eq!(driver.calls, [false, true, false, true, false]);
        driver.full_fails = false;
        policy.clash = false;
        assert_eq!(
            installed
                .sync(&mut driver, &policy, &link, false)
                .await
                .unwrap(),
            Status::Full
        );
        assert!(installed.current.as_ref().unwrap().domains.is_empty());
        policy.clash = true;
        assert_eq!(
            installed
                .sync(&mut driver, &policy, &link, false)
                .await
                .unwrap(),
            Status::Full
        );
        assert!(installed.names.managed(&policy, "during-update.example"));
        assert_eq!(driver.calls, [false, true, false, true, false, true, true]);
    }
    #[tokio::test]
    async fn failed_full_must_restore_split_or_stop_without_automatic_retries() {
        let mut driver = Fake {
            full_fails: true,
            ..Default::default()
        };
        let mut installed = Installed {
            names: Arc::default(),
            current: None,
            fallback: false,
            exit_active: false,
        };
        let mut policy = Policy::default();
        policy.all_traffic = true;
        let link = driver.link().await.unwrap();
        assert_eq!(
            installed
                .sync(&mut driver, &policy, &link, false)
                .await
                .unwrap(),
            Status::Fallback(FALLBACK)
        );
        assert_eq!(driver.calls, [false, true, false]);
        driver.full_fails = false;
        assert_eq!(
            installed
                .sync(&mut driver, &policy, &link, false)
                .await
                .unwrap(),
            Status::Fallback(FALLBACK)
        );
        assert_eq!(driver.calls, [false, true, false]);
        installed.fallback = false;
        assert_eq!(
            installed
                .sync(&mut driver, &policy, &link, false)
                .await
                .unwrap(),
            Status::Full
        );
        driver.full_fails = true;
        driver.split_fails = true;
        assert_eq!(
            installed.sync(&mut driver, &policy, &link, true).await,
            Err(DNS)
        );
        assert_eq!(
            installed
                .sync(&mut driver, &policy, &Link::default(), true)
                .await,
            Err(NO_EXIT)
        );
    }
}
