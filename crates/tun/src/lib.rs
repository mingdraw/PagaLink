//! Unified transparent routing. The desktop hands packets directly to the
//! engine; VPN workers do not need system network configuration.
use pagalink_contracts::{Settings, Uuid};
use pagalink_core::{Engine, ProfileStatus};
use std::collections::HashMap;
use tokio::{sync::watch, task::JoinHandle};

#[cfg(any(target_os = "macos", windows, target_os = "linux"))]
pub use driver::manage_service;
use pagalink_tun_core::{Power, dns};
pub use pagalink_tun_core::{ServiceAction, ServiceState, Status};
#[cfg(target_os = "linux")]
use pagalink_tun_linux as driver;
#[cfg(target_os = "macos")]
use pagalink_tun_macos as driver;
pub use pagalink_tun_mobile as mobile;
#[cfg(windows)]
use pagalink_tun_windows as driver;
#[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
pub async fn manage_service(_: ServiceAction) -> (ServiceState, Option<&'static str>) {
    (ServiceState::Unavailable, None)
}

#[derive(Default)]
pub struct Controller {
    mobile: Option<mobile::Bridge>,
    state: Option<watch::Receiver<Status>>,
    task: Option<JoinHandle<()>>,
    policy: Option<watch::Sender<dns::Policy>>,
    retry_full: std::sync::Arc<tokio::sync::Notify>,
    power: Option<watch::Sender<Power>>,
}

impl Controller {
    pub fn hosted(bridge: mobile::Bridge) -> Self {
        let mut controller = Self::default();
        controller.mobile = Some(bridge);
        controller
    }
    pub fn status(&self) -> Status {
        let Some(state) = &self.state else {
            return Status::Off;
        };
        let status = *state.borrow();
        if !matches!(status, Status::Failed(_))
            && self.task.as_ref().is_some_and(|t| t.is_finished())
        {
            Status::Failed("虚拟网卡已停止，请重新启用")
        } else {
            status
        }
    }
    pub async fn changed(&mut self) {
        match &mut self.state {
            Some(rx) => {
                if rx.changed().await.is_err() {
                    // The task has already published its final result. The
                    // controller remains stopped until an explicit restart.
                    std::future::pending().await
                }
            }
            None => std::future::pending().await,
        }
    }
    pub async fn stop(&mut self) {
        // Dropping the only status receiver cancels setup or forwarding.
        // Let the task release its control connection before returning.
        self.state = None;
        self.policy = None;
        self.power = None;
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
    fn begin(&mut self, engine: &Engine, settings: &Settings) -> Option<watch::Sender<Status>> {
        if self.state.is_some() || !settings.tunnel_enabled {
            return None;
        }
        // A settings save, policy change or wake recovery on the same
        // controller must not erase the current recording.
        engine.connections().clear();
        let (tx, rx) = watch::channel(Status::Authorizing);
        self.state = Some(rx);
        Some(tx)
    }
    pub fn start(
        &mut self,
        engine: &Engine,
        settings: &Settings,
        sessions: &HashMap<Uuid, ProfileStatus>,
    ) {
        let Some(tx) = self.begin(engine, settings) else {
            return;
        };
        {
            let (rules, changes) = watch::channel(dns::Policy::new(
                settings,
                sessions,
                &engine.local_networks(),
            ));
            self.policy = Some(rules);
            let (power, wake) = watch::channel(Power::Active);
            self.power = Some(power);
            self.retry_full = Default::default();
            let retry = self.retry_full.clone();
            let engine = engine.clone();
            let mobile = self.mobile.clone();
            self.task = Some(tokio::spawn(async move {
                #[cfg(any(windows, target_os = "linux"))]
                let _egress = if mobile.is_none() {
                    match engine.reserve_tunnel_egress() {
                        Ok(guard) => Some(guard),
                        Err(_) => {
                            tx.send_replace(Status::Failed(
                                "当前会话插件不支持物理出口绑定，请断开旧会话并更新插件",
                            ));
                            return;
                        }
                    }
                } else {
                    None
                };
                let result = if let Some(bridge) = mobile {
                    bridge.run(engine, changes, &tx, &retry, wake).await
                } else {
                    #[cfg(any(target_os = "macos", windows, target_os = "linux"))]
                    let result = driver::run(engine, changes, &tx, &retry, wake).await;
                    #[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
                    let result: Result<(), &'static str> = {
                        let _ = (engine, changes, retry, wake);
                        Err("当前平台未注册虚拟网卡宿主")
                    };
                    result
                };
                tx.send_replace(Status::Failed(result.err().unwrap_or("虚拟网卡已停止")));
            }));
        }
    }
    pub fn suspend(&self) {
        if let Some(tx) = &self.power {
            tx.send_replace(Power::Sleeping);
        }
    }
    pub fn resume(&self) {
        if let Some(tx) = &self.power {
            tx.send_replace(Power::Waking(tokio::time::Instant::now()));
        }
    }
    pub fn retry_full(&self) {
        if matches!(self.status(), Status::Fallback(_)) {
            self.retry_full.notify_one();
        }
    }
    pub fn update(
        &self,
        settings: &Settings,
        sessions: &HashMap<Uuid, ProfileStatus>,
        local: &pagalink_core::LocalNetworks,
    ) {
        if let Some(tx) = &self.policy {
            let next = dns::Policy::new(settings, sessions, local);
            tx.send_if_modified(|current| {
                if *current == next {
                    return false;
                }
                *current = next;
                true
            });
        }
    }
}
impl Drop for Controller {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

#[cfg(test)]
#[tokio::test]
async fn stop_waits_for_driver_cleanup_and_remains_idempotent() {
    let (tx, rx) = watch::channel(Status::Running);
    let (done, wait) = tokio::sync::oneshot::channel();
    let mut controller = Controller {
        mobile: None,
        state: Some(rx),
        task: Some(tokio::spawn(async move {
            tx.closed().await;
            wait.await.unwrap();
        })),
        policy: None,
        retry_full: Default::default(),
        power: None,
    };
    let stop = tokio::spawn(async move {
        controller.stop().await;
        controller.stop().await;
        controller.status()
    });
    tokio::task::yield_now().await;
    assert!(!stop.is_finished());
    done.send(()).unwrap();
    assert_eq!(stop.await.unwrap(), Status::Off);
}

#[cfg(test)]
#[tokio::test]
async fn only_a_new_tunnel_clears_connections_and_fences_late_records() {
    use pagalink_core::connections::{DialPath, Transport};
    let mut settings = Settings::default();
    let engine = Engine::new(&settings).unwrap();
    let mut controller = Controller::default();
    let log = engine.connections();
    let add = |period| {
        log.record(
            period,
            "example.test:80".into(),
            Transport::Tcp,
            DialPath::default(),
            Ok(()),
        )
    };
    add(log.begin());
    assert!(controller.begin(&engine, &settings).is_none());
    assert_eq!(log.snapshot().len(), 1);
    settings.tunnel_enabled = true;
    let _tx = controller.begin(&engine, &settings).unwrap();
    assert!(log.snapshot().is_empty());
    let old = log.begin();
    add(old);
    settings.tunnel_all = true;
    assert!(controller.begin(&engine, &settings).is_none());
    controller.stop().await;
    assert_eq!(log.snapshot().len(), 1);
    let _next = controller.begin(&engine, &settings).unwrap();
    add(old);
    assert!(log.snapshot().is_empty());
    add(log.begin());
    assert_eq!(log.snapshot().len(), 1);
    log.clear();
    assert!(log.snapshot().is_empty());
}

/// Exercise the real packet pump with a socket pair. No privileged helper,
/// no outgoing socket can be opened (both egress interfaces are absent).
#[cfg(all(target_os = "macos", feature = "integration-tests"))]
pub async fn test_packets(
    device: tokio::net::UnixDatagram,
    engine: Engine,
    settings: &Settings,
) -> std::io::Result<()> {
    use pagalink_tun_core::forward;
    let policy = dns::Policy::new(settings, &engine.statuses(), &engine.local_networks());
    let names = std::sync::Arc::new(dns::Names::default());
    // Simulate a successful helper acknowledgement without changing system DNS.
    names.set_full(policy.clash && policy.all_traffic);
    let (_tx, rx) = watch::channel(policy);
    let (_l, link) = watch::channel(std::sync::Arc::new(forward::Link::default()));
    let (reports, _observations) = tokio::sync::mpsc::channel(1);
    forward::run(driver::Utun(device), engine, rx, link, reports, names).await
}
