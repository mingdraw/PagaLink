//! Only temporary copies are replaced. No modification to the build or signed app.
mod support;
use pagalink_contracts::{wire::*, *};
use pagalink_core::Engine;
use std::{fs, path::Path, process::Stdio, time::Duration};
use tokio::{process::Command, time::timeout};

fn copy_plugin(dir: &Path, source: Protocol, destination: Protocol) {
    let original = support::plugin_dir().join(source.plugin().executable());
    let temporary = dir.join("pending");
    fs::copy(original, &temporary).unwrap();
    fs::rename(temporary, dir.join(destination.plugin().executable())).unwrap();
}

async fn wait(engine: &Engine, session: SessionId, phase: Phase) {
    let mut changes = engine.subscribe();
    loop {
        let status = engine.status(session.profile).unwrap();
        assert_eq!(status.id, session);
        if status.phase == phase {
            return;
        }
        assert!(
            status.phase.active(),
            "unexpected phase {:?}, {:?}",
            status.phase,
            status.error
        );
        changes.changed().await.unwrap();
    }
}

#[tokio::test]
async fn wrong_or_missing_plugin_blocks_only_the_selected_type_before_login_or_probe() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let gateway = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cfg = Profile {
        protocol: Protocol::ATrust,
        gateway: format!("http://{}", gateway.local_addr().unwrap()),
        username: "fixture".into(),
        ..Profile::demo(false)
    };
    let engine = Engine::new(&Settings {
        profiles: vec![cfg.clone()],
        ..Settings::default()
    })
    .unwrap()
    .with_test_plugins(dir);
    let p = cfg.protocol;
    let other = Protocol::EasyConnect;
    copy_plugin(dir, other, other);
    assert_eq!(
        engine.check_gateway(cfg.id).await,
        Err(Fault::MissingProcess)
    );
    assert_eq!(engine.check_plugin(other).await.unwrap().id, "easyconnect");
    copy_plugin(dir, other, p);
    assert_eq!(
        engine.check_gateway(cfg.id).await,
        Err(Fault::PluginMismatch)
    );
    let id = engine.connect(cfg.id, Secret::new("fixture")).unwrap();
    timeout(Duration::from_secs(10), wait(&engine, id, Phase::Failed))
        .await
        .unwrap();
    let state = engine.status(cfg.id).unwrap();
    assert_eq!(state.error, Some(Fault::PluginMismatch));
    assert!(state.plugin_version.is_none() && state.snapshot.is_none());
    assert_eq!(state.attempts, 0);
    assert!(
        timeout(Duration::from_millis(100), gateway.accept())
            .await
            .is_err()
    );
    copy_plugin(dir, p, p);
    assert_eq!(engine.check_plugin(p).await.unwrap().id, "atrust");
    assert_eq!(engine.check_plugin(other).await.unwrap().id, "easyconnect");
    engine.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn new_sessions_recheck_the_file_while_an_existing_plugin_keeps_its_pipes() {
    timeout(Duration::from_secs(12), async {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let a = Profile::demo(false);
        let mut b = Profile::demo(false);
        b.alias = "same type".into();
        let p = a.protocol;
        let engine = Engine::new(&Settings {
            profiles: vec![a.clone(), b.clone()],
            ..Settings::default()
        })
        .unwrap()
        .with_test_plugins(dir);
        let file = p.plugin().executable();
        std::os::unix::fs::symlink(support::plugin_dir().join(&file), dir.join(&file)).unwrap();
        assert_eq!(engine.check_plugin(p).await, Err(Fault::MissingProcess));
        copy_plugin(dir, p, p);
        let original = engine.connect(a.id, Secret::new("")).unwrap();
        wait(&engine, original, Phase::Ready).await;
        let pid = engine.status(a.id).unwrap().pid.unwrap();
        engine.verify_demo(original, p).await.unwrap();
        copy_plugin(dir, Protocol::ATrust, p);
        assert_eq!(engine.check_plugin(p).await, Err(Fault::PluginMismatch));
        engine.verify_demo(original, p).await.unwrap();
        copy_plugin(dir, p, p);
        let fresh = engine.connect(b.id, Secret::new("")).unwrap();
        wait(&engine, fresh, Phase::Ready).await;
        assert_ne!(engine.status(b.id).unwrap().pid.unwrap(), pid);
        assert_eq!(engine.status(a.id).unwrap().pid.unwrap(), pid);
        engine.verify_demo(fresh, p).await.unwrap();
        engine.verify_demo(original, p).await.unwrap();
        engine.shutdown().await;
    })
    .await
    .expect("plugin replacement stalled a running profile");
}

#[tokio::test]
async fn plugin_rejects_legacy_or_cross_protocol_commands_before_network_access() {
    let gateway = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = Protocol::ATrust;
    let cfg = Profile {
        protocol: Protocol::EasyConnect,
        gateway: format!("http://{}", gateway.local_addr().unwrap()),
        username: "fixture".into(),
        ..Profile::demo(false)
    };
    let id = SessionId {
        profile: cfg.id,
        generation: 1,
        boot: Uuid::new_v4(),
    };
    for case in 0..4 {
        let mut child = Command::new(support::plugin_dir().join(p.plugin().executable()))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = child.stdout.take().unwrap();
        let mut request = Frame::new(id, Message::Identify);
        if case == 0 {
            request.version = BASELINE - 1;
        } else {
            support::identify(id, p, &mut stdin, &mut stdout).await;
            request.msg = match case {
                1 => Message::Init(cfg.clone()),
                2 => Message::CheckGateway {
                    protocol: cfg.protocol,
                    gateway: cfg.gateway.clone(),
                    pin: None,
                },
                _ => {
                    request.session.boot = Uuid::new_v4();
                    Message::Stop
                }
            };
        }
        request.write(&mut stdin).await.unwrap();
        assert!(
            !timeout(Duration::from_secs(3), child.wait())
                .await
                .unwrap()
                .unwrap()
                .success()
        );
    }
    assert!(
        timeout(Duration::from_millis(100), gateway.accept())
            .await
            .is_err()
    );
}
