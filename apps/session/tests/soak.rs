//! Local stability run. No local listeners, external gateways, credentials or OS changes.
//! PAGALINK_SOAK_SECONDS=28800 cargo test --release -p pagalink-session --test soak -- --ignored --nocapture
mod support;
use pagalink_contracts::{wire::*, *};
use pagalink_core::Engine;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    task::JoinSet,
    time::{Instant, sleep, timeout},
};

async fn ready(engine: &Engine, id: Uuid) -> SessionId {
    timeout(Duration::from_secs(12), async {
        loop {
            let state = engine.status(id).unwrap();
            if state.phase == Phase::Ready {
                return state.id;
            }
            assert!(
                state.phase.active(),
                "unexpected state {:?} ({:?})",
                state.phase,
                state.error
            );
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("first ready")
}

async fn open(
    engine: &Engine,
    id: Uuid,
    mark: char,
    jobs: &mut JoinSet<Result<()>>,
) -> DuplexStream {
    let flow = engine
        .open(Some(id), Target::new("db.corp.test", 5432).unwrap())
        .await
        .unwrap();
    let (mut app, entrance) = tokio::io::duplex(64 * 1024);
    jobs.spawn(flow.relay(entrance));
    let greeting = format!("{mark} 10.0.0.8:5432\n");
    let mut bytes = vec![0; greeting.len()];
    timeout(Duration::from_secs(5), app.read_exact(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(bytes, greeting.as_bytes());
    app
}

async fn echo(app: &mut DuplexStream, round: u64, mark: u8) {
    let mut body = [mark; 4096];
    body[..8].copy_from_slice(&round.to_le_bytes());
    let mut reply = [0; 4096];
    timeout(Duration::from_secs(5), async {
        app.write_all(&body).await.unwrap();
        app.read_exact(&mut reply).await.unwrap();
    })
    .await
    .expect("echo deadline");
    assert!(body == reply);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "manual soak run, defaults to eight hours"]
async fn t09_keep_same_address_streams_through_periodic_refresh() {
    let duration: u64 = std::env::var("PAGALINK_SOAK_SECONDS")
        .ok()
        .map(|v| v.parse().unwrap())
        .unwrap_or(28800);
    assert!((35..=172800).contains(&duration));
    let change_links = std::env::var("PAGALINK_SOAK_CHANGES").as_deref() == Ok("1");
    let profiles = vec![Profile::demo(false), Profile::demo(true)];
    let [a, b] = [profiles[0].id, profiles[1].id];
    let engine = Engine::new(&Settings {
        profiles,
        ..Default::default()
    })
    .unwrap()
    .with_test_plugins(support::plugin_dir());
    let keys = [a, b].map(|id| engine.connect(id, Secret::new("")).unwrap());
    let initial = tokio::join!(ready(&engine, a), ready(&engine, b));
    assert_eq!([initial.0, initial.1], keys);
    let mut jobs = JoinSet::new();
    let mut left = open(&engine, a, 'A', &mut jobs).await;
    let mut right = open(&engine, b, 'B', &mut jobs).await;
    let start = Instant::now();
    let mut rounds = 0u64;
    let mut revisions = [1u64; 2];
    let mut peak = [0u64; 2];
    let mut refresh_epochs = [0u64; 2];
    let mut simulated_changes = 0;
    let mut report_at = 0u64;
    loop {
        engine.controller_tick();
        if change_links && rounds % 150 == 1 {
            for _ in 0..3 {
                engine.network_changed();
                simulated_changes += 1;
            }
            // Include the response deadlines, not just the final revision.
            let current = tokio::join!(ready(&engine, a), ready(&engine, b));
            assert_eq!([current.0, current.1], keys);
        }
        tokio::join!(
            echo(&mut left, rounds, b'A'),
            echo(&mut right, rounds, b'B')
        );
        rounds += 1;
        for (i, key) in keys.iter().enumerate() {
            let status = engine.status(key.profile).unwrap();
            assert_eq!(status.id, *key);
            assert_eq!(status.flows, 1);
            assert!(matches!(status.phase, Phase::Ready | Phase::Preparing));
            let snapshot = status.snapshot.unwrap();
            let revision = snapshot.revision;
            assert!(snapshot.refresh_epoch >= refresh_epochs[i]);
            assert!(snapshot.refresh_epoch >= simulated_changes);
            refresh_epochs[i] = snapshot.refresh_epoch;
            assert!(revision >= revisions[i]);
            revisions[i] = revision;
            peak[i] = peak[i].max(status.peak_queued);
        }
        let seconds = start.elapsed().as_secs();
        if seconds >= report_at || seconds >= duration {
            println!(
                "local soak elapsed={seconds}s rounds={rounds} snapshots={revisions:?} queue_peaks={peak:?} simulated_changes={simulated_changes} epochs={refresh_epochs:?}"
            );
            report_at = seconds + 300;
        }
        if seconds >= duration {
            break;
        }
        sleep(Duration::from_secs(2)).await;
    }
    assert!(revisions.iter().all(|r| *r > 1 && *r >= duration / 30));
    assert!(peak.iter().all(|p| *p <= (WINDOW * CHUNK) as u64));
    left.shutdown().await.unwrap();
    right.shutdown().await.unwrap();
    while let Some(res) = timeout(Duration::from_secs(5), jobs.join_next())
        .await
        .unwrap()
    {
        res.unwrap().unwrap();
    }
    engine.shutdown().await;
    assert!(
        engine
            .statuses()
            .values()
            .all(|s| s.pid.is_none() && s.phase == Phase::Offline && s.snapshot.is_none())
    );
}
