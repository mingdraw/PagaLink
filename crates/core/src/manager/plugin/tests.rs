use super::*;
use tokio::io::{AsyncReadExt, duplex};

fn id() -> SessionId {
    SessionId {
        profile: Uuid::new_v4(),
        generation: 1,
        boot: Uuid::new_v4(),
    }
}

#[tokio::test]
async fn tunnel_and_legacy_peers_cannot_race_past_identification() {
    let engine = Engine::with_launcher(
        &Settings::default(),
        InProcessLauncher(|protocol: Protocol, mut stream: tokio::io::DuplexStream| {
            Ok(async move {
                let frame = Frame::read(&mut stream).await?;
                let id = frame.session;
                assert!(matches!(frame.accept(id)?, Message::Identify));
                Frame::new(id, Message::Hello(protocol.plugin().info("1.0.0")))
                    .write(&mut stream)
                    .await?;
                std::future::pending::<Result<()>>().await
            })
        }),
    )
    .unwrap();
    let (legacy, _, ipc) = engine.launch(id(), Protocol::EasyConnect).await.unwrap();
    assert!(!ipc.physical_egress());
    assert!(engine.reserve_tunnel_egress().is_err());
    drop(legacy);
    let guard = engine.reserve_tunnel_egress().unwrap();
    assert!(matches!(
        engine.launch(id(), Protocol::EasyConnect).await,
        Err(Fault::PluginCapability)
    ));
    let mut current = engine.launcher.launch(Protocol::EasyConnect).unwrap();
    let ipc = IpcOffer::CURRENT
        .negotiate(IpcOffer::CURRENT)
        .unwrap()
        .session(id());
    engine.admit_plugin(&mut current, ipc).unwrap();
    drop(guard);
    assert!(engine.launch(id(), Protocol::EasyConnect).await.is_ok());
}

#[tokio::test]
async fn legacy_and_extended_peers_choose_the_highest_common_version() {
    let spec = Protocol::Tailscale.plugin();
    for (offer, expected) in [
        (None, BASELINE),
        (Some(IpcOffer::LEGACY), BASELINE),
        (Some(IpcOffer::CURRENT), VERSION),
        (
            Some(IpcOffer {
                max: VERSION + 1,
                supported: u64::MAX,
                ..IpcOffer::CURRENT
            }),
            VERSION,
        ),
    ] {
        let id = id();
        let (mut input, mut output) = duplex(2048);
        let response = if let Some(peer) = offer {
            Message::Offer(spec.info("3.7.5"), peer)
        } else {
            Message::Hello(spec.info("3.7.5"))
        };
        Frame::new(id, response).write(&mut input).await.unwrap();
        if let Some(peer) = offer {
            let agreed = peer.negotiate(spec.ipc).unwrap();
            Frame::new(id, Message::Agreement(agreed))
                .write(&mut input)
                .await
                .unwrap();
        }
        let mut requests = Vec::new();
        let (info, ipc) = identify(id, spec, &mut requests, &mut output)
            .await
            .unwrap();
        assert_eq!(info.version, "3.7.5");
        assert_eq!(ipc.version(), expected);
        let mut data = requests.as_slice();
        assert!(matches!(
            Frame::read(&mut data).await.unwrap().accept(id),
            Ok(Message::Identify)
        ));
        if offer.is_some() {
            assert!(
                matches!(Frame::read(&mut data).await.unwrap().accept(id), Ok(Message::Negotiate(local)) if local == spec.ipc)
            );
        }
        assert!(data.is_empty());
    }
}

#[tokio::test]
async fn reject_incompatible_peers_before_sending_any_profile_or_secret() {
    let spec = Protocol::ATrust.plugin();
    let current = spec.ipc;
    let unknown = 1 << 40;
    let mut incompatible = spec.info("4.0.0");
    incompatible.capabilities.node_review = false;
    let too_new = IpcOffer {
        min: VERSION + 1,
        max: VERSION + 2,
        ..current
    };
    let needs_feature = IpcOffer {
        supported: unknown,
        required: unknown,
        ..current
    };
    let requires_new_host = PluginSpec {
        ipc: IpcOffer {
            min: VERSION,
            ..current
        },
        ..spec
    };
    let needs_notices = PluginSpec {
        ipc: IpcOffer {
            required: NOTICES,
            ..current
        },
        ..spec
    };
    for (host, reply, error) in [
        (
            spec,
            Message::Offer(spec.info("1.2.3"), too_new),
            Fault::PluginVersion,
        ),
        (
            spec,
            Message::Offer(spec.info("1.2.3"), needs_feature),
            Fault::PluginCapability,
        ),
        (
            requires_new_host,
            Message::Hello(spec.info("1.2.3")),
            Fault::PluginVersion,
        ),
        (
            needs_notices,
            Message::Hello(spec.info("1.2.3")),
            Fault::PluginCapability,
        ),
        (
            spec,
            Message::Offer(incompatible, current),
            Fault::PluginMismatch,
        ),
        (
            spec,
            Message::Offer(Protocol::EasyConnect.plugin().info("1.2.3"), current),
            Fault::PluginMismatch,
        ),
        (
            spec,
            Message::Offer(spec.info("broken"), current),
            Fault::PluginMismatch,
        ),
    ] {
        let id = id();
        let mut replies = Vec::new();
        Frame::new(id, reply).write(&mut replies).await.unwrap();
        let mut requests = Vec::new();
        assert_eq!(
            identify(id, host, &mut requests, &mut replies.as_slice()).await,
            Err(error)
        );
        let mut data = requests.as_slice();
        assert!(matches!(
            Frame::read(&mut data).await.unwrap().accept(id),
            Ok(Message::Identify)
        ));
        assert!(data.is_empty());
    }
}

#[tokio::test]
async fn incorrect_or_missing_confirmation_cannot_trigger_a_legacy_retry() {
    let spec = Protocol::FortiClient.plugin();
    let old = spec.ipc.negotiate(IpcOffer::LEGACY).unwrap();
    let plain = spec
        .ipc
        .negotiate(IpcOffer {
            supported: 0,
            ..spec.ipc
        })
        .unwrap();
    for wrong in [
        Message::Agreement(old),
        Message::Agreement(plain),
        Message::Hello(spec.info("1.0.0")),
        Message::Pong,
    ] {
        let id = id();
        let mut replies = Vec::new();
        Frame::new(id, Message::Offer(spec.info("1.0.0"), spec.ipc))
            .write(&mut replies)
            .await
            .unwrap();
        Frame::new(id, wrong).write(&mut replies).await.unwrap();
        let mut requests = Vec::new();
        assert_eq!(
            identify(id, spec, &mut requests, &mut replies.as_slice()).await,
            Err(Fault::PluginMismatch)
        );
        let mut data = requests.as_slice();
        assert!(matches!(
            Frame::read(&mut data).await.unwrap().msg,
            Message::Identify
        ));
        assert!(matches!(
            Frame::read(&mut data).await.unwrap().msg,
            Message::Negotiate(_)
        ));
        assert!(data.is_empty());
    }
}

#[tokio::test]
async fn initialization_can_never_write_credentials() {
    let id = id();
    for peer in [IpcOffer::LEGACY, IpcOffer::CURRENT] {
        let ipc = IpcOffer::CURRENT.negotiate(peer).unwrap().session(id);
        let mut written = Vec::new();
        assert_eq!(
            initialize(
                ipc,
                Message::Authenticate(Secret::new("synthetic")),
                &mut written,
                &mut &[][..],
            )
            .await,
            Err(Fault::PluginMismatch)
        );
        assert!(written.is_empty());
    }
}

#[tokio::test]
async fn init_barrier_does_not_accept_a_phase_stale_id_or_version_switch() {
    let p = Profile::demo(false);
    let id = SessionId {
        profile: p.id,
        ..id()
    };
    let ipc = IpcOffer::CURRENT
        .negotiate(IpcOffer::CURRENT)
        .unwrap()
        .session(id);
    let mut stale = ipc.frame(Message::Initialized).unwrap();
    stale.session.generation += 1;
    for wrong in [
        ipc.frame(Message::Phase(Phase::Authenticating)).unwrap(),
        stale,
        Frame::new(id, Message::Initialized),
    ] {
        let (mut from_host, mut writer) = duplex(4096);
        let mut response = Vec::new();
        wrong.write(&mut response).await.unwrap();
        assert_eq!(
            initialize(
                ipc,
                Message::Init(p.clone()),
                &mut writer,
                &mut response.as_slice()
            )
            .await,
            Err(Fault::PluginMismatch)
        );
        drop(writer);
        assert!(matches!(
            ipc.read(&mut from_host).await.unwrap(),
            Message::Init(_)
        ));
        assert_eq!(from_host.read(&mut [0]).await.unwrap(), 0);
    }
}
