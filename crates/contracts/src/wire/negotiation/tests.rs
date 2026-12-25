use super::*;

fn session() -> SessionId {
    SessionId {
        profile: Uuid::from_bytes([0x11; 16]),
        generation: 1,
        boot: Uuid::from_bytes([0x22; 16]),
    }
}

#[tokio::test]
async fn build_38_bootstrap_and_runtime_bytes_are_frozen() {
    // These are build-38 postcard tags and field bytes, independent of
    // the current encoder. The leading four bytes count the payload only.
    let info = Protocol::Tailscale.plugin().info("0.1.1");
    for (msg, body) in [
        (Message::Identify, b"\x00".as_slice()),
        (
            Message::Hello(info),
            b"\x01\x09tailscale\x050.1.1\x01\x02\x01\x00\x00\x00",
        ),
        (Message::Authenticate(Secret::new("x")), b"\x03\x01x"),
        (Message::Ping, b"\x0c"),
        (Message::Stop, b"\x0f"),
        (Message::DerpRetry(None), b"\x19\x00"),
    ] {
        let mut expected = ((36 + body.len()) as u32).to_be_bytes().to_vec();
        expected.extend([20, 16]);
        expected.extend([0x11; 16]);
        expected.extend([1, 16]);
        expected.extend([0x22; 16]);
        expected.extend(body);
        let mut actual = Vec::new();
        Frame::new(session(), msg).write(&mut actual).await.unwrap();
        assert_eq!(actual, expected);
        let frame = Frame::read(&mut expected.as_slice()).await.unwrap();
        frame.accept(session()).unwrap();
    }
}

#[tokio::test]
async fn negotiation_tags_and_first_optional_topic_stay_stable() {
    let offer = IpcOffer {
        min: 20,
        max: 21,
        supported: NOTICES,
        required: 0,
    };
    let agreed = offer.negotiate(offer).unwrap();
    let ipc = agreed.session(session());
    let info = Protocol::Tailscale.plugin().info("0.1.1");
    for (frame, version, body) in [
        (
            Frame::new(session(), Message::Offer(info, offer)),
            20,
            b"\x1a\x09tailscale\x050.1.1\x01\x02\x01\x00\x00\x00\x14\x15\x01\x00".as_slice(),
        ),
        (
            Frame::new(session(), Message::Negotiate(offer)),
            20,
            b"\x1b\x14\x15\x01\x00",
        ),
        (
            Frame::new(session(), Message::Agreement(agreed)),
            20,
            b"\x1c\x15\x01",
        ),
        (ipc.frame(Message::Initialized).unwrap(), 21, b"\x1d"),
        (
            ipc.frame(ipc.relay_update(None).unwrap().unwrap()).unwrap(),
            21,
            b"\x1e\x01\x01\x00",
        ),
    ] {
        let mut bytes = Vec::new();
        frame.write(&mut bytes).await.unwrap();
        assert_eq!(bytes[4], version);
        assert_eq!(&bytes[40..], body);
    }
}

#[test]
fn highest_common_version_and_only_mutually_supported_features() {
    let host = IpcOffer::CURRENT;
    let extra = 1 << 63;
    let future = IpcOffer {
        min: 21,
        max: 25,
        supported: extra | NOTICES,
        required: NOTICES,
    };
    let agreed = host.negotiate(future).unwrap();
    assert_eq!(agreed, future.negotiate(host).unwrap());
    assert_eq!(agreed.version(), 21);
    assert_eq!(agreed.enabled, NOTICES);
    assert_eq!(
        IpcOffer::LEGACY.negotiate(host).unwrap().session(session()),
        IpcSession::legacy(session())
    );
    for (peer, error) in [
        (IpcOffer { min: 22, ..future }, Fault::PluginVersion),
        (
            IpcOffer {
                required: extra,
                ..future
            },
            Fault::PluginCapability,
        ),
        (
            IpcOffer {
                min: 21,
                max: 20,
                ..host
            },
            Fault::PluginMismatch,
        ),
        (
            IpcOffer {
                supported: 0,
                required: NOTICES,
                ..host
            },
            Fault::PluginMismatch,
        ),
        (
            IpcOffer {
                min: 19,
                max: 19,
                ..host
            },
            Fault::PluginMismatch,
        ),
    ] {
        assert_eq!(host.negotiate(peer), Err(error));
        assert_eq!(peer.negotiate(host), Err(error));
    }
    assert_eq!(
        IpcOffer {
            required: NOTICES,
            ..host
        }
        .negotiate(IpcOffer::LEGACY),
        Err(Fault::PluginCapability)
    );
}

#[tokio::test]
async fn negotiated_session_pins_version_generation_and_message_set() {
    let id = session();
    let legacy = IpcSession::legacy(id);
    let current = IpcOffer::CURRENT
        .negotiate(IpcOffer::CURRENT)
        .unwrap()
        .session(id);
    let plain = IpcOffer::CURRENT
        .negotiate(IpcOffer {
            supported: 0,
            ..IpcOffer::CURRENT
        })
        .unwrap()
        .session(id);
    assert!(plain.confirms_init());
    assert!(plain.relay_update(None).unwrap().is_none());
    assert!(matches!(
        legacy.relay_update(None),
        Ok(Some(Message::DerpRetry(None)))
    ));
    assert!(legacy.frame(Message::Initialized).is_err());
    assert!(current.frame(Message::DerpRetry(None)).is_err());
    assert!(
        current
            .frame(Message::Negotiate(IpcOffer::CURRENT))
            .is_err()
    );
    for (tx, rx) in [(legacy, current), (current, legacy)] {
        let mut bytes = Vec::new();
        tx.frame(Message::Ping)
            .unwrap()
            .write(&mut bytes)
            .await
            .unwrap();
        assert!(matches!(
            rx.read(&mut bytes.as_slice()).await,
            Err(Fault::Protocol)
        ));
        let mut stale = tx;
        stale.id.boot = Uuid::new_v4();
        assert!(matches!(
            stale.read(&mut bytes.as_slice()).await,
            Err(Fault::Stale)
        ));
        assert!(matches!(
            tx.read(&mut bytes.as_slice()).await,
            Ok(Message::Ping)
        ));
    }

    let mut bytes = Vec::new();
    let update = current.relay_update(None).unwrap().unwrap();
    current
        .frame(update)
        .unwrap()
        .write(&mut bytes)
        .await
        .unwrap();
    assert!(matches!(
        plain.read(&mut bytes.as_slice()).await,
        Err(Fault::Protocol)
    ));
    let Message::Notice(n) = current.read(&mut bytes.as_slice()).await.unwrap() else {
        panic!()
    };
    assert!(matches!(n.decode(), Ok(Some(Diagnostic::DerpRetry(None)))));
}

#[tokio::test]
async fn only_optional_topics_may_be_unknown_and_payloads_are_bounded() {
    let ipc = IpcOffer::CURRENT
        .negotiate(IpcOffer::CURRENT)
        .unwrap()
        .session(session());
    let mut bytes = Vec::new();
    // A nested command is opaque and must never be executed as a command.
    let payload = postcard::to_allocvec(&Message::Stop).unwrap();
    ipc.frame(Message::Notice(Notice {
        topic: 400,
        payload,
    }))
    .unwrap()
    .write(&mut bytes)
    .await
    .unwrap();
    ipc.frame(Message::Pong)
        .unwrap()
        .write(&mut bytes)
        .await
        .unwrap();
    let mut stream = bytes.as_slice();
    let Message::Notice(n) = ipc.read(&mut stream).await.unwrap() else {
        panic!()
    };
    assert!(n.decode().unwrap().is_none());
    assert!(matches!(ipc.read(&mut stream).await, Ok(Message::Pong)));
    for (topic, payload) in [(0, vec![]), (400, vec![0; MAX_NOTICE + 1])] {
        let mut wire = Vec::new();
        let mut invalid = ipc.frame(Message::Ping).unwrap();
        invalid.msg = Message::Notice(Notice { topic, payload });
        invalid.write(&mut wire).await.unwrap();
        assert!(matches!(
            ipc.read(&mut wire.as_slice()).await,
            Err(Fault::Protocol)
        ));
    }
    for payload in [vec![], vec![0, 1], vec![1, 0, 0, 0]] {
        let notice = Notice {
            topic: DERP_RETRY_V1,
            payload,
        };
        assert!(matches!(notice.decode(), Err(Fault::Protocol)));
    }
}
