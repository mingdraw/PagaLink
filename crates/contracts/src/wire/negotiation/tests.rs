use super::*;

fn session() -> SessionId {
    SessionId {
        profile: Uuid::from_bytes([0x11; 16]),
        generation: 1,
        boot: Uuid::from_bytes([0x22; 16]),
    }
}

#[tokio::test]
async fn cancelled_reader_resumes_partial_header_and_body_for_both_versions() {
    for offer in [IpcOffer::LEGACY, IpcOffer::CURRENT] {
        let ipc = IpcOffer::CURRENT
            .negotiate(offer)
            .unwrap()
            .session(session());
        let mut bytes = vec![];
        for msg in [
            Message::Ping,
            Message::Authenticate(Secret::new("synthetic-only")),
            Message::Stop,
        ] {
            ipc.frame(msg).unwrap().write(&mut bytes).await.unwrap();
        }
        let (mut tx, rx) = tokio::io::duplex(512);
        let mut reader = FrameReader::new(ipc, rx);
        tx.write_all(&bytes[..2]).await.unwrap();
        tokio::select! {
            biased;
            _ = reader.recv() => panic!("accepted a partial header"),
            _ = std::future::ready(()) => {}
        }
        let split = bytes.len() - 45;
        tx.write_all(&bytes[2..split]).await.unwrap();
        assert!(matches!(reader.recv().await, Ok(Message::Ping)));
        tokio::select! {
            biased;
            _ = reader.recv() => panic!("accepted a partial body"),
            _ = std::future::ready(()) => {}
        }
        tx.write_all(&bytes[split..]).await.unwrap();
        assert!(
            matches!(reader.recv().await, Ok(Message::Authenticate(s)) if s.matches(b"synthetic-only"))
        );
        assert!(reader.buf[4..reader.offset].iter().all(|b| *b == 0));
        assert!(matches!(reader.recv().await, Ok(Message::Stop)));
        drop(tx);
        assert!(matches!(reader.recv().await, Err(Fault::ProcessLost)));
    }
}

#[tokio::test]
async fn batches_preserve_order_stop_at_secrets_and_bound_large_frames() {
    let ipc = IpcSession::legacy(session());
    let mut bytes = vec![];
    let mut scratch = FrameBuf::default();
    let mut messages = [
        Message::Pong,
        Message::Authenticate(Secret::new("x".repeat(80 * 1024))),
        Message::Stop,
    ]
    .into_iter();
    ipc.frame(Message::Ping)
        .unwrap()
        .write_batch(&mut bytes, &mut scratch, || {
            messages.next().map(|m| ipc.frame(m)).transpose()
        })
        .await
        .unwrap();
    assert!(scratch.0.is_empty() && scratch.0.capacity() <= FRAME_BUF_SHRINK_AT);
    assert_eq!(messages.len(), 1);
    ipc.frame(messages.next().unwrap())
        .unwrap()
        .write(&mut bytes)
        .await
        .unwrap();
    let mut reader = FrameReader::new(ipc, bytes.as_slice());
    assert!(matches!(reader.recv().await, Ok(Message::Ping)));
    assert!(matches!(reader.recv().await, Ok(Message::Pong)));
    assert!(
        matches!(reader.recv().await, Ok(Message::Authenticate(s)) if s.expose().len()==80*1024)
    );
    assert!(matches!(reader.recv().await, Ok(Message::Stop)));
    assert!(reader.buf.capacity() <= FRAME_BUF_SHRINK_AT);

    let (mut writer, _blocked) = tokio::io::duplex(1);
    let auth = ipc
        .frame(Message::Authenticate(Secret::new("test-only")))
        .unwrap();
    tokio::select! {
        biased;
        _ = auth.write_buffered(&mut writer, &mut scratch) => panic!("write did not block"),
        _ = std::future::ready(()) => {}
    }
    assert!(scratch.0.is_empty());
}

#[tokio::test]
async fn bulk_writes_reuse_the_buffer_after_an_oversized_message() {
    let ipc = IpcSession::legacy(session());
    let mut scratch = FrameBuf::default();
    let mut sink = tokio::io::sink();
    ipc.frame(Message::Authenticate(Secret::new("x".repeat(80 * 1024))))
        .unwrap()
        .write_buffered(&mut sink, &mut scratch)
        .await
        .unwrap();
    for _ in 0..2 {
        let data = || {
            ipc.frame(Message::Stream {
                flow: u64::MAX,
                signal: Signal::Data(vec![1; CHUNK]),
            })
        };
        data()
            .unwrap()
            .write_batch(&mut sink, &mut scratch, || data().map(Some))
            .await
            .unwrap();
        assert!((3 * CHUNK..=FRAME_BUF_SHRINK_AT).contains(&scratch.0.capacity()));
    }
}

#[tokio::test]
async fn coalesced_frames_enforce_identity_version_and_fail_on_invalid_lengths() {
    let ipc = IpcSession::legacy(session());
    let first = ipc.frame(Message::Ping).unwrap();
    for different_version in [false, true] {
        let mut second = ipc.frame(Message::Stop).unwrap();
        if different_version {
            second.version += 1;
        } else {
            second.session.generation += 1;
        }
        let mut bytes = vec![];
        first.write(&mut bytes).await.unwrap();
        second.write(&mut bytes).await.unwrap();
        let mut reader = FrameReader::new(ipc, bytes.as_slice());
        assert!(matches!(reader.recv().await, Ok(Message::Ping)));
        let expected = if different_version {
            Fault::Protocol
        } else {
            Fault::Stale
        };
        assert_eq!(reader.recv().await.err(), Some(expected));
        bytes.clear();
        let mut next = Some(second);
        let result = first
            .write_batch(&mut bytes, &mut FrameBuf::default(), || Ok(next.take()))
            .await;
        assert_eq!(result, Err(Fault::Protocol));
        assert!(bytes.is_empty());
    }
    for (data, error) in [
        (vec![0; 4], Fault::Protocol),
        (vec![255; 4], Fault::Protocol),
        (vec![0, 0, 0, 50, 1], Fault::ProcessLost),
        (vec![0, 0, 0, 1, 0], Fault::Protocol),
    ] {
        let mut reader = FrameReader::new(ipc, data.as_slice());
        assert_eq!(reader.recv().await.err(), Some(error));
        assert!(reader.buf.iter().skip(4).all(|b| *b == 0));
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
        (
            Message::Stream {
                flow: 11,
                signal: Signal::Data(b"abc".to_vec()),
            },
            b"\x09\x0b\x02\x03abc",
        ),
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
fn initial_mac_is_scoped_to_two_compatible_atrust_peers() {
    let atrust = Protocol::ATrust.plugin().ipc;
    for peer in [
        IpcOffer::LEGACY,
        IpcOffer::CURRENT, // build 54, IPC 24 without automatic reporting
        IpcOffer { max: 23, ..atrust },
        Protocol::EasyConnect.plugin().ipc,
        atrust,
    ] {
        let agreement = atrust.negotiate(peer).unwrap();
        assert_eq!(agreement, peer.negotiate(atrust).unwrap());
        let ipc = agreement.session(session());
        assert_eq!(ipc.reports_atrust_mac(), peer == atrust);
        assert_eq!(ipc.supports_captcha_link(), peer.max >= 24);
    }
    for protocol in Protocol::SUPPORTED {
        let offer = protocol.plugin().ipc;
        assert_eq!(
            offer
                .negotiate(offer)
                .unwrap()
                .session(session())
                .reports_atrust_mac(),
            *protocol == Protocol::ATrust
        );
    }
}

#[test]
fn terminal_binding_and_end_reasons_require_current_peers() {
    let current = IpcOffer::CURRENT;
    for max in BASELINE..=VERSION {
        let ipc = current
            .negotiate(IpcOffer { max, ..current })
            .unwrap()
            .session(session());
        let check = |make: &dyn Fn() -> Message, allowed| {
            assert_eq!(ipc.frame(make()).is_ok(), allowed);
            assert_eq!(
                ipc.accept(Frame {
                    version: max,
                    session: session(),
                    msg: make(),
                })
                .is_ok(),
                allowed
            );
        };
        let binding = || {
            Message::Challenge(Challenge {
                id: Uuid::new_v4(),
                kind: ChallengeKind::ATrustBind { report_link: true },
                expires_at: now() + CODE_TTL,
                image: vec![],
            })
        };
        let failure = Fault::SessionEnded(crate::SessionEnd::Timeout);
        check(&binding, max >= 22);
        check(
            &|| {
                Message::Challenge(Challenge {
                    id: Uuid::new_v4(),
                    kind: ChallengeKind::ATrustCaptcha,
                    expires_at: now() + CODE_TTL,
                    image: vec![0],
                })
            },
            max >= 24,
        );
        let consent = || Message::ATrustCaptchaWithLink {
            id: Uuid::new_v4(),
            value: Secret::new("fixture"),
        };
        assert!(consent().is_sensitive());
        check(&consent, max >= 24);
        let replace = |required, name: &str| {
            Message::Challenge(Challenge {
                id: Uuid::new_v4(),
                kind: ChallengeKind::ATrustReplace(TerminalSelection {
                    limit: 1,
                    required,
                    devices: vec![TrustedTerminal {
                        name: name.into(),
                        platform: "Windows".into(),
                        bound_at: String::new(),
                    }],
                }),
                expires_at: now() + CODE_TTL,
                image: vec![],
            })
        };
        assert!(replace(1, "office").is_sensitive());
        check(&|| replace(1, "office"), max >= 23);
        check(&|| replace(0, "office"), false);
        check(&|| replace(2, "office"), false);
        check(&|| replace(1, "not\na label"), false);
        check(&|| replace(1, "https://not-a-label.example"), false);
        check(&|| Message::Failure(failure), max >= 22);
        for problem in [
            crate::AuthProblem::ReportRejected,
            crate::AuthProblem::CheckRejected,
            crate::AuthProblem::BindingRejected,
            crate::AuthProblem::ReplacementRejected,
        ] {
            let rejected = Fault::AuthRejected(problem, Some(10_000_006));
            check(&|| Message::Failure(rejected), max >= 24);
            check(
                &|| Message::Stream {
                    flow: 1,
                    signal: Signal::Reset(rejected),
                },
                false,
            );
            let Message::Failure(sent) = ipc.frame(ipc.failure(rejected)).unwrap().msg else {
                panic!()
            };
            assert_eq!(
                sent,
                if max < 24 {
                    Fault::AuthResponse
                } else {
                    rejected
                }
            );
        }
        check(&|| Message::Demo(DemoAction::Kick), max >= 22);
        for phase in [
            Phase::SessionTimedOut,
            Phase::ForcedOffline,
            Phase::SessionEnded,
        ] {
            check(&|| Message::Phase(phase), max >= 22);
        }
        check(
            &|| Message::Failure(Fault::EasySessionEnded(crate::SessionEnd::Timeout)),
            true,
        );
        check(
            &|| Message::Stream {
                flow: 1,
                signal: Signal::Reset(failure),
            },
            false,
        );
        for reason in [
            crate::SessionEnd::DeviceRemoved,
            crate::SessionEnd::DeviceExpired,
        ] {
            let invalid = Fault::EasySessionEnded(reason);
            check(&|| Message::Failure(invalid), false);
            check(
                &|| Message::Stream {
                    flow: 1,
                    signal: Signal::Reset(invalid),
                },
                false,
            );
            let fault = Fault::SessionEnded(reason);
            let Message::Failure(sent) = ipc.failure(fault) else {
                panic!()
            };
            assert_eq!(
                sent,
                if max < 22 {
                    Fault::TailnetExpired
                } else {
                    fault
                }
            );
        }
        let Message::Failure(reason) = ipc.frame(ipc.failure(failure)).unwrap().msg else {
            panic!()
        };
        assert_eq!(
            reason,
            if max < 22 {
                Fault::Reauthenticate
            } else {
                failure
            }
        );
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
    assert_eq!(agreed.version(), VERSION);
    assert_eq!(agreed.enabled, NOTICES);
    assert_eq!(
        IpcOffer::LEGACY.negotiate(host).unwrap().session(session()),
        IpcSession::legacy(session())
    );
    for (peer, error) in [
        (
            IpcOffer {
                min: VERSION + 1,
                ..future
            },
            Fault::PluginVersion,
        ),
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
