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
fn host_flow_limits_require_both_peers_and_ipc_33() {
    for offer in [IpcOffer::CURRENT, IpcOffer::ATRUST, IpcOffer::MIHOMO] {
        assert!(
            offer
                .negotiate(offer)
                .unwrap()
                .session(session())
                .host_flow_limits()
        );
        for older in [
            IpcOffer { max: 32, ..offer },
            IpcOffer {
                supported: offer.supported & !HOST_FLOW_LIMITS,
                ..offer
            },
        ] {
            for (host, plugin) in [(offer, older), (older, offer)] {
                let ipc = host.negotiate(plugin).unwrap().session(session());
                assert!(!ipc.host_flow_limits());
                assert!(ipc.datagrams());
                assert_eq!(ipc.clash_egress(), offer == IpcOffer::MIHOMO);
            }
        }
    }
}

#[test]
fn egress_is_optional_and_requires_both_peers_even_at_the_same_version() {
    for current in [IpcOffer::CURRENT, IpcOffer::MIHOMO, IpcOffer::ATRUST] {
        let prior = IpcOffer {
            supported: current.supported & !PHYSICAL_EGRESS,
            ..current
        };
        for (a, b) in [(prior, current), (current, prior)] {
            let ipc = a.negotiate(b).unwrap().session(session());
            assert_eq!(ipc.version(), VERSION);
            assert!(!ipc.physical_egress());
        }
        assert!(
            current
                .negotiate(current)
                .unwrap()
                .session(session())
                .physical_egress()
        );
    }
}

#[test]
fn highest_common_version_and_only_mutually_supported_features() {
    let host = IpcOffer::CURRENT;
    let extra = 1 << 63;
    let future = IpcOffer {
        min: 21,
        max: VERSION + 1,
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
async fn only_the_negotiated_mihomo_plugin_can_receive_policy_or_publish_it() {
    let offer = IpcOffer::MIHOMO;
    let old = IpcOffer {
        max: 24,
        ..IpcOffer::CURRENT
    };
    assert_eq!(offer.negotiate(old), Err(Fault::PluginVersion));
    assert_eq!(
        offer.negotiate(IpcOffer::CURRENT),
        Err(Fault::PluginCapability)
    );
    let ipc = offer.negotiate(offer).unwrap().session(session());
    let ordinary = IpcOffer::CURRENT
        .negotiate(IpcOffer::CURRENT)
        .unwrap()
        .session(session());
    let command = |revision| Message::ClashControl {
        epoch: 1,
        revision,
        choice: ClashChoice::Mode(ClashMode::Rule),
    };
    assert!(ipc.frame(command(0)).is_err());
    for other in [ordinary, IpcSession::legacy(session())] {
        assert!(other.frame(command(1)).is_err());
        assert!(other.frame(Message::Failure(Fault::ClashRejected)).is_err());
    }
    let snapshot = Snapshot {
        revision: 1,
        refresh_epoch: 0,
        resources: Vec::new().into(),
    };
    assert!(
        ipc.frame(Message::Publish(snapshot.clone(), None, None))
            .is_err()
    );
    let publish = |name: &str, selected| Message::ClashPublish {
        snapshot: snapshot.clone(),
        state: ClashState {
            catalog: None,
            mode: ClashMode::Rule,
            rules: 1,
            nodes: 1,
            warning: None,
            limited: false,
            groups: vec![ClashGroup {
                name: name.into(),
                selected: Some(selected),
                members: vec!["Node".into()],
            }],
        },
    };
    assert!(ordinary.frame(publish("web", 0)).is_err());
    assert!(ipc.frame(publish("https://example.test/", 0)).is_err());
    assert!(ipc.frame(publish("web", 1)).is_err());
    let mut bytes = vec![];
    ipc.frame(publish("web", 0))
        .unwrap()
        .write(&mut bytes)
        .await
        .unwrap();
    assert!(matches!(
        FrameReader::new(ipc, bytes.as_slice()).recv().await,
        Ok(Message::ClashPublish { .. })
    ));
    assert!(
        FrameReader::new(ordinary, bytes.as_slice())
            .recv()
            .await
            .is_err()
    );
}

#[tokio::test]
async fn mihomo_flow_traces_require_the_negotiated_extension() {
    use crate::ConnectionOptions;
    let offer = IpcOffer::MIHOMO;
    let current = offer.negotiate(offer).unwrap().session(session());
    let old = IpcOffer {
        max: 25,
        supported: CLASH,
        ..offer
    };
    let p = Profile {
        id: session().profile,
        protocol: Protocol::Mihomo,
        gateway: "https://subscription.test".into(),
        options: ConnectionOptions::Mihomo {
            subscription: Uuid::new_v4(),
        },
        ..Profile::demo(false)
    };
    let legacy = old.negotiate(offer).unwrap().session(session());
    assert_eq!(legacy, offer.negotiate(old).unwrap().session(session()));
    assert!(legacy.clash() && !legacy.clash_details());
    assert!(legacy.frame(Message::Init(p.clone())).is_ok());
    assert!(current.frame(Message::Init(p)).is_ok());
    assert!(current.frame(Message::Reserved26Request).is_err());
    assert!(current.frame(Message::Reserved26Response).is_err());
    let trace = ClashTrace {
        mode: ClashMode::Rule,
        rule: Some(ClashHit {
            table: String::new(),
            index: 3,
            text: "MATCH,Web".into(),
        }),
        sub_rule: None,
        groups: vec!["Web".into()],
        exit: ClashExit::Node("Selected".into()),
    };
    let result = |flow, t, e| Message::Stream {
        flow,
        signal: Signal::ClashResult(Box::new(t), e),
    };
    for ipc in [
        legacy,
        offer
            .negotiate(IpcOffer {
                supported: CLASH,
                ..offer
            })
            .unwrap()
            .session(session()),
        IpcOffer::CURRENT
            .negotiate(IpcOffer::CURRENT)
            .unwrap()
            .session(session()),
    ] {
        assert!(ipc.frame(result(1, trace.clone(), None)).is_err());
        assert!(ipc.frame(Message::Reserved26Request).is_err());
        assert!(ipc.frame(Message::Reserved26Response).is_err());
    }
    assert!(current.frame(result(0, trace.clone(), None)).is_err());
    assert!(
        current
            .frame(result(1, trace.clone(), Some(Fault::ClashRejected)))
            .is_err()
    );
    let mut invalid = trace.clone();
    invalid.groups.push("https://example.test/".into());
    assert!(current.frame(result(1, invalid, None)).is_err());
    let mut bytes = vec![];
    current
        .frame(result(7, trace.clone(), Some(Fault::Network)))
        .unwrap()
        .write(&mut bytes)
        .await
        .unwrap();
    assert!(
        matches!(FrameReader::new(current,bytes.as_slice()).recv().await,
        Ok(Message::Stream { flow:7, signal: Signal::ClashResult(t, Some(Fault::Network)) }) if *t==trace)
    );
    assert!(
        FrameReader::new(legacy, bytes.as_slice())
            .recv()
            .await
            .is_err()
    );
    assert!(!format!("{trace:?}").contains("Selected"));
}

#[tokio::test]
async fn subscription_status_is_only_carried_by_compatible_mihomo_peers() {
    use crate::SubscriptionFailure as Failure;
    let offer = IpcOffer::MIHOMO;
    let current = offer.negotiate(offer).unwrap().session(session());
    let denied = Fault::Subscription(Failure::Http(403));
    let busy = Fault::Subscription(Failure::Http(429));
    let warning = |reason| {
        ClashState {
            mode: ClashMode::Rule,
            nodes: 1,
            rules: 1,
            limited: false,
            groups: vec![],
            warning: Some(ClashWarning::Download(reason)),
            catalog: Some(Default::default()),
        }
        .publication(None)
        .unwrap()
    };
    assert!(current.clash_download_errors());
    assert!(current.frame(warning(Failure::Http(503))).is_ok());
    assert!(current.frame(warning(Failure::Http(403))).is_err());
    for bad in [
        Failure::Http(0),
        Failure::Http(200),
        Failure::Http(1000),
        Failure::Redirect(403),
    ] {
        assert!(current.frame(Message::Failure(bad.into())).is_err());
        assert!(current.frame(warning(bad)).is_err());
    }
    assert!(
        current
            .frame(Message::Stream {
                flow: 1,
                signal: Signal::Reset(denied)
            })
            .is_err()
    );
    let mut bytes = vec![];
    current
        .frame(current.failure(denied))
        .unwrap()
        .write(&mut bytes)
        .await
        .unwrap();
    assert!(
        matches!(FrameReader::new(current,bytes.as_slice()).recv().await, Ok(Message::Failure(e)) if e == denied)
    );
    for max in 25..=27 {
        let older = offer
            .negotiate(IpcOffer { max, ..offer })
            .unwrap()
            .session(session());
        assert!(!older.clash_download_errors());
        assert!(older.frame(warning(Failure::Http(503))).is_err());
        assert!(older.frame(Message::Failure(busy)).is_err());
        assert!(matches!(
            older.failure(denied),
            Message::Failure(Fault::AccessDenied)
        ));
        assert!(matches!(
            older.failure(busy),
            Message::Failure(Fault::SubscriptionDownload)
        ));
        assert!(older.frame(older.failure(denied)).is_ok());
        assert!(older.frame(older.failure(busy)).is_ok());
    }
    let other = IpcOffer::CURRENT
        .negotiate(IpcOffer::CURRENT)
        .unwrap()
        .session(session());
    assert!(other.frame(Message::Failure(denied)).is_err());
}

#[tokio::test]
async fn large_mihomo_catalog_fits_the_peer_and_never_displaces_resources() {
    let offer = IpcOffer::MIHOMO;
    let mut state = ClashState {
        mode: ClashMode::Rule,
        nodes: 1,
        rules: 9134,
        limited: false,
        warning: None,
        groups: vec![],
        catalog: Some(std::sync::Arc::new(ClashCatalog {
            routes: (1..=9134)
                .map(|index| ClashRoute {
                    target: "DIRECT".into(),
                    hit: ClashHit {
                        table: String::new(),
                        index,
                        text: format!(
                            "DOMAIN-SUFFIX,{}.site-{index}.example.test,DIRECT",
                            "r".repeat(36)
                        ),
                    },
                })
                .collect(),
            ..Default::default()
        })),
    };
    for max in 27..=VERSION {
        let ipc = offer
            .negotiate(IpcOffer { max, ..offer })
            .unwrap()
            .session(session());
        assert_eq!(
            ipc.frame(state.clone().publication(None).unwrap()).is_ok(),
            max >= 29
        );
        let msg = ipc.clash_publication(state.clone(), None).unwrap();
        let Message::ClashPolicy { catalog, .. } = &msg else {
            unreachable!()
        };
        assert_eq!(catalog.fits_legacy(), max < 29);
        assert_eq!(catalog.truncated, max < 29);
        assert_eq!(catalog.routes.last().unwrap().hit.index, 9134);
        assert_eq!(catalog.routes.len() == 9134, max >= 29);
        let mut bytes = vec![];
        ipc.frame(msg).unwrap().write(&mut bytes).await.unwrap();
        assert!(matches!(
            FrameReader::new(ipc, bytes.as_slice()).recv().await,
            Ok(Message::ClashPolicy { .. })
        ));
    }
    let ipc = offer.negotiate(offer).unwrap().session(session());
    state.groups.push(ClashGroup {
        name: "Global".into(),
        selected: Some(0),
        members: vec!["g".repeat(220); 3400],
    });
    let snapshot = Snapshot {
        revision: 1,
        refresh_epoch: 0,
        resources: (0..MAX_RESOURCES)
            .map(|i| Resource {
                pattern: crate::Pattern::parse(&format!(
                    "{}.{}.app-{i}.test",
                    "x".repeat(40),
                    "y".repeat(40)
                ))
                .unwrap(),
                first: 1,
                last: u16::MAX,
                channel: crate::Channel::GatewayRoute,
            })
            .collect::<Vec<_>>()
            .into(),
    };
    let msg = ipc
        .clash_publication(state, Some(snapshot.clone()))
        .unwrap();
    let mut bytes = vec![];
    ipc.frame(msg).unwrap().write(&mut bytes).await.unwrap();
    assert!(bytes.len() <= MAX_FRAME + 4);
    let Message::ClashPolicy {
        catalog,
        snapshot: delivered,
        ..
    } = FrameReader::new(ipc, bytes.as_slice())
        .recv()
        .await
        .unwrap()
    else {
        unreachable!()
    };
    assert_eq!(delivered, Some(snapshot));
    assert!(catalog.truncated);
    assert_eq!(catalog.routes.last().unwrap().hit.index, 9134);
}

#[tokio::test]
async fn mihomo_preview_defaults_and_ipv6_require_ipc27_on_both_peers() {
    use crate::{Channel, ConnectionOptions, Pattern};
    use std::sync::Arc;
    let offer = IpcOffer::MIHOMO;
    let current = offer.negotiate(offer).unwrap().session(session());
    let p = Profile {
        id: session().profile,
        protocol: Protocol::Mihomo,
        gateway: "https://subscription.test".into(),
        options: ConnectionOptions::Mihomo {
            subscription: Uuid::new_v4(),
        },
        ..Profile::demo(false)
    };
    let route = Resource {
        pattern: Pattern::parse("2001:db8::/48").unwrap(),
        first: 443,
        last: 443,
        channel: Channel::Manual,
    };
    let snapshot = Snapshot {
        revision: 1,
        refresh_epoch: 0,
        resources: vec![route.clone()].into(),
    };
    let state = ClashState {
        mode: ClashMode::Rule,
        nodes: 1,
        rules: 1,
        limited: false,
        warning: None,
        groups: vec![],
        catalog: Some(Arc::new(ClashCatalog {
            routes: vec![ClashRoute {
                target: "DIRECT".into(),
                hit: ClashHit {
                    table: String::new(),
                    index: 1,
                    text: "MATCH,DIRECT".into(),
                },
            }],
            ..Default::default()
        })),
    };
    let init = |name: &str| Message::InitClash {
        profile: p.clone(),
        routes: vec![route.clone()],
        defaults: ClashDefaults {
            mode: Some(ClashMode::Rule),
            choices: [(name.to_string(), "a".repeat(64))].into(),
        },
    };
    let messages = || {
        [
            Message::PreviewClash(p.clone()),
            init(&"f".repeat(64)),
            state.clone().publication(None).unwrap(),
            state.clone().publication(Some(snapshot.clone())).unwrap(),
        ]
    };
    for peer in [
        IpcOffer { max: 25, ..offer },
        IpcOffer { max: 26, ..offer },
        IpcOffer {
            supported: CLASH | CLASH_DETAILS,
            ..offer
        },
        IpcOffer {
            supported: CLASH | CLASH_CONFIG,
            ..offer
        },
    ] {
        let older = offer.negotiate(peer).unwrap().session(session());
        assert_eq!(older, peer.negotiate(offer).unwrap().session(session()));
        assert!(!older.clash_config());
        assert!(older.frame(Message::Init(p.clone())).is_ok());
        assert!(
            older
                .frame(Message::InitWithRoutes(p.clone(), vec![route.clone()]))
                .is_err()
        );
        for msg in messages() {
            assert!(older.frame(msg).is_err());
        }
    }
    assert!(current.clash_config());
    assert!(current.frame(init("plaintext")).is_err());
    let mut wrong = p.clone();
    wrong.id = Uuid::new_v4();
    assert!(current.frame(Message::PreviewClash(wrong)).is_err());
    let mut old_state = state.clone();
    old_state.catalog = None;
    assert!(
        current
            .frame(Message::ClashPublish {
                snapshot: snapshot.clone(),
                state: old_state
            })
            .is_err()
    );
    let mut bytes = vec![];
    for msg in messages() {
        current.frame(msg).unwrap().write(&mut bytes).await.unwrap();
    }
    let mut reader = FrameReader::new(current, bytes.as_slice());
    assert!(matches!(reader.recv().await, Ok(Message::PreviewClash(profile)) if profile == p));
    assert!(
        matches!(reader.recv().await, Ok(Message::InitClash { routes, defaults, .. })
        if routes == [route] && defaults.choices.len() == 1)
    );
    for ready in [false, true] {
        assert!(
            matches!(reader.recv().await, Ok(Message::ClashPolicy {snapshot: published, state: stub, catalog})
            if published.is_some() == ready && stub.catalog.is_none() && catalog.routes[0].target=="DIRECT")
        );
    }
}

#[tokio::test]
async fn clash_cache_is_bounded_scoped_and_requires_ipc30() {
    let offer = IpcOffer::MIHOMO;
    let current = offer.negotiate(offer).unwrap().session(session());
    let legacy = offer
        .negotiate(IpcOffer { max: 29, ..offer })
        .unwrap()
        .session(session());
    let other = IpcOffer::CURRENT
        .negotiate(IpcOffer::CURRENT)
        .unwrap()
        .session(session());
    let source = Uuid::new_v4();
    let payload = vec![0x9c; MAX_FRAME + 9];
    let cache = ClashCache::new(source, 6, ClashMode::Rule, vec![0, 1], &payload).unwrap();
    for ipc in [legacy, other] {
        assert!(!ipc.clash_cache());
        assert!(ipc.frame(cache.parts().next().unwrap()).is_err());
        assert!(ipc.frame(Message::RecheckClash(1)).is_err());
        assert!(matches!(
            ipc.failure(Fault::ClashCacheMissing),
            Message::Failure(Fault::SubscriptionInvalid)
        ));
    }
    assert!(current.frame(Message::RecheckClash(1)).is_ok());
    let mut bytes = Vec::new();
    for part in cache.parts() {
        current
            .frame(part)
            .unwrap()
            .write(&mut bytes)
            .await
            .unwrap();
    }
    let mut input = FrameReader::new(current, bytes.as_slice());
    let mut reader = ClashCacheReader::default();
    for _ in cache.parts() {
        let Message::ClashCachePart(part) = input.recv().await.unwrap() else {
            panic!()
        };
        reader.push(part).unwrap();
    }
    let decoded = reader.finish(source).unwrap().unwrap();
    assert_eq!(decoded.hours(), 6);
    assert_eq!(decoded.archive(), payload);
    assert!(reader.finish(source).unwrap().is_none());
    let part = |n| match cache.parts().nth(n).unwrap() {
        Message::ClashCachePart(p) => p,
        _ => unreachable!(),
    };
    assert_eq!(reader.push(part(1)), Err(Fault::Protocol));
    reader.push(part(0)).unwrap();
    assert_eq!(reader.push(part(0)), Err(Fault::Protocol));
    assert!(matches!(reader.finish(source), Err(Fault::Protocol)));
    for n in 0..cache.parts().count() {
        reader.push(part(n)).unwrap();
    }
    assert!(matches!(reader.finish(Uuid::new_v4()), Err(Fault::Stale)));
}

#[test]
fn one_flow_egress_requires_both_ipc32_clash_offers() {
    let offer = IpcOffer::MIHOMO;
    let open = Message::OpenEgress {
        flow: 1,
        revision: 1,
        target: Target::new("site.test", 443).unwrap(),
        transport: crate::Transport::Udp,
        policy: ClashOverride {
            action: ClashAction::Group("Video".into()),
            rule_index: 1,
            label: "EGRESS,DOMAIN,site.test".into(),
        },
    };
    for old in [
        IpcOffer { max: 31, ..offer },
        IpcOffer {
            supported: offer.supported & !CLASH_EGRESS,
            ..offer
        },
    ] {
        let ipc = offer.negotiate(old).unwrap().session(session());
        assert!(!ipc.clash_egress());
        assert_eq!(ipc.permits(&open), Err(Fault::PluginVersion));
    }
    assert!(
        offer
            .negotiate(offer)
            .unwrap()
            .session(session())
            .permits(&open)
            .is_ok()
    );
    assert!(
        !IpcOffer::CURRENT
            .negotiate(IpcOffer::CURRENT)
            .unwrap()
            .session(session())
            .clash_egress()
    );
}

#[tokio::test]
async fn dns_exceptions_are_never_widened_for_an_older_or_unaware_host() {
    use crate::{Channel, DnsExclusions, Pattern};
    let ipc = |peer| IpcOffer::ATRUST.negotiate(peer).unwrap().session(session());
    let excluded = DnsExclusions::parse(&["*.public.corp.test".into()]).unwrap();
    let resources: Grants = ["*.corp.test", "service.other.test"]
        .into_iter()
        .map(|name| Resource {
            pattern: excluded.restrict(Pattern::parse(name).unwrap()).unwrap(),
            first: 1,
            last: 65535,
            channel: Channel::GatewayDns,
        })
        .collect();
    let publish = |resources| {
        Message::Publish(
            Snapshot {
                revision: 1,
                refresh_epoch: 0,
                resources,
            },
            None,
            None,
        )
    };
    let current = ipc(IpcOffer::ATRUST);
    let mut buf = Vec::new();
    current
        .frame(publish(resources.clone()))
        .unwrap()
        .write(&mut buf)
        .await
        .unwrap();
    let Message::Publish(snapshot, ..) = current.read(&mut buf.as_slice()).await.unwrap() else {
        panic!()
    };
    assert_eq!(snapshot.resources, resources);
    assert!(snapshot.allows(&Target::new("db.corp.test", 443).unwrap()));
    assert!(!snapshot.allows(&Target::new("db.public.corp.test", 443).unwrap()));
    for peer in [
        IpcOffer {
            max: 33,
            ..IpcOffer::ATRUST
        },
        IpcOffer::CURRENT,
        IpcOffer::LEGACY,
    ] {
        let old = ipc(peer);
        let mut limited = resources.clone();
        assert!(old.frame(publish(limited.clone())).is_err());
        old.prepare_dns_rules(&mut limited);
        assert_eq!(limited.len(), 1);
        assert_eq!(
            limited[0].pattern,
            Pattern::parse("service.other.test").unwrap()
        );
        assert!(old.frame(publish(limited)).is_ok());
    }
}

#[tokio::test]
async fn udp_requires_both_offers_ipc31_and_an_exact_compatible_binding() {
    use crate::{Channel, Pattern, Transport};
    let offer = IpcOffer::CURRENT;
    let ipc = |peer| offer.negotiate(peer).unwrap().session(session());
    let current = ipc(offer);
    let clash = IpcOffer::MIHOMO
        .negotiate(IpcOffer::MIHOMO)
        .unwrap()
        .session(session());
    let binding = ClashBinding {
        group: ClashGroupKey::new(Uuid::new_v4(), "Team"),
        pattern: Pattern::parse("*.site.test").unwrap(),
        port: Some(443),
    };
    let open = |host, binding| Message::OpenUdp {
        flow: 2,
        revision: 3,
        target: Target::new(host, 443).unwrap(),
        binding,
    };
    let mut resources: Grants = [
        Channel::NativeUdp,
        Channel::UserspaceTcp,
        Channel::NativeBoth,
        Channel::GatewayUdp,
    ]
    .into_iter()
    .enumerate()
    .map(|(index, channel)| Resource {
        pattern: binding.pattern.clone(),
        first: 1,
        last: index as u16 + 1,
        channel,
    })
    .collect::<Vec<_>>()
    .into();
    let publish = |resources| {
        Message::Publish(
            Snapshot {
                revision: 1,
                refresh_epoch: 0,
                resources,
            },
            None,
            None,
        )
    };
    for peer in [
        IpcOffer { max: 30, ..offer },
        IpcOffer {
            supported: NOTICES,
            ..offer
        },
    ] {
        let old = ipc(peer);
        assert!(!old.datagrams());
        assert!(old.frame(open("www.site.test", None)).is_err());
        assert!(old.frame(publish(resources.clone())).is_err());
        assert!(old.frame(Message::Failure(Fault::UdpUnsupported)).is_err());
        assert!(matches!(
            old.failure(Fault::UdpUnsupported),
            Message::Failure(Fault::Unsupported)
        ));
    }
    assert!(current.frame(publish(resources.clone())).is_ok());
    resources.legacy_tcp();
    assert_eq!(
        resources.iter().map(|r| r.channel).collect::<Vec<_>>(),
        [Channel::Userspace, Channel::NativeTcp]
    );
    assert!(ipc(IpcOffer::LEGACY).frame(publish(resources)).is_ok());
    assert!(current.datagrams());
    assert!(current.frame(open("www.site.test", None)).is_ok());
    assert!(
        current
            .frame(open("www.site.test", Some(binding.clone())))
            .is_err()
    );
    assert!(current.frame(open("2001:db8::9", None)).is_err());
    assert!(clash.frame(open("2001:db8::9", None)).is_ok());
    assert!(
        clash
            .frame(open("site.test", Some(binding.clone())))
            .is_err()
    );
    let mut bytes = vec![];
    clash
        .frame(open("www.site.test", Some(binding.clone())))
        .unwrap()
        .write(&mut bytes)
        .await
        .unwrap();
    assert!(
        matches!(FrameReader::new(clash, bytes.as_slice()).recv().await,
        Ok(Message::OpenUdp { flow: 2, binding: Some(b), .. }) if b == binding)
    );
    assert_eq!(
        binding.hit(Some(Transport::Udp)).text,
        "BIND,*.site.test,UDP,443"
    );
}

#[tokio::test]
async fn group_route_requires_ipc29_and_the_exact_matching_destination() {
    let offer = IpcOffer::MIHOMO;
    let current = offer.negotiate(offer).unwrap().session(session());
    let legacy = offer
        .negotiate(IpcOffer { max: 28, ..offer })
        .unwrap()
        .session(session());
    let other = IpcOffer::CURRENT
        .negotiate(IpcOffer::CURRENT)
        .unwrap()
        .session(session());
    let binding = ClashBinding {
        group: ClashGroupKey::new(Uuid::new_v4(), "Team"),
        pattern: crate::Pattern::parse("*.site.test").unwrap(),
        port: Some(443),
    };
    let open = |host, port| Message::OpenClashTcp {
        flow: 1,
        revision: 4,
        target: Target::new(host, port).unwrap(),
        purpose: TcpPurpose::Relay,
        binding: binding.clone(),
    };
    assert!(legacy.frame(open("www.site.test", 443)).is_err());
    assert!(other.frame(open("www.site.test", 443)).is_err());
    assert!(current.frame(open("site.test", 443)).is_err());
    assert!(current.frame(open("www.site.test", 80)).is_err());
    let mut bytes = vec![];
    current
        .frame(open("www.site.test", 443))
        .unwrap()
        .write(&mut bytes)
        .await
        .unwrap();
    assert!(
        matches!(FrameReader::new(current, bytes.as_slice()).recv().await,
        Ok(Message::OpenClashTcp { binding: got, .. }) if got == binding)
    );
    let missing = || Message::Stream {
        flow: 1,
        signal: Signal::ClashResult(
            Box::new(ClashTrace {
                mode: ClashMode::Rule,
                rule: Some(binding.hit(Some(crate::Transport::Tcp))),
                sub_rule: None,
                groups: vec![],
                exit: ClashExit::Reject,
            }),
            Some(Fault::ClashGroupMissing),
        ),
    };
    assert!(current.frame(missing()).is_ok());
    assert!(legacy.frame(missing()).is_err());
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
async fn atrust_tcp_notices_require_negotiation_and_a_complete_bounded_batch() {
    let ipc = IpcOffer::ATRUST
        .negotiate(IpcOffer::ATRUST)
        .unwrap()
        .session(session());
    let report = ATrustTcpReport {
        sequence: u32::MAX,
        path: ATrustTcpPath::NativeName,
        state: ATrustTcpState::PeerClosed,
        elapsed_ms: u32::MAX,
        opened_ms: Some(u32::MAX - 2),
        reply: Some(ATrustTcpReply::Reusable),
        first_reply_ms: Some(u32::MAX - 1),
        uploaded: true,
        upload_eof: false,
        frames: Some(ATrustTcpFrames {
            status_wait_started_ms: u32::MAX - 3,
            sent_empty: false,
            received_empty: true,
            first_upload_ms: Some(u32::MAX - 2),
            peer_close: Some(ATrustTcpClose::Frame),
        }),
    };
    assert!(
        IpcSession::legacy(session())
            .atrust_tcp_notice(&[report])
            .is_none()
    );
    let no_notices = IpcOffer {
        supported: 0,
        ..IpcOffer::CURRENT
    };
    let plain = IpcOffer::ATRUST
        .negotiate(no_notices)
        .unwrap()
        .session(session());
    assert!(plain.atrust_tcp_notice(&[report]).is_none());
    assert!(ipc.atrust_tcp_notice(&[]).is_none());
    assert!(
        ipc.atrust_tcp_notice(&[report; ATrustTcpReport::LIMIT + 1])
            .is_none()
    );
    let batch = [report; ATrustTcpReport::LIMIT];
    let notice = ipc.atrust_tcp_notice(&batch).unwrap();
    assert_eq!(notice.topic, ATRUST_TCP_V2);
    assert!(notice.payload.len() <= MAX_NOTICE);
    let mut bytes = vec![];
    ipc.frame(Message::Notice(notice))
        .unwrap()
        .write(&mut bytes)
        .await
        .unwrap();
    let Message::Notice(received) = ipc.read(&mut bytes.as_slice()).await.unwrap() else {
        panic!()
    };
    assert!(matches!(received.decode(), Ok(Some(Diagnostic::ATrustTcp(v))) if v == batch));
    let v1 = ATrustTcpReport {
        frames: None,
        ..report
    };
    let legacy = Notice {
        topic: ATRUST_TCP_V1,
        payload: postcard::to_allocvec(&[v1, v1].as_slice()).unwrap(),
    };
    assert!(matches!(legacy.decode(), Ok(Some(Diagnostic::ATrustTcp(v))) if v == [v1, v1]));
    let mut truncated = ipc.atrust_tcp_notice(&[report]).unwrap();
    truncated.payload.pop();
    let mut extra = ipc.atrust_tcp_notice(&[report]).unwrap();
    extra.payload.push(0);
    let mut invalid_time = report.frames.unwrap();
    invalid_time.first_upload_ms = Some(0);
    assert!(
        ipc.atrust_tcp_notice(&[ATrustTcpReport {
            frames: Some(invalid_time),
            ..report
        }])
        .is_none()
    );
    for invalid in [
        truncated,
        extra,
        Notice {
            topic: ATRUST_TCP_V2,
            payload: postcard::to_allocvec(&vec![(report, Some(invalid_time))]).unwrap(),
        },
    ] {
        assert!(matches!(invalid.decode(), Err(Fault::Protocol)));
    }
    let mut trailing = postcard::to_allocvec(&vec![report]).unwrap();
    trailing.push(0);
    let invalid = ATrustTcpReport {
        opened_ms: None,
        ..report
    };
    for payload in [
        vec![0],
        vec![1],
        vec![255; 15],
        trailing,
        postcard::to_allocvec(&vec![invalid]).unwrap(),
        postcard::to_allocvec(&vec![report; ATrustTcpReport::LIMIT + 1]).unwrap(),
    ] {
        assert!(matches!(
            Notice {
                topic: ATRUST_TCP_V1,
                payload
            }
            .decode(),
            Err(Fault::Protocol)
        ));
    }
}

#[test]
fn atrust_build_92_trace_does_not_imply_a_specific_peer_close_or_uplink_trigger() {
    let legacy = Notice {
        topic: 2,
        // One fakeIP row, closed after upload, with the reusable bind flag.
        payload: vec![1, 1, 2, 8, 90, 1, 44, 1, 2, 0, 1, 0],
    };
    let Some(Diagnostic::ATrustTcp(rows)) = legacy.decode().unwrap() else {
        panic!()
    };
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].state, ATrustTcpState::PeerClosed);
    assert_eq!(rows[0].reply, Some(ATrustTcpReply::Reusable));
    assert!(rows[0].uploaded);
    assert_eq!(rows[0].frames, None);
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
