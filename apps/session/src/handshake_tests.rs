use super::*;

fn session() -> SessionId {
    SessionId {
        profile: Uuid::new_v4(),
        generation: 1,
        boot: Uuid::new_v4(),
    }
}

#[tokio::test]
async fn old_host_gets_exactly_one_legacy_reply_or_none_when_it_cannot_authenticate_safely() {
    let plugin = Protocol::ATrust.plugin().info("5.0.0");
    let id = session();
    let mut input = Vec::new();
    Frame::new(id, Message::Identify)
        .write(&mut input)
        .await
        .unwrap();
    let mut output = Vec::new();
    let ipc = handshake(
        &mut input.as_slice(),
        &mut output,
        &plugin,
        IpcOffer::CURRENT,
        false,
    )
    .await
    .unwrap();
    assert_eq!(ipc, IpcSession::legacy(id));
    let mut data = output.as_slice();
    assert!(
        matches!(Frame::read(&mut data).await.unwrap().accept(id), Ok(Message::Hello(info)) if info == plugin)
    );
    assert!(data.is_empty());

    for (offer, error) in [
        (
            IpcOffer {
                min: VERSION,
                ..IpcOffer::CURRENT
            },
            Fault::PluginVersion,
        ),
        (
            IpcOffer {
                required: NOTICES,
                ..IpcOffer::CURRENT
            },
            Fault::PluginCapability,
        ),
    ] {
        output.clear();
        assert_eq!(
            handshake(&mut input.as_slice(), &mut output, &plugin, offer, false).await,
            Err(error)
        );
        assert!(output.is_empty());
    }
}

#[tokio::test]
async fn worker_verifies_the_hosts_offer_and_session_before_confirming() {
    const UNKNOWN_FEATURE: u64 = 1 << 63;
    let plugin = Protocol::Tailscale.plugin().info("0.1.1");
    let id = session();
    for (sid, response, expected) in [
        (id, Message::Negotiate(IpcOffer::CURRENT), Ok(VERSION)),
        (id, Message::Negotiate(IpcOffer::LEGACY), Ok(BASELINE)),
        (
            session(),
            Message::Negotiate(IpcOffer::CURRENT),
            Err(Fault::Stale),
        ),
        (
            id,
            Message::Negotiate(IpcOffer {
                required: UNKNOWN_FEATURE,
                supported: UNKNOWN_FEATURE,
                ..IpcOffer::CURRENT
            }),
            Err(Fault::PluginCapability),
        ),
        (
            id,
            Message::Init(Profile::demo(false)),
            Err(Fault::Protocol),
        ),
        (
            id,
            Message::Authenticate(Secret::new("synthetic")),
            Err(Fault::Protocol),
        ),
    ] {
        let mut input = Vec::new();
        let mut output = Vec::new();
        Frame::new(id, Message::Identify)
            .write(&mut input)
            .await
            .unwrap();
        Frame::new(sid, response).write(&mut input).await.unwrap();
        let result = handshake(
            &mut input.as_slice(),
            &mut output,
            &plugin,
            IpcOffer::CURRENT,
            true,
        )
        .await;
        assert_eq!(result.map(IpcSession::version), expected);
        let mut bytes = output.as_slice();
        assert!(
            matches!(Frame::read(&mut bytes).await.unwrap().accept(id), Ok(Message::Offer(info, IpcOffer::CURRENT)) if info == plugin)
        );
        if let Ok(version) = expected {
            assert!(
                matches!(Frame::read(&mut bytes).await.unwrap().accept(id), Ok(Message::Agreement(a)) if a.version() == version)
            );
        }
        assert!(bytes.is_empty());
    }
}
