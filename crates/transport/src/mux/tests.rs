use super::*;
use pagalink_contracts::Uuid;
use tokio::io::{BufWriter, duplex};

fn session() -> SessionId {
    SessionId {
        profile: Uuid::new_v4(),
        generation: 1,
        boot: Uuid::new_v4(),
    }
}

fn fixture() -> Mux {
    Mux::new(Outbox::start(
        IpcSession::legacy(session()),
        tokio::io::sink(),
    ))
}

fn packet(id: SessionId, signal: Signal) -> Frame {
    Frame::new(id, Message::Stream { flow: 1, signal })
}

#[tokio::test]
async fn full_data_queue_keeps_control_priority_and_ordered_fin() {
    timeout(Duration::from_secs(2), async {
        for peer in [IpcOffer::LEGACY, IpcOffer::CURRENT] {
            let ipc = IpcOffer::CURRENT
                .negotiate(peer)
                .unwrap()
                .session(session());
            let (writer, reader) = duplex(17);
            let out = Outbox::start(ipc, writer);
            // Fill synchronously, before the writer can take its first batch.
            for i in 1..MAX_FLOWS {
                out.data
                    .try_send(StreamWrite {
                        flow: i as u64,
                        bytes: Some(vec![i as u8]),
                    })
                    .unwrap();
            }
            out.ordered(1, None).await.unwrap();
            assert_eq!(out.data.capacity(), 0);
            tokio::select! {
                biased;
                _ = out.ordered(2, Some(vec![0])) => panic!("exceeded data queue limit"),
                _ = std::future::ready(()) => {}
            }
            out.send(Message::Ping).unwrap();
            let mut frames = FrameReader::new(ipc, reader);
            assert!(matches!(frames.recv().await, Ok(Message::Ping)));
            for i in 1..MAX_FLOWS {
                assert!(matches!(
                    frames.recv().await,
                    Ok(Message::Stream { flow, signal: Signal::Data(bytes) })
                        if flow == i as u64 && bytes == [i as u8]
                ));
            }
            assert!(matches!(
                frames.recv().await,
                Ok(Message::Stream {
                    flow: 1,
                    signal: Signal::Fin
                })
            ));
            out.finish().await;
            assert!(matches!(frames.recv().await, Err(Fault::ProcessLost)));
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn stream_dispatch_waits_for_activation_and_the_previous_command() {
    timeout(Duration::from_secs(2), async {
        let id = session();
        let (mut source, reader) = duplex(4096);
        let mut inbox = inbox_with_failure(IpcSession::legacy(id), reader, true, || {});
        let mux = Arc::new(fixture());
        let mut flow = mux
            .register(1, Target::new("echo.lab.test", 443).unwrap())
            .unwrap();
        let data = packet(id, Signal::Data(vec![7]));
        data.write(&mut source).await.unwrap();
        assert!(matches!(
            inbox.recv().await,
            Some(Ok(Message::Stream { .. }))
        ));
        inbox.activate(&mux);
        // Model a cancelled select! branch after the previous dispatch.
        tokio::select! {
            biased;
            _ = inbox.recv() => panic!("unexpected command"),
            _ = std::future::ready(()) => {}
        }
        flow.credits.acquire().await.unwrap().forget();
        packet(id, Signal::Credit).write(&mut source).await.unwrap();
        data.write(&mut source).await.unwrap();
        assert_eq!(flow.rx.recv().await.unwrap().unwrap().bytes, [7]);
        assert_eq!(flow.credits.available_permits(), WINDOW);

        // The controller has dequeued the reset but has not executed it.
        packet(id, Signal::Reset(Fault::Cancelled))
            .write(&mut source)
            .await
            .unwrap();
        let Some(Ok(Message::Stream { flow: key, signal })) = inbox.recv().await else {
            panic!("missing reset");
        };
        data.write(&mut source).await.unwrap();
        Frame::new(id, Message::Ping)
            .write(&mut source)
            .await
            .unwrap();
        while inbox.rx.is_empty() {
            tokio::task::yield_now().await;
        }
        assert!(flow.rx.is_empty());
        mux.dispatch(key, signal).unwrap();
        let Some(Ok(Message::Stream { flow: key, signal })) = inbox.recv().await else {
            panic!("data overtook reset")
        };
        mux.dispatch(key, signal).unwrap();
        assert!(matches!(inbox.recv().await, Some(Ok(Message::Ping))));
        assert!(flow.cancel.is_cancelled() && flow.rx.is_empty());
        assert_eq!(mux.stats.queued.load(Ordering::Relaxed), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn inline_data_still_checks_session_and_credit_limits() {
    let id = session();
    for (frame, expected) in [
        (packet(session(), Signal::Data(vec![7])), Fault::Stale),
        (packet(id, Signal::Credit), Fault::Protocol),
    ] {
        let (mut source, reader) = duplex(4096);
        let (tx, failed) = oneshot::channel();
        let mut inbox = inbox_with_failure(IpcSession::legacy(id), reader, true, || {
            let _ = tx.send(());
        });
        let mux = Arc::new(fixture());
        let flow = mux
            .register(1, Target::new("echo.lab.test", 443).unwrap())
            .unwrap();
        inbox.activate(&mux);
        frame.write(&mut source).await.unwrap();
        timeout(Duration::from_secs(1), failed)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(inbox.recv().await, Some(Err(err)) if err == expected));
        assert!(flow.rx.is_empty());
        assert_eq!(flow.credits.available_permits(), WINDOW);
    }
}

#[tokio::test]
async fn data_or_second_fin_after_a_premature_fin_wakes_the_dialer() {
    for signal in [Signal::Fin, Signal::Data(vec![1])] {
        let mux = fixture();
        let mut flow = mux
            .register(1, Target::new("echo.lab.test", 443).unwrap())
            .unwrap();
        mux.dispatch(1, Signal::Fin).unwrap();
        mux.dispatch(1, signal).unwrap();
        assert!(matches!(
            timeout(Duration::from_secs(1), flow.opened()).await,
            Ok(Err(Fault::Protocol))
        ));
        assert!(flow.cancel.is_cancelled());
        assert_eq!(mux.stats.queued.load(Ordering::Relaxed), 0);
    }
}

#[tokio::test]
async fn partial_vectored_writes_drain_before_fin_and_credit() {
    timeout(Duration::from_secs(2), async {
        let id = session();
        let (output, mut replies) = duplex(4096);
        let mux = Mux::new(Outbox::start(IpcSession::legacy(id), output));
        let flow = mux
            .register(1, Target::new("echo.lab.test", 443).unwrap())
            .unwrap();
        let (stream, mut peer) = duplex(3);
        let socket = crate::Tcp::new(stream, vec![]).with_vectored_writes();
        assert!(socket.vectored);
        let mut bytes = Vec::new();
        for i in 1..=WINDOW {
            let data = vec![i as u8; i];
            bytes.extend_from_slice(&data);
            mux.dispatch(1, Signal::Data(data)).unwrap();
        }
        mux.dispatch(1, Signal::Fin).unwrap();
        let relay = tokio::spawn(flow.attach(socket, TcpPurpose::Relay));
        let read = async |input: &mut tokio::io::DuplexStream| {
            Frame::read(input).await.unwrap().accept(id).unwrap()
        };
        assert!(matches!(
            read(&mut replies).await,
            Message::Stream {
                flow: 1,
                signal: Signal::Opened
            }
        ));
        let mut data = vec![peer.read_u8().await.unwrap()];
        // With a three-byte peer this window cannot have drained yet.
        assert_eq!(mux.stats.received.load(Ordering::Relaxed), 0);
        assert_eq!(mux.stats.queued.load(Ordering::Relaxed), bytes.len() as u64);
        peer.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, bytes);
        for _ in 0..WINDOW {
            assert!(matches!(
                read(&mut replies).await,
                Message::Stream {
                    flow: 1,
                    signal: Signal::Credit
                }
            ));
        }
        assert_eq!(mux.stats.queued.load(Ordering::Relaxed), 0);
        // The reverse direction is still live after peer FIN.
        for expected in [&[1, 2][..], &[3]] {
            peer.write_all(expected).await.unwrap();
            assert!(matches!(
                read(&mut replies).await,
                Message::Stream { flow: 1, signal: Signal::Data(data) } if data == expected
            ));
            mux.dispatch(1, Signal::Credit).unwrap();
        }
        peer.shutdown().await.unwrap();
        relay.await.unwrap().unwrap();
        assert!(matches!(
            read(&mut replies).await,
            Message::Stream {
                flow: 1,
                signal: Signal::Fin
            }
        ));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn local_tcp_returns_all_credits_and_can_still_send_after_fin() {
    timeout(Duration::from_secs(2), async {
        let id = session();
        let (output, mut replies) = duplex(4096);
        let mux = Mux::new(Outbox::start(IpcSession::legacy(id), output));
        let flow = mux
            .register(1, Target::new("echo.lab.test", 443).unwrap())
            .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut peer = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        for i in 0..WINDOW as u8 {
            mux.dispatch(1, Signal::Data(vec![i; 5])).unwrap();
        }
        mux.dispatch(1, Signal::Fin).unwrap();
        let relay = tokio::spawn(flow.relay_tcp(stream));
        for i in 0..WINDOW as u8 {
            let mut bytes = [0; 5];
            peer.read_exact(&mut bytes).await.unwrap();
            assert_eq!(bytes, [i; 5]);
            assert!(matches!(
                Frame::read(&mut replies).await.unwrap().accept(id).unwrap(),
                Message::Stream {
                    flow: 1,
                    signal: Signal::Credit
                }
            ));
        }
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        peer.write_all(&[42]).await.unwrap();
        assert!(matches!(
            Frame::read(&mut replies).await.unwrap().accept(id).unwrap(),
            Message::Stream { flow: 1, signal: Signal::Data(data) } if data == [42]
        ));
        mux.dispatch(1, Signal::Credit).unwrap();
        peer.shutdown().await.unwrap();
        relay.await.unwrap().unwrap();
        assert!(matches!(
            Frame::read(&mut replies).await.unwrap().accept(id).unwrap(),
            Message::Stream {
                flow: 1,
                signal: Signal::Fin
            }
        ));
        assert_eq!(mux.count(), 0);
        assert_eq!(mux.stats.queued.load(Ordering::Relaxed), 0);
    })
    .await
    .unwrap();
}

fn capture_local_writes() -> (Mux, mpsc::Receiver<Message>, mpsc::Receiver<StreamWrite>) {
    let (control, signals) = mpsc::channel(WINDOW);
    let (data, writes) = mpsc::channel(WINDOW);
    let mux = Mux::new(Outbox {
        control,
        data,
        failed: CancellationToken::new(),
    });
    (mux, signals, writes)
}

#[tokio::test]
async fn local_vectored_short_writes_keep_the_original_credit_boundaries() {
    timeout(Duration::from_secs(2), async {
        for each in [false, true] {
            let (mux, mut signals, mut writes) = capture_local_writes();
            let mut flow = mux
                .register(1, Target::new("echo.lab.test", 443).unwrap())
                .unwrap();
            if each {
                flow.acknowledge_each_block();
            }
            // Leave room for FIN in the final batch. A three-byte pipe forces
            // partial writes both within and across five-byte blocks.
            let (stream, mut peer) = duplex(3);
            assert!(stream.is_write_vectored());
            for i in 1..WINDOW {
                mux.dispatch(1, Signal::Data(vec![i as u8; 5])).unwrap();
            }
            mux.dispatch(1, Signal::Fin).unwrap();
            let relay =
                tokio::spawn(flow.forward::<RELAY_BATCH, true>(tokio::io::split(stream), false));
            let limit = if each { 1 } else { WINDOW / 2 };
            let mut credited = 0;
            for i in 1..WINDOW {
                let mut bytes = [0; 5];
                peer.read_exact(&mut bytes[..1]).await.unwrap();
                // At least one byte of this block is still blocked on the peer.
                assert!(signals.try_recv().is_err());
                assert_eq!(mux.stats.received.load(Ordering::Relaxed), credited * 5);
                peer.read_exact(&mut bytes[1..]).await.unwrap();
                assert_eq!(bytes, [i as u8; 5]);
                if i.is_multiple_of(limit) || i == WINDOW - 1 {
                    while credited < i as u64 {
                        assert!(matches!(
                            signals.recv().await,
                            Some(Message::Stream {
                                flow: 1,
                                signal: Signal::Credit
                            })
                        ));
                        credited += 1;
                    }
                }
            }
            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
            peer.shutdown().await.unwrap();
            relay.await.unwrap().unwrap();
            assert!(signals.try_recv().is_err());
            let fin = writes.try_recv().unwrap();
            assert_eq!(fin.flow, 1);
            assert!(fin.bytes.is_none());
            assert!(writes.try_recv().is_err());
            assert_eq!(mux.stats.queued.load(Ordering::Relaxed), 0);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn interrupted_local_batch_never_credits_partially_delivered_data() {
    timeout(Duration::from_secs(2), async {
        for (vectored, cancel) in [(false, false), (false, true), (true, false), (true, true)] {
            let (mux, mut signals, _writes) = capture_local_writes();
            let flow = mux
                .register(1, Target::new("echo.lab.test", 443).unwrap())
                .unwrap();
            let (stream, mut peer) = duplex(3);
            mux.dispatch(1, Signal::Data(vec![1, 2])).unwrap();
            mux.dispatch(1, Signal::Data(vec![3; 8])).unwrap();
            let relay = if vectored {
                tokio::spawn(flow.forward::<RELAY_BATCH, true>(tokio::io::split(stream), false))
            } else {
                tokio::spawn(flow.relay(stream))
            };
            // A complete first block and part of the second fit, never both.
            let mut prefix = [0; 3];
            peer.read_exact(&mut prefix).await.unwrap();
            assert_eq!(prefix, [1, 2, 3]);
            assert_eq!(mux.stats.queued.load(Ordering::Relaxed), 10);
            if cancel {
                mux.dispatch(1, Signal::Reset(Fault::AccessDenied)).unwrap();
            } else {
                drop(peer);
            }
            assert!(relay.await.unwrap().is_err());
            assert_eq!(mux.count(), 0);
            assert_eq!(mux.stats.queued.load(Ordering::Relaxed), 0);
            assert_eq!(mux.stats.received.load(Ordering::Relaxed), 0);
            if !cancel {
                assert!(matches!(
                    signals.try_recv(),
                    Ok(Message::Stream {
                        flow: 1,
                        signal: Signal::Reset(_)
                    })
                ));
            }
            assert!(signals.try_recv().is_err());
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_blocked_local_write_keeps_only_undelivered_credits() {
    timeout(Duration::from_secs(2), async {
        let id = session();
        let (output, mut replies) = duplex(4096);
        let mux = Mux::new(Outbox::start(IpcSession::legacy(id), output));
        let mut flow = mux
            .register(1, Target::new("echo.lab.test", 443).unwrap())
            .unwrap();
        flow.acknowledge_each_block();
        for byte in 0..WINDOW as u8 {
            mux.dispatch(1, Signal::Data(vec![byte])).unwrap();
        }
        mux.dispatch(1, Signal::Fin).unwrap();

        // Only one flushed block fits. Waiting for the next write before
        // returning its predecessor's credit would stall this consumer.
        let (stream, mut peer) = duplex(1);
        let relay = tokio::spawn(flow.relay(BufWriter::new(stream)));
        for byte in 0..WINDOW as u8 {
            let reply = Frame::read(&mut replies).await.unwrap().accept(id).unwrap();
            assert!(matches!(
                reply,
                Message::Stream {
                    flow: 1,
                    signal: Signal::Credit
                }
            ));
            assert_eq!(
                mux.stats.received.load(Ordering::Relaxed),
                u64::from(byte) + 1
            );
            assert_eq!(peer.read_u8().await.unwrap(), byte);
        }
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        peer.shutdown().await.unwrap();
        relay.await.unwrap().unwrap();
        assert_eq!(mux.stats.queued.load(Ordering::Relaxed), 0);
        let tail = Frame::read(&mut replies).await.unwrap().accept(id).unwrap();
        assert!(matches!(
            tail,
            Message::Stream {
                flow: 1,
                signal: Signal::Fin
            }
        ));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn buffered_peer_gets_the_last_bytes_without_another_request_or_fin() {
    let mux = fixture();
    let flow = mux
        .register(1, Target::new("echo.lab.test", 443).unwrap())
        .unwrap();
    let (stream, mut peer) = duplex(2);
    let relay = tokio::spawn(flow.relay(BufWriter::new(stream)));
    for byte in [1, 2] {
        mux.dispatch(1, Signal::Data(vec![byte])).unwrap();
        let read = timeout(Duration::from_secs(1), peer.read_u8()).await;
        assert_eq!(read.unwrap().unwrap(), byte);
    }
    // Queue the whole window before a half-close. Each flush needs several
    // writes and the reader must see the last batch before EOF.
    for byte in 0..WINDOW as u8 {
        mux.dispatch(1, Signal::Data(vec![byte])).unwrap();
    }
    mux.dispatch(1, Signal::Fin).unwrap();
    let mut tail = Vec::new();
    timeout(Duration::from_secs(1), peer.read_to_end(&mut tail))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(tail, (0..WINDOW as u8).collect::<Vec<_>>());
    peer.shutdown().await.unwrap();
    assert_eq!(relay.await.unwrap(), Ok(()));
    assert_eq!(mux.stats.queued.load(Ordering::Relaxed), 0);
    assert_eq!(
        mux.stats.received.load(Ordering::Relaxed),
        (WINDOW + 2) as u64
    );
}

#[tokio::test]
async fn a_probe_closes_the_socket_and_cancels_its_driver() {
    let mux = fixture();
    let flow = mux
        .register(1, Target::new("probe.lab.test", 443).unwrap())
        .unwrap();
    let (stream, mut peer) = duplex(32);
    let (cancelled, stopped) = oneshot::channel::<()>();
    let socket = crate::Tcp::new(stream, vec![]).with_driver(async move {
        std::future::pending::<()>().await;
        drop(cancelled);
    });
    flow.attach(socket, TcpPurpose::IdleCheck).await.unwrap();
    assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    assert!(
        timeout(Duration::from_secs(1), stopped)
            .await
            .unwrap()
            .is_err()
    );
    assert_eq!(mux.count(), 0);
    assert_eq!(mux.stats.opened.load(Ordering::Relaxed), 0);
}
