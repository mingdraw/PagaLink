//! Exercise a real worker, but serve *both* the HTTPS control plane and
//! the TLS data node on loopback. The business address is only frame data.
use super::*;
use tokio::{io::AsyncReadExt, net::TcpStream};
use tokio_rustls::server::TlsStream;

#[path = "atrust_udp.rs"]
mod datagrams;
#[path = "atrust_nodes.rs"]
mod node_review;

const BUSINESS: &str = "10.42.7.8";
const PORT: u16 = 8090;
const REQUEST: &[u8] = b"HEAD / HTTP/1.1\r\nHost: internal.test\r\n\r\n";
const REPLY: &[u8] = b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n";

struct Worker {
    id: SessionId,
    child: Child,
    input: ChildStdin,
    output: ChildStdout,
    revision: u64,
}

async fn serve_control(gateway: &Gateway) {
    for (path, response) in [
        (CONFIG_PATH, LOGIN_CONFIG.as_str()),
        (PASSWORD_PATH, ACCEPTED),
        (
            "POST /controller/v1/public/reportEnv",
            r#"{"code":0,"message":"ok"}"#,
        ),
        ("GET /passport/v1/auth/authCheck", r#"{"code":0,"data":{}}"#),
        (
            "GET /passport/v1/user/onlineInfo",
            r#"{"data":{"username":"alex.z"}}"#,
        ),
    ] {
        gateway.exchange(path, "200 OK", response).await;
    }
}

impl Worker {
    async fn login(gateway: &Gateway) -> Self {
        let (id, child, input, output) = gateway.start("alex.z", "").await;
        serve_control(gateway).await;
        Self {
            id,
            child,
            input,
            output,
            revision: 0,
        }
    }

    async fn send(&mut self, message: Message) {
        Frame::new(self.id, message)
            .write(&mut self.input)
            .await
            .unwrap();
    }

    async fn read(&mut self) -> Message {
        Frame::read(&mut self.output)
            .await
            .unwrap()
            .accept(self.id)
            .unwrap()
    }

    async fn publish(&mut self, gateway: &Gateway, nodes: &[String], cookie: &str) {
        self.publish_with(gateway, nodes, cookie, |_| {}).await;
    }

    async fn publish_with(
        &mut self,
        gateway: &Gateway,
        nodes: &[String],
        cookie: &str,
        configure: impl FnOnce(&mut Value),
    ) {
        if self.revision > 0 {
            self.send(Message::Refresh(self.revision)).await;
            let mut resumed: Value = serde_json::from_str(&LOGIN_CONFIG).unwrap();
            resumed["data"]["isLogin"] = 1.into();
            gateway
                .exchange(CONFIG_PATH, "200 OK", &resumed.to_string())
                .await;
        }
        let addresses: Vec<_> = nodes
            .iter()
            .map(|node| json!({"type":"wan","address":node}))
            .collect();
        let mut resources = json!({"data":{"appList":{"data":{
            "appInfo":[{"apps":[{"id":"web","nodeGroupId":"n","addressList":[
                {"protocol":"tcp","port":PORT.to_string(),"host":BUSINESS}
            ]}]}],
            "config":{"nodeGroupConf":{
                "majorNodeGroup":{"id":"n"},
                "nodeGroupList":[{"id":"n","addressInfo":addresses}]
            }}
        }}}});
        configure(&mut resources);
        gateway
            .exchange_cookie(
                RESOURCE_PATH,
                "200 OK",
                &resources.to_string(),
                false,
                cookie,
            )
            .await;
        if self.revision == 0 {
            assert!(matches!(
                self.read().await,
                Message::Phase(Phase::Authenticating)
            ));
            assert!(matches!(
                self.read().await,
                Message::Phase(Phase::Preparing)
            ));
        }
        let Message::Publish(snapshot, None, Some(LoginPath::Password)) = self.read().await else {
            panic!("missing resource update")
        };
        self.revision += 1;
        assert_eq!(snapshot.revision, self.revision);
        assert!(snapshot.allows(&Target::new(BUSINESS, PORT).unwrap()));
        assert!(!snapshot.allows(&Target::new(BUSINESS, PORT + 1).unwrap()));
    }

    async fn open(&mut self, flow: u64) {
        self.send(Message::OpenTcp {
            flow,
            purpose: TcpPurpose::Relay,
            revision: self.revision,
            target: Target::new(BUSINESS, PORT).unwrap(),
            nodes: None,
        })
        .await;
    }

    async fn signal(&mut self, flow: u64) -> Signal {
        loop {
            match self.read().await {
                Message::Stream { flow: id, signal } if id == flow => return signal,
                Message::Stream { flow: id, .. } if id < flow => continue,
                _ => panic!("unexpected worker response"),
            }
        }
    }

    async fn stop(mut self) {
        self.send(Message::Stop).await;
        loop {
            match self.read().await {
                Message::Stream { .. } => continue,
                Message::Stopped => break,
                _ => panic!("worker failed during shutdown"),
            }
        }
        assert!(self.child.wait().await.unwrap().success());
    }
}

async fn node_init(gateway: &Gateway) -> (TlsStream<TcpStream>, Value) {
    let (tcp, peer) = gateway.socket.accept().await.unwrap();
    assert!(peer.ip().is_loopback());
    accept_init(gateway, tcp).await
}

async fn accept_init(gateway: &Gateway, tcp: TcpStream) -> (TlsStream<TcpStream>, Value) {
    accept_target(gateway, tcp, BUSINESS, PORT).await
}

async fn accept_target(
    gateway: &Gateway,
    tcp: TcpStream,
    host: &str,
    port: u16,
) -> (TlsStream<TcpStream>, Value) {
    accept_application(gateway, tcp, "web", host, port).await
}

async fn accept_application(
    gateway: &Gateway,
    tcp: TcpStream,
    app: &str,
    host: &str,
    port: u16,
) -> (TlsStream<TcpStream>, Value) {
    accept_addressed_application(gateway, tcp, app, host, port, None).await
}

async fn accept_addressed_application(
    gateway: &Gateway,
    tcp: TcpStream,
    app: &str,
    host: &str,
    port: u16,
    resolved: Option<&str>,
) -> (TlsStream<TcpStream>, Value) {
    let mut tls = gateway.tls.accept(tcp).await.unwrap();
    let mut header = [0; 5];
    tls.read_exact(&mut header).await.unwrap();
    assert_eq!(header, [5, 1, 0x81, 0x53, 3]);
    let mut init = vec![0; tls.read_u16().await.unwrap() as usize];
    tls.read_exact(&mut init).await.unwrap();
    let data: Value = serde_json::from_slice(&init).unwrap();
    assert_eq!(data["destAddr"], format!("{host}:{port}"));
    assert_eq!(data["url"], format!("tcp://{host}:{port}"));
    assert_eq!(data.get("destIP"), resolved.map(Value::from).as_ref());
    assert_eq!(data["appId"], app);
    assert_eq!(data["userName"], "alex.z");
    let mut address = vec![5, 1, 1];
    let host = resolved.unwrap_or(host);
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        address.push(1);
        address.extend(ip.octets());
    } else {
        address.extend([3, host.len() as u8]);
        address.extend(host.as_bytes());
    }
    address.extend(port.to_be_bytes());
    let mut dest = vec![0; address.len()];
    tls.read_exact(&mut dest).await.unwrap();
    assert_eq!(dest, address);
    (tls, data)
}

async fn authorize(tls: &mut TlsStream<TcpStream>, status: u8) {
    tls.write_all(&[5, 0x81, 0x53, 0, 0, 2, b'O', b'K'])
        .await
        .unwrap();
    let mut connect = [0; 4];
    tls.read_exact(&mut connect).await.unwrap();
    assert_eq!(connect, [1, 0, 0, 0]);
    tls.write_all(&[5, status]).await.unwrap();
}

async fn http(worker: &mut Worker, flow: u64, tls: &mut TlsStream<TcpStream>) {
    authorize(tls, 0).await;
    if flow == 2 {
        // With a full IPv4 status, the bound address can look just like
        // a data frame. It must never appear in the relayed HTTP reply.
        tls.write_all(&[0, 1, 1, 0, 0, 2, 0x1f, 0x90])
            .await
            .unwrap();
    }
    assert!(matches!(worker.signal(flow).await, Signal::Opened));
    worker
        .send(Message::Stream {
            flow,
            signal: Signal::Data(REQUEST.to_vec()),
        })
        .await;
    serve_http(tls).await;
    // The response and write credit come from independent directions.
    let mut credit = false;
    let mut response = Vec::new();
    while !credit || response.len() < REPLY.len() {
        match worker.signal(flow).await {
            Signal::Credit if !credit => credit = true,
            Signal::Data(data) => {
                response.extend_from_slice(&data);
                assert!(REPLY.starts_with(&response));
            }
            _ => panic!("unexpected signal during HTTP exchange"),
        }
    }
    assert_eq!(response, REPLY);
    worker
        .send(Message::Stream {
            flow,
            signal: Signal::Reset(Fault::Cancelled),
        })
        .await;
    // Keep the node alive until the worker has processed the reset. Dropping
    // TLS first races the next resource publication with an unsolicited EOF.
    if flow == 2 {
        // The full, non-reusable reply above calls for a TLS close_notify.
        assert_eq!(tls.read(&mut [0; 1]).await.unwrap(), 0);
    } else {
        assert_eq!(tls.read_u32().await.unwrap(), 0x0101_0000);
    }
}

async fn serve_http(tls: &mut TlsStream<TcpStream>) {
    assert_eq!(tls.read_u16().await.unwrap(), 0x0100);
    let mut bytes = vec![0; tls.read_u16().await.unwrap() as usize];
    tls.read_exact(&mut bytes).await.unwrap();
    assert_eq!(bytes, REQUEST);
    let mut frame = vec![1, 0];
    frame.extend_from_slice(&(REPLY.len() as u16).to_be_bytes());
    frame.extend_from_slice(REPLY);
    tls.write_all(&frame).await.unwrap();
}

#[tokio::test]
async fn idle_check_closes_at_node_without_waiting_for_the_desktop_or_sending_payload() {
    LazyLock::force(&LOGIN_CONFIG);
    timeout(WAIT, async {
        let gateway = Gateway::new().await;
        let nodes = [gateway.socket.local_addr().unwrap().to_string()];
        let mut worker = Worker::login(&gateway).await;
        worker.publish(&gateway, &nodes, "").await;
        for (flow, port) in [(1, PORT + 1), (2, PORT)] {
            worker
                .send(Message::OpenTcp {
                    flow,
                    revision: worker.revision,
                    purpose: TcpPurpose::IdleCheck,
                    target: Target::new(BUSINESS, port).unwrap(),
                    nodes: Some(vec![]),
                })
                .await;
            if port != PORT {
                assert!(matches!(
                    worker.signal(flow).await,
                    Signal::Reset(Fault::AccessDenied)
                ));
                continue;
            }
            let (mut tls, _) = node_init(&gateway).await;
            authorize(&mut tls, 0).await;
            let mut close = [0; 4];
            tls.read_exact(&mut close).await.unwrap();
            assert_eq!(
                close,
                [1, 1, 0, 0],
                "expected a close frame before any application bytes"
            );
            assert!(matches!(worker.signal(flow).await, Signal::Opened));
        }
        worker.send(Message::Ping).await;
        assert!(matches!(worker.read().await, Message::Pong));
        worker.stop().await;
    })
    .await
    .expect("idle check did not close its data socket");
}

#[tokio::test]
async fn only_complete_atrust_or_tls_closes_end_a_download_normally() {
    LazyLock::force(&LOGIN_CONFIG);
    timeout(WAIT, async {
        let gateway = Gateway::new().await;
        let nodes = [gateway.socket.local_addr().unwrap().to_string()];
        let mut worker = Worker::login(&gateway).await;
        worker.publish(&gateway, &nodes, "").await;
        for flow in 1..=6 {
            worker.open(flow).await;
            let (mut tls, _) = node_init(&gateway).await;
            authorize(&mut tls, 0).await;
            assert!(matches!(worker.signal(flow).await, Signal::Opened));
            let (blocks, size) = if flow == 6 { (WINDOW, CHUNK) } else { (1, 1) };
            let payload = vec![42; size];
            for _ in 0..blocks {
                tls.write_u16(0x0100).await.unwrap();
                tls.write_u16(size as u16).await.unwrap();
                tls.write_all(&payload).await.unwrap();
            }
            tls.flush().await.unwrap();
            match flow {
                1 | 5 | 6 => drop(tls), // TCP EOF without TLS close_notify
                2 => {
                    tls.write_all(&[1, 0, 0, 2, 42]).await.unwrap();
                    tls.shutdown().await.unwrap();
                }
                3 => tls.shutdown().await.unwrap(),
                _ => {
                    tls.write_all(&[1, 1, 0x30, 0x30]).await.unwrap();
                    tls.flush().await.unwrap();
                }
            }
            for _ in 0..blocks {
                assert!(matches!(worker.signal(flow).await, Signal::Data(data) if data == payload));
            }
            if !matches!(flow, 3 | 4) {
                worker.send(Message::Ping).await;
                assert!(matches!(worker.read().await, Message::Pong));
                // Leave one stream awaiting acknowledgement of its final block,
                // and one stuck at a full window. Stop must cancel both.
                if flow >= 5 {
                    continue;
                }
            }
            worker
                .send(Message::Stream {
                    flow,
                    signal: Signal::Credit,
                })
                .await;
            if flow <= 2 {
                assert!(matches!(worker.signal(flow).await, Signal::Reset(_)));
            } else {
                assert!(matches!(worker.signal(flow).await, Signal::Fin));
                worker
                    .send(Message::Stream {
                        flow,
                        signal: Signal::Fin,
                    })
                    .await;
            }
        }
        worker.stop().await;
    })
    .await
    .expect("aTrust close handling stalled");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "loopback TLS bulk transfer in each direction, use --release"]
async fn bulk_atrust() {
    transfer_atrust(16, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "sustained loopback TLS download, use --release"]
async fn sustained_atrust_download() {
    transfer_atrust(64, false).await;
}

async fn send_frames(tls: &mut TlsStream<TcpStream>, payload: &[u8], width: usize) {
    let mut frame = vec![1, 0];
    for bytes in payload.chunks(width) {
        frame.truncate(2);
        frame.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
        frame.extend_from_slice(bytes);
        tls.write_all(&frame).await.unwrap();
    }
    tls.flush().await.unwrap();
}

async fn transfer_atrust(mib: usize, upload: bool) {
    LazyLock::force(&LOGIN_CONFIG);
    timeout(Duration::from_secs(30), async {
        let gateway = Gateway::new().await;
        let nodes = [gateway.socket.local_addr().unwrap().to_string()];
        let mut worker = Worker::login(&gateway).await;
        worker.publish(&gateway, &nodes, "").await;
        worker.open(1).await;
        let (mut tls, _) = node_init(&gateway).await;
        tls.get_ref().0.set_nodelay(true).unwrap();
        authorize(&mut tls, 0).await;
        assert!(matches!(worker.signal(1).await, Signal::Opened));
        let payload: Vec<u8> = (0..mib * 1024 * 1024).map(|n| (n % 251) as u8).collect();
        let stream = |signal| Message::Stream { flow: 1, signal };
        // The same buffered host drives both the old and current plugin so
        // the measured time does not include a fresh scratch buffer per ACK.
        let mut frames = FrameReader::new(IpcSession::legacy(worker.id), &mut worker.output);
        let mut scratch = FrameBuf::default();
        let mut send = async |signal| {
            Frame::new(worker.id, stream(signal))
                .write_buffered(&mut worker.input, &mut scratch)
                .await
                .unwrap();
        };
        let mut recv = async || {
            let Message::Stream { flow: 1, signal } = frames.recv().await.unwrap() else {
                panic!("unexpected worker response")
            };
            signal
        };
        if upload {
            let start = std::time::Instant::now();
            tokio::join!(
                async {
                    for (i, chunk) in payload.chunks(CHUNK).enumerate() {
                        if i >= WINDOW {
                            assert!(matches!(recv().await, Signal::Credit));
                        }
                        send(Signal::Data(chunk.to_vec())).await;
                    }
                    for _ in 0..WINDOW {
                        assert!(matches!(recv().await, Signal::Credit));
                    }
                },
                async {
                    let mut block = vec![0; u16::MAX as usize];
                    let mut pos = 0;
                    while pos < payload.len() {
                        assert_eq!(tls.read_u16().await.unwrap(), 0x0100);
                        let len = tls.read_u16().await.unwrap() as usize;
                        assert!(len > 0);
                        tls.read_exact(&mut block[..len]).await.unwrap();
                        assert!(block[..len] == payload[pos..pos + len]);
                        pos += len;
                    }
                }
            );
            let up = start.elapsed().as_secs_f64();
            println!("aTrust MiB/s upload={:.2}", mib as f64 / up);
        }
        for width in [32 * 1024 + 1, 1400, 16 * 1024 - 4, u16::MAX as usize] {
            let start = std::time::Instant::now();
            tokio::join!(
                async {
                    let mut pos = 0;
                    while pos < payload.len() {
                        let Signal::Data(data) = recv().await else {
                            panic!("early EOF")
                        };
                        assert!(!data.is_empty() && data.len() <= CHUNK);
                        assert!(data == payload[pos..pos + data.len()]);
                        pos += data.len();
                        send(Signal::Credit).await;
                    }
                },
                send_frames(&mut tls, &payload, width)
            );
            let down = start.elapsed().as_secs_f64();
            println!(
                "aTrust {width} bytes MiB/s download={:.2}",
                mib as f64 / down
            );
        }
        worker.stop().await;
    })
    .await
    .expect("aTrust loopback transfer timed out");
}

#[tokio::test]
async fn managed_tcp_dns_reads_split_answers_and_rechecks_the_service_port() {
    const DNS: &str = "10.0.0.53";
    const NAME: &str = "db.corp.test";
    LazyLock::force(&LOGIN_CONFIG);
    timeout(WAIT, async {
        let gateway = Gateway::new().await;
        let nodes = [gateway.socket.local_addr().unwrap().to_string()];
        let mut worker = Worker::login(&gateway).await;
        worker
            .publish_with(&gateway, &nodes, "", |resources| {
                let data = &mut resources["data"];
                data["appList"]["data"]["appInfo"][0]["apps"][0]["addressList"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"protocol":"tcp","port":"53","host":DNS}));
                data["sdpPolicy"] = json!({"data":{"clientOption":{"dnsOptionV2":{
                    "enable":1, "firstDNS":DNS, "whitelist":["corp.test"]
                }}}});
            })
            .await;
        let revision = worker.revision;
        let open = |flow, port| Message::OpenTcp {
            flow,
            purpose: TcpPurpose::Relay,
            revision,
            target: Target::new(NAME, port).unwrap(),
            nodes: None,
        };
        worker.send(open(1, PORT)).await;
        answer_split_dns(&gateway, DNS, NAME).await;
        let (mut service, _) = node_init(&gateway).await;
        http(&mut worker, 1, &mut service).await;
        // Same cached answer, different port. No further dial is authorized.
        worker.send(open(2, PORT + 1)).await;
        assert!(matches!(
            worker.signal(2).await,
            Signal::Reset(Fault::AccessDenied)
        ));
        worker.stop().await;
    })
    .await
    .expect("tunneled TCP DNS deadline exceeded");
}

async fn answer_split_dns(gateway: &Gateway, server: &str, name: &str) {
    let (tcp, peer) = gateway.socket.accept().await.unwrap();
    assert!(peer.ip().is_loopback());
    let (mut dns, _) = accept_target(gateway, tcp, server, 53).await;
    authorize(&mut dns, 0).await;
    assert_eq!(dns.read_u16().await.unwrap(), 0x0100);
    let frame = dns.read_u16().await.unwrap();
    let len = dns.read_u16().await.unwrap();
    assert_eq!(frame, len + 2);
    let mut answer = vec![0; len as usize];
    dns.read_exact(&mut answer).await.unwrap();
    let (_, expected) = pagalink_transport::dns::packet::query(name).unwrap();
    assert_eq!(answer[2..], expected[2..]);
    answer[2..4].copy_from_slice(&[0x81, 0x80]);
    answer[6..8].copy_from_slice(&1u16.to_be_bytes());
    answer.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 42, 7, 8]);
    let size = (answer.len() as u16).to_be_bytes();
    // Split the DNS length itself and the A record across native frames.
    for part in [
        &size[..1],
        &size[1..],
        &answer[..answer.len() - 2],
        &answer[answer.len() - 2..],
    ] {
        dns.write_u16(0x0100).await.unwrap();
        dns.write_u16(part.len() as u16).await.unwrap();
        dns.write_all(part).await.unwrap();
    }
}

#[tokio::test]
async fn real_atrust_tcp_http_before_and_after_resource_refresh() {
    LazyLock::force(&LOGIN_CONFIG);
    timeout(WAIT, async {
        let gateway = Gateway::new().await;
        let nodes = [gateway.socket.local_addr().unwrap().to_string()];
        let mut worker = Worker::login(&gateway).await;
        let mut ids = vec![];
        for flow in 1..=2 {
            let cookie =
                format!("Set-Cookie: sid=local-session-{flow}; Path=/; Secure; HttpOnly\r\n");
            worker.publish(&gateway, &nodes, &cookie).await;
            worker.open(flow).await;
            let (mut tls, init) = tokio::select! {
                value=node_init(&gateway)=>value,
                signal=worker.signal(flow)=>match signal {
                    Signal::Reset(e)=>panic!("open failed before node init: {e:?}"),
                    _=>panic!("premature signal")
                },
            };
            http(&mut worker, flow, &mut tls).await;
            ids.push((init["sid"].clone(), init["connectionId"].clone()));
        }
        worker.stop().await;
        assert_eq!(ids[0].0, "local-session-1");
        assert_eq!(ids[1].0, "local-session-2");
        assert_ne!(ids[0].1, "");
        assert_eq!(ids[0].1, ids[1].1);
    })
    .await
    .expect("loopback TLS data node timed out");
}

#[tokio::test]
async fn node_policy_applies_to_new_nodes_after_a_resource_refresh() {
    LazyLock::force(&LOGIN_CONFIG);
    timeout(WAIT, async {
        let gateway = Gateway {
            skip_node_certificate_check: true,
            ..Gateway::new().await
        };
        let mut worker = Worker::login(&gateway).await;
        let mut future = rcgen::CertificateParams::new(vec!["127.0.0.1".into()]).unwrap();
        future.not_before = rcgen::date_time_ymd(2090, 1, 1);
        let nodes = [
            Gateway::with_certificate("127.0.0.1", true).await,
            Gateway::with_params(future).await,
            Gateway::with_certificate("wrong-host.test", false).await,
            Gateway::new().await,
        ];
        for (flow, node) in (1..).zip(&nodes) {
            worker
                .publish(
                    &gateway,
                    &[node.socket.local_addr().unwrap().to_string()],
                    "",
                )
                .await;
            worker.open(flow).await;
            let (mut tls, _) = node_init(node).await;
            http(&mut worker, flow, &mut tls).await;
        }
        worker.stop().await;
    })
    .await
    .expect("local node refresh timed out");
}

#[tokio::test]
async fn unreachable_endpoint_can_use_the_next_wan_in_the_same_group() {
    LazyLock::force(&LOGIN_CONFIG);
    timeout(WAIT, async {
        let gateway = Gateway::new().await;
        let backup = format!(
            "{{{{sdpcHost}}}}:{}",
            gateway.socket.local_addr().unwrap().port()
        );
        let unavailable = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let first = unavailable.local_addr().unwrap().to_string();
        let mut worker = Worker::login(&gateway).await;
        worker.publish(&gateway, &[first, backup], "").await;
        drop(unavailable);
        worker.open(1).await;
        let (mut tls, _) = node_init(&gateway).await;
        http(&mut worker, 1, &mut tls).await;
        worker.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_time_invalid_wan_must_not_receive_session_data_or_block_a_valid_peer() {
    LazyLock::force(&LOGIN_CONFIG);
    timeout(WAIT, async {
        let gateway = Gateway::new().await;
        let expired = Gateway::with_certificate("127.0.0.1", true).await;
        let mut worker = Worker::login(&gateway).await;
        let nodes = [
            expired.socket.local_addr().unwrap().to_string(),
            gateway.socket.local_addr().unwrap().to_string(),
        ];
        worker.publish(&gateway, &nodes, "").await;
        worker.open(1).await;
        let (tcp, _) = expired.socket.accept().await.unwrap();
        assert!(
            expired.tls.accept(tcp).await.is_err(),
            "expired node completed TLS"
        );
        let (mut tls, _) = tokio::select! {
            node = node_init(&gateway) => node,
            signal = worker.signal(1) => match signal {
                Signal::Reset(e) => panic!("valid peer was not tried: {e:?}"),
                _ => panic!("opened before the second node authorized the flow"),
            },
        };
        http(&mut worker, 1, &mut tls).await;
        // The next request prefers the verified peer in this snapshot.
        worker.open(2).await;
        let (mut tls, _) = tokio::select! {
            _ = expired.socket.accept() => panic!("selected the expired node again"),
            node = node_init(&gateway) => node,
        };
        http(&mut worker, 2, &mut tls).await;
        // A new publication removes the healthy peer and its preference.
        worker.publish(&gateway, &nodes[..1], "").await;
        worker.open(3).await;
        let (tcp, _) = tokio::select! {
            _ = gateway.socket.accept() => panic!("retired node selected after refresh"),
            peer = expired.socket.accept() => peer.unwrap(),
        };
        assert!(expired.tls.accept(tcp).await.is_err());
        let Signal::Reset(failure) = worker.signal(3).await else {
            panic!("invalid TLS accepted")
        };
        assert_eq!(
            failure,
            Fault::NodeValidity {
                expired: true,
                boundary: Some(1_262_304_000),
                port: expired.socket.local_addr().unwrap().port(),
                published: 1,
                attempted: 1,
            }
        );
        worker.stop().await;
    })
    .await
    .unwrap();
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn a_single_wan_can_use_a_second_resolved_address_and_keeps_its_tls_name() {
    use std::net::Ipv6Addr;

    LazyLock::force(&LOGIN_CONFIG);
    timeout(WAIT, async {
        let params =
            rcgen::CertificateParams::new(vec!["127.0.0.1".into(), "localhost".into()]).unwrap();
        let gateway = Gateway::with_params(params).await;
        let port = gateway.socket.local_addr().unwrap().port();
        let v6 = TcpListener::bind((Ipv6Addr::LOCALHOST, port))
            .await
            .unwrap();
        let expired = Gateway::with_certificate("localhost", true).await;
        let addresses: Vec<_> = tokio::net::lookup_host(("localhost", port))
            .await
            .unwrap()
            .collect();
        assert!(addresses.iter().all(|a| a.ip().is_loopback()));
        assert!(addresses.iter().any(|a| a.is_ipv4()) && addresses.iter().any(|a| a.is_ipv6()));
        let mut worker = Worker::login(&gateway).await;
        worker
            .publish(&gateway, &[format!("localhost:{port}")], "")
            .await;
        worker.open(1).await;
        // Whichever family the OS prefers, only the second peer is healthy.
        let (first, other) = tokio::select! {
            peer = gateway.socket.accept() => (peer.unwrap().0, &v6),
            peer = v6.accept() => (peer.unwrap().0, &gateway.socket),
        };
        assert!(expired.tls.accept(first).await.is_err());
        let (second, _) = tokio::select! {
            peer = other.accept() => peer.unwrap(),
            _ = worker.signal(1) => panic!("stopped before trying the second DNS address"),
        };
        let (mut tls, _) = accept_init(&gateway, second).await;
        assert_eq!(tls.get_ref().1.server_name(), Some("localhost"));
        http(&mut worker, 1, &mut tls).await;
        worker.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn not_yet_valid_node_keeps_the_date_even_if_the_last_peer_is_down() {
    LazyLock::force(&LOGIN_CONFIG);
    timeout(WAIT, async {
        let gateway = Gateway::new().await;
        let mut params = rcgen::CertificateParams::new(vec!["127.0.0.1".into()]).unwrap();
        params.not_before = rcgen::date_time_ymd(2090, 1, 1);
        let boundary = params.not_before.unix_timestamp() as u64;
        let future = Gateway::with_params(params).await;
        let unavailable = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let mut worker = Worker::login(&gateway).await;
        let nodes = [
            future.socket.local_addr().unwrap().to_string(),
            unavailable.local_addr().unwrap().to_string(),
        ];
        worker.publish(&gateway, &nodes, "").await;
        drop(unavailable);
        worker.open(1).await;
        let (tcp, _) = future.socket.accept().await.unwrap();
        assert!(future.tls.accept(tcp).await.is_err());
        let Signal::Reset(failure) = worker.signal(1).await else {
            panic!("early TLS accepted")
        };
        assert_eq!(
            failure,
            Fault::NodeValidity {
                expired: false,
                boundary: Some(boundary),
                port: future.socket.local_addr().unwrap().port(),
                published: 2,
                attempted: 2,
            }
        );
        assert!(failure.to_string().contains("尚未生效"));
        // A broken data node does not log the user out or require another login.
        worker
            .publish(
                &gateway,
                &[gateway.socket.local_addr().unwrap().to_string()],
                "",
            )
            .await;
        worker.open(2).await;
        let (mut tls, _) = node_init(&gateway).await;
        http(&mut worker, 2, &mut tls).await;
        worker.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn node_issuer_failure_is_not_retried_or_confused_with_login() {
    LazyLock::force(&LOGIN_CONFIG);
    timeout(WAIT, async {
        let gateway = Gateway::new().await;
        let other = Gateway::new().await;
        let mut worker = Worker::login(&gateway).await;
        let nodes = [
            other.socket.local_addr().unwrap().to_string(),
            gateway.socket.local_addr().unwrap().to_string(),
        ];
        worker.publish(&gateway, &nodes, "").await;
        worker.open(1).await;
        let (tcp, _) = other.socket.accept().await.unwrap();
        assert!(other.tls.accept(tcp).await.is_err());
        tokio::select! {
            _ = gateway.socket.accept() => panic!("retried after certificate rejection"),
            signal = worker.signal(1) => {
                let Signal::Reset(error) = signal else {panic!("invalid certificate accepted")};
                // Both self-signed fixtures have the same issuer name. A
                // verifier can reject the signature before reporting issuer.
                assert!(matches!(error,Fault::NodeIssuer|Fault::NodeCertificate),"{error:?}");
            }
        }
        worker.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn distinguish_node_policy_from_destination_status_without_replaying() {
    LazyLock::force(&LOGIN_CONFIG);
    timeout(WAIT, async {
        let gateway = Gateway::new().await;
        let spare = Gateway::new().await;
        let mut worker = Worker::login(&gateway).await;
        let nodes = [gateway.socket.local_addr().unwrap().to_string(),spare.socket.local_addr().unwrap().to_string()];
        worker.publish(&gateway,&nodes,"").await;
        for (flow,failure) in [(1,Fault::NodeRejected(Some(472))), (2,Fault::TargetDenied),
            (3,Fault::TargetUnreachable(4)),(4,Fault::TargetRefused),(5,Fault::NodeResponse),(6,Fault::NodeClosed)] {
            worker.open(flow).await;
            let (mut tls,_) = node_init(&gateway).await;
            match flow {
                1 => {
                    let text = br#"{"code":472,"message":"NOT OK","detail":"private-session-fixture"}"#;
                    tls.write_all(&[0x53,0]).await.unwrap();
                    tls.write_u16(text.len() as u16).await.unwrap();
                    tls.write_all(text).await.unwrap();
                }
                2 => authorize(&mut tls,2).await,
                3 => authorize(&mut tls,4).await,
                4 => authorize(&mut tls,5).await,
                5 => tls.write_all(b"bad reply").await.unwrap(),
                6 => tls.shutdown().await.unwrap(),
                _ => unreachable!(),
            }
            tokio::select! {
                _ = spare.socket.accept() => panic!("a rejected request was replayed"),
                signal = worker.signal(flow) => {
                    let Signal::Reset(error) = signal else {panic!("failed dial announced as opened")};
                    assert_eq!(error,failure);
                    assert!(!error.to_string().contains("private-session-fixture"));
                }
            }
        }
        worker.stop().await;
    }).await.unwrap();
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn unified_packets_to_real_worker_select_the_specific_app_and_report_the_actual_dial() {
    use etherparse::{PacketBuilder, SlicedPacket, TransportSlice};
    use pagalink_core::Engine;
    use tokio::net::UnixDatagram;

    LazyLock::force(&LOGIN_CONFIG);
    timeout(WAIT,async {
        let gateway = Gateway::new().await;
        let addr = gateway.socket.local_addr().unwrap();
        let expired = Gateway::with_certificate("127.0.0.1", true).await;
        let expired_addr = expired.socket.local_addr().unwrap();
        let mut profile = Profile {
            protocol:Protocol::ATrust, gateway:format!("https://{addr}"),
            username:"alex.z".into(),..Profile::demo(false)
        };
        let id = profile.id;
        profile.certificate = Some(GatewayCertificate{
            profile:id, protocol:Protocol::ATrust, target:profile.https_endpoint().unwrap(),
            sha256:gateway.fingerprint, not_after:now()+3600, name_matches:true
        });
        let config = Settings{ profiles:vec![profile],tunnel_enabled:true,tunnel_all:true,..Default::default() };
        let engine = Engine::new(&config).unwrap().with_test_plugins(support::plugin_dir());
        let session = engine.connect(id,Secret::new(SYNTHETIC_PASSWORD)).unwrap();
        serve_control(&gateway).await;
        let resources = json!({"data":{"appList":{"data":{
            "appInfo":[{"apps":[
                {"id":"network","nodeGroupId":"n","addressList":[
                    {"protocol":"all","port":"1-65535","host":"10.0.0.0/8"}]},
                {"id":"single","nodeGroupId":"single","addressList":[
                    {"protocol":"tcp","port":(PORT+2).to_string(),"host":BUSINESS}]},
                {"id":"web","nodeGroupId":"n","addressList":[
                    {"protocol":"tcp","port":PORT.to_string(),"host":BUSINESS}]}
            ]}],
            "config":{"nodeGroupConf":{
                "majorNodeGroup":{"id":"n"},
                "nodeGroupList":[
                    {"id":"single","addressInfo":[{"type":"wan","address":expired_addr.to_string()}]},
                    {"id":"n","addressInfo":[
                        {"type":"wan","address":expired_addr.to_string()},
                        {"type":"wan","address":addr.to_string()}
                    ]}
                ]
            }}
        }}}});
        gateway.exchange(RESOURCE_PATH,"200 OK",&resources.to_string()).await;
        while engine.status(id).unwrap().phase != Phase::Ready {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let target=Target::new(BUSINESS,PORT).unwrap();
        let d=engine.diagnose(None,&target);
        assert_eq!(d.decision.owner(),Ok(id));
        assert!(d.recent_tcp.is_none());
        let revision=d.authorization.unwrap();
        let (app,host)=UnixDatagram::pair().unwrap();
        let network=pagalink_tun::test_packets(app,engine.clone(),&config);
        let client = async {
            let mut reply=[0u8;1504];
            for port in [34000,34001,34002] {
                let dest = if port==34000 { PORT+2 } else { PORT };
                let builder = |seq| PacketBuilder::ipv4([198,19,0,1],[10,42,7,8],64)
                    .tcp(port,dest,seq,65535);
                let mut packet=vec![0,0,0,2];
                builder(5100).syn().write(&mut packet,&[]).unwrap();
                host.send(&packet).await.unwrap();
                loop {
                    let n=host.recv(&mut reply).await.unwrap();
                    let Some(TransportSlice::Tcp(tcp))=SlicedPacket::from_ip(&reply[4..n]).unwrap().transport else { continue };
                    if tcp.destination_port()!=port {continue}
                    if tcp.syn(){
                        assert!(tcp.ack());
                        packet.truncate(4);
                        builder(5101).ack(tcp.sequence_number().wrapping_add(1)).write(&mut packet,REQUEST).unwrap();
                        host.send(&packet).await.unwrap();
                    } else if !tcp.payload().is_empty(){
                        assert_eq!(port,34002);
                        assert_eq!(tcp.payload(),REPLY);
                        break;
                    } else if tcp.fin() || tcp.rst(){
                        assert_ne!(port,34002);
                        break;
                    }
                }
                let path=Target::new(BUSINESS,dest).unwrap();
                let observed=engine.diagnose(None,&path).recent_tcp.unwrap();
                let status=engine.status(id).unwrap();
                assert_eq!(status.last_tcp,Some(observed));
                assert!(engine.diagnose(Some(id),&path).recent_tcp.is_none());
                assert!(engine.diagnose(None,&Target::new(BUSINESS,PORT+1).unwrap()).recent_tcp.is_none());
                if port==34000 {
                    // A broader matching route has a healthy peer. The selected
                    // application must still fail within its own group.
                    assert_eq!(observed.result,Err(Fault::NodeValidity {
                        expired:true,boundary:Some(1_262_304_000),port:expired_addr.port(),
                        published:1,attempted:1
                    }));
                    assert_eq!(status.opened,0);
                    assert_eq!(status.phase,Phase::Ready);
                    assert!(engine.diagnose(None,&target).recent_tcp.is_none());
                } else if port==34001 {
                    assert_eq!(observed.result,Err(Fault::TargetRefused));
                    assert_eq!(status.opened,0);
                    // Manual verification is a separate connection, never a
                    // replay of the HTTP request or an overwrite of its error.
                    engine.probe_path(None,session,revision,target.clone()).await.unwrap();
                    assert_eq!(engine.diagnose(None,&target).recent_tcp,Some(observed));
                } else {
                    assert_eq!(observed.result,Ok(()));
                    assert_eq!(status.opened,2);
                }
            }
        };
        let node=async {
            // The single-peer application fails, then the web application
            // and its manual probe get a verified standby in their own group.
            let (tcp,_)=expired.socket.accept().await.unwrap();
            assert!(expired.tls.accept(tcp).await.is_err());
            for (status,probe) in [(5,false),(0,true),(0,false)] {
                if status==5 || probe {
                    let (tcp,_)=expired.socket.accept().await.unwrap();
                    assert!(expired.tls.accept(tcp).await.is_err());
                }
                let (mut tls,_)=node_init(&gateway).await;
                authorize(&mut tls,status).await;
                if status==5 {continue;}
                if probe {
                    // A successful probe closes without sending a data frame.
                    let mut close = [0;4];
                    tls.read_exact(&mut close).await.unwrap();
                    assert_eq!(close,[1,1,0,0]);
                } else {
                    serve_http(&mut tls).await;
                }
            }
        };
        tokio::select! {
            result=network=>panic!("packet pump exited: {result:?}"),
            _=async {tokio::join!(client,node);}=>{}
        }
        engine.shutdown().await;
        assert!(engine.diagnose(None,&target).recent_tcp.is_none());
    }).await.expect("aTrust virtual packet test timed out");
}
