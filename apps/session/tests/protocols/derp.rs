//! Actual DERP client, TLS and HTTP on loopback, with no external DNS.
use super::*;
use std::net::Ipv4Addr;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::time::{Instant, sleep, sleep_until};
use ts_derp::{DefaultClient, IpUsage, ServerConnInfo, TlsValidationConfig};
use ts_keys::NodeKeyPair;

fn relay(endpoint: &Endpoint) -> ServerConnInfo {
    ServerConnInfo {
        hostname: "selected-relay.test".into(),
        ipv4: IpUsage::FixedAddr(Ipv4Addr::LOCALHOST),
        ipv6: IpUsage::Disable,
        https_port: endpoint.listen.local_addr().unwrap().port(),
        tls_validation_config: TlsValidationConfig::SelfSigned {
            sha256: endpoint.fingerprint,
        },
        stun_port: None,
        stun_only: false,
        supports_port_80: false,
    }
}

async fn reply(endpoint: &Endpoint, response: &[u8]) -> Instant {
    let (now, request) = serve_response(endpoint, response, false).await;
    assert_eq!(request, "POST /derp HTTP/1.1\r\n");
    now
}

pub(super) async fn serve_response(
    endpoint: &Endpoint,
    response: &[u8],
    accept_latency: bool,
) -> (Instant, String) {
    let mut socket = BufReader::new(endpoint.accept().await.unwrap());
    let now = Instant::now();
    assert_eq!(
        socket.get_ref().get_ref().1.server_name(),
        Some("selected-relay.test")
    );
    let mut line = String::new();
    socket.read_line(&mut line).await.unwrap();
    let request = std::mem::take(&mut line);
    let mut hosts = vec![];
    loop {
        line.clear();
        assert!(socket.read_line(&mut line).await.unwrap() > 0);
        if line == "\r\n" {
            break;
        }
        let (key, value) = line.split_once(':').unwrap();
        if key.eq_ignore_ascii_case("host") {
            hosts.push(value.trim().to_owned());
        }
    }
    assert_eq!(
        hosts,
        [format!(
            "selected-relay.test:{}",
            relay(endpoint).https_port
        )]
    );
    let response = if accept_latency && request.starts_with("GET /derp/latency-check ") {
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".as_slice()
    } else {
        response
    };
    socket.get_mut().write_all(response).await.unwrap();
    socket.get_mut().shutdown().await.unwrap();
    (now, request)
}

pub(super) const REFUSED: &[u8] =
    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const LIMITED: &[u8] =
    b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 90\r\nContent-Length: 0\r\n\r\n";
const UPGRADE: &[u8] =
    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n";

#[tokio::test]
async fn actual_relay_host_sni_and_rejection_are_isolated_per_device() {
    let endpoint = Endpoint::new().await;
    let node = relay(&endpoint);
    // Bind without listening to make the region select its *second* server.
    let unused = tokio::net::TcpSocket::new_v4().unwrap();
    unused.bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    let first = ServerConnInfo {
        hostname: "unavailable.test".into(),
        https_port: unused.local_addr().unwrap().port(),
        ..node.clone()
    };
    let (a, b) = (NodeKeyPair::new(), NodeKeyPair::new());
    let nodes = [first, node.clone()];
    let (result, _) = timeout(WAIT, async {
        tokio::join!(
            DefaultClient::connect(&nodes, &a),
            reply(&endpoint, REFUSED)
        )
    })
    .await
    .unwrap();
    assert!(matches!(result, Err(ts_derp::Error::Http)));
    let denied = ts_derp::latest_retry(a.public).unwrap();
    // The optional GET probe in this process also leaves a refused node alone.
    tokio::select! {
        result = ts_netcheck::measure_https_latency([&node], Default::default()) => assert!(result.is_none()),
        _ = endpoint.listen.accept() => panic!("latency probe contacted a refused relay"),
        _ = sleep(WAIT) => panic!("latency suppression blocked a caller"),
    }
    assert_eq!(
        (denied.status, denied.failures, denied.wait_seconds),
        (Some(403), 1, 30)
    );
    assert!(ts_derp::latest_retry(b.public).is_none());

    let other = async {
        let (result, _) = tokio::join!(
            DefaultClient::connect([&node], &b),
            reply(&endpoint, LIMITED)
        );
        assert!(matches!(result, Err(ts_derp::Error::Http)));
    };
    timeout(Duration::from_secs(2), other).await.unwrap();
    let limited = ts_derp::latest_retry(b.public).unwrap();
    assert_eq!((limited.status, limited.wait_seconds), (Some(429), 90));
    assert_eq!(ts_derp::latest_retry(a.public), Some(denied));

    // Replacing the worker or receiving queued packets must not produce a
    // second TCP connection during the refusal window.
    let busy = async {
        for _ in 0..60 {
            let _ = timeout(
                Duration::from_millis(95),
                DefaultClient::connect([&node], &a),
            )
            .await;
        }
    };
    tokio::select! {
        _ = busy => {},
        _ = endpoint.listen.accept() => panic!("retried a refused relay during cooldown"),
    }
}

#[tokio::test]
async fn latency_probe_uses_the_same_authority_and_stops_on_first_refusal() {
    let endpoint = Endpoint::new().await;
    let node = relay(&endpoint);
    let config = ts_netcheck::https::Config {
        n_warmup: 1,
        ..Default::default()
    };
    let (result, (_, request)) = timeout(WAIT, async {
        tokio::join!(
            ts_netcheck::measure_https_latency([&node], config),
            serve_response(&endpoint, REFUSED, false)
        )
    })
    .await
    .unwrap();
    assert!(result.is_none());
    assert_eq!(request, "GET /derp/latency-check HTTP/1.1\r\n");
    tokio::select! {
        result = ts_netcheck::measure_https_latency([&node], config) => assert!(result.is_none()),
        _ = endpoint.listen.accept() => panic!("new latency probe during cooldown"),
    }
}

#[tokio::test]
async fn empty_reply_and_post_upgrade_eof_cannot_create_a_reconnect_loop() {
    for response in [b"".as_slice(), UPGRADE] {
        let endpoint = Endpoint::new().await;
        let node = relay(&endpoint);
        let keys = NodeKeyPair::new();
        let dial = async {
            loop {
                assert!(DefaultClient::connect([&node], &keys).await.is_err());
                sleep(Duration::from_millis(5)).await;
            }
        };
        let observe = async {
            let first = reply(&endpoint, response).await;
            let second = reply(&endpoint, response).await;
            assert!(second.duration_since(first) >= Duration::from_secs(3));
            tokio::select! {
                _ = sleep_until(first + Duration::from_millis(5500)) => {},
                _ = endpoint.listen.accept() => panic!("third attempt arrived before backoff"),
            }
        };
        tokio::select! {
            _ = dial => unreachable!(),
            result = timeout(WAIT, observe) => result.unwrap(),
        }
        let notice = ts_derp::latest_retry(keys.public).unwrap();
        assert_eq!(
            (notice.status, notice.failures, notice.wait_seconds),
            (None, 2, 6)
        );
        assert_eq!(notice.upgraded, !response.is_empty());
    }
}

#[tokio::test]
async fn no_http_request_on_bad_relay_pin_or_untrusted_identity() {
    let endpoint = Endpoint::new().await;
    let mut node = relay(&endpoint);
    for policy in [
        TlsValidationConfig::SelfSigned { sha256: [0; 32] },
        TlsValidationConfig::CommonName {
            common_name: node.hostname.clone(),
        },
        TlsValidationConfig::CommonName {
            common_name: "separate-cert.test".into(),
        },
    ] {
        node.tls_validation_config = policy;
        let keys = NodeKeyPair::new();
        let (client, server) = timeout(WAIT, async {
            tokio::join!(DefaultClient::connect([&node], &keys), endpoint.accept())
        })
        .await
        .unwrap();
        assert!(client.is_err() && server.is_err());
    }
}
