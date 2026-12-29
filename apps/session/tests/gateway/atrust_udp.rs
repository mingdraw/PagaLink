//! Real aTrust worker against a synthetic HTTPS controller and TLS L3 node.
use super::*;
use etherparse::{PacketBuilder, SlicedPacket, TransportSlice};
use pagalink_core::Engine;

async fn serve_udp(gateway: &Gateway) {
    let (tcp, peer) = gateway.socket.accept().await.unwrap();
    assert!(peer.ip().is_loopback());
    let mut tls = gateway.tls.accept(tcp).await.unwrap();
    let mut header = [0; 5];
    tls.read_exact(&mut header).await.unwrap();
    assert_eq!(header, [5, 1, 0xd0, 0x53, 0]);
    let n = usize::from(tls.read_u16().await.unwrap());
    tls.read_exact(&mut vec![0; n + 10]).await.unwrap();
    tls.write_all(&[5, 0xd0, 0x53, 0, 0, 0, 5, 0x96, 0, 1, 10, 1, 2, 3, 0, 0])
        .await
        .unwrap();
    tls.flush().await.unwrap();
    let mut auth = None;
    let mut count = 0;
    while count < 3 {
        match tls.read_u16().await.unwrap() {
            0x0515 => {
                tls.read_u16().await.unwrap();
            }
            0x0513 => {
                assert!(auth.is_none());
                let mut bytes = vec![0; usize::from(tls.read_u16().await.unwrap())];
                tls.read_exact(&mut bytes).await.unwrap();
                let req: Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(req["appId"], "voice");
                assert_eq!(req["ip"]["protocol"], 17);
                assert_eq!(req["ip"]["destAddr"], BUSINESS);
                assert_eq!(req["ip"]["destPort"], PORT);
                assert!(!req["xRequestSig"].as_str().unwrap().is_empty());
                auth = req["ip"]["srcPort"].as_u64();
                let response = serde_json::to_vec(&json!({"code":0,"message":"OK","data":{
                    "conntrackHash":req["conntrackHash"],"connectToken":"token"
                }}))
                .unwrap();
                tls.write_all(&[5, 0x93, 0]).await.unwrap();
                tls.write_u16(response.len() as u16).await.unwrap();
                tls.write_all(&response).await.unwrap();
            }
            0x0514 => {
                let mut header = [0; 9];
                tls.read_exact(&mut header).await.unwrap();
                assert_eq!(&header, b"\x05token\0\0\x01");
                let mut bytes = vec![0; usize::from(tls.read_u16().await.unwrap())];
                tls.read_exact(&mut bytes).await.unwrap();
                let Some(TransportSlice::Udp(udp)) =
                    SlicedPacket::from_ip(&bytes).unwrap().transport
                else {
                    panic!("expected UDP")
                };
                assert_eq!(
                    bytes[16..20],
                    BUSINESS.parse::<Ipv4Addr>().unwrap().octets()
                );
                assert_eq!(udp.destination_port(), PORT);
                assert_eq!(Some(u64::from(udp.source_port())), auth);
                let mut response = vec![];
                PacketBuilder::ipv4(
                    bytes[16..20].try_into().unwrap(),
                    bytes[12..16].try_into().unwrap(),
                    64,
                )
                .udp(PORT, udp.source_port())
                .write(&mut response, udp.payload())
                .unwrap();
                tls.write_u16(0x0594).await.unwrap();
                tls.write_u16(response.len() as u16).await.unwrap();
                tls.write_all(&response).await.unwrap();
                count += 1;
            }
            _ => panic!("unexpected L3 frame"),
        }
        tls.flush().await.unwrap();
    }
}

#[tokio::test]
async fn managed_udp_keeps_the_published_service_and_node_and_does_not_grant_tcp() {
    LazyLock::force(&LOGIN_CONFIG);
    timeout(WAIT, async {
        let gateway = Gateway::new().await;
        let addr = gateway.socket.local_addr().unwrap();
        let mut p = Profile {
            protocol:Protocol::ATrust, gateway:format!("https://{addr}"),
            username:"alex.z".into(),..Profile::demo(false)
        };
        let id = p.id;
        p.certificate = Some(GatewayCertificate{
            profile:id, protocol:Protocol::ATrust, target:p.https_endpoint().unwrap(),
            sha256:gateway.fingerprint, not_after:now()+3600, name_matches:true
        });
        let config = Settings{ profiles:vec![p], ..Default::default() };
        let engine = Engine::new(&config).unwrap().with_test_plugins(support::plugin_dir());
        engine.connect(id, Secret::new(SYNTHETIC_PASSWORD)).unwrap();
        serve_control(&gateway).await;
        let resources = json!({"data":{"appList":{"data":{
            "appInfo":[{"apps":[
                {"id":"voice","nodeGroupId":"n","addressList":[
                    {"protocol":"udp","port":PORT.to_string(),"host":BUSINESS},
                    {"protocol":"udp","port":PORT.to_string(),"host":"voice.corp.test","ip":[BUSINESS]}]},
                {"id":"web","nodeGroupId":"n","addressList":[
                    {"protocol":"tcp","port":(PORT+1).to_string(),"host":BUSINESS}]}
            ]}],
            "config":{"nodeGroupConf":{
                "majorNodeGroup":{"id":"n"},
                "nodeGroupList":[{"id":"n","addressInfo":[{"type":"wan","address":addr.to_string()}]}]
            }}
        }}}});
        gateway.exchange(RESOURCE_PATH,"200 OK",&resources.to_string()).await;
        let mut changed = engine.subscribe();
        while engine.status(id).unwrap().phase != Phase::Ready {
            assert!(engine.status(id).unwrap().phase.active());
            changed.changed().await.unwrap();
        }
        let target = Target::new("voice.corp.test", PORT).unwrap();
        let udp_only = Target::new(BUSINESS, PORT).unwrap();
        let tcp_only = Target::new(BUSINESS, PORT+1).unwrap();
        for scope in [None, Some(id)] {
            assert_eq!(engine.diagnose(scope, &udp_only).authorization, Err(Fault::AccessDenied));
            assert!(engine.diagnose(scope, &tcp_only).authorization.is_ok());
            assert_eq!(engine.diagnose_for(scope, &tcp_only, Transport::Udp).authorization, Err(Fault::AccessDenied));
            let d = engine.diagnose_for(scope, &target, Transport::Udp);
            assert_eq!(d.decision.owner(), Ok(id));
            assert!(d.authorization.is_ok());
            assert!(d.recent_udp.is_none());
        }
        assert!(matches!(engine.open(None, Target::new(BUSINESS, PORT).unwrap()).await, Err(Fault::AccessDenied)));
        assert!(matches!(engine.transparent_udp(Target::new(BUSINESS, PORT+1).unwrap()).await, Err(Fault::AccessDenied)));
        let mut flow = engine.transparent_udp(target.clone()).await.unwrap().unwrap();
        let (tx,mut rx) = flow.split();
        let client = async {
            for packet in [vec![4,5],vec![],vec![6;1200]] {
                tx.send(packet.clone()).await.unwrap();
                assert_eq!(&*rx.recv().await.unwrap(),packet);
            }
        };
        tokio::join!(client,serve_udp(&gateway));
        let d = engine.diagnose_for(None, &target, Transport::Udp);
        assert_eq!(d.recent_udp.unwrap().result, Ok(()));
        assert!(d.recent_clash.is_none());
        drop(flow);
        engine.shutdown().await;
    }).await.expect("managed UDP round trip");
}
