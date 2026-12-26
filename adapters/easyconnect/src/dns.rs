use crate::policy::Policy;
use ec_compat::engine::netstack::VirtualNetstack;
use pagalink_contracts::Result;
use pagalink_transport::dns::Answer;
use pagalink_vpn_net::ip::lookup_udp;
use std::time::Duration;

pub async fn lookup(stack: &VirtualNetstack, policy: &Policy, host: &str) -> Result<Answer> {
    if let Some(&ip) = policy.hosts.get(host) {
        return Ok(Answer {
            addresses: vec![ip],
            cnames: vec![],
            ttl: Duration::from_secs(30),
        });
    }
    lookup_udp(policy.servers_for(host), host, || stack.bind_udp()).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use pagalink_contracts::Fault;
    use pagalink_transport::dns::packet::{parse, question};
    use simple_dns::{CLASS, Name, Packet, PacketFlag, rdata::RData};
    use simple_dns::{
        ResourceRecord,
        rdata::{A, CNAME},
    };
    use std::net::{Ipv4Addr, SocketAddr};
    use tokio::time::timeout;
    use ts_netstack_smoltcp::{CreateSocket, HasChannel, netcore::NetstackControl, piped_pair};

    #[derive(Clone, Copy)]
    enum Response {
        Address(u8),
        UnexpectedPort,
        Oversize,
        Denied,
    }

    // A client and resolver communicate via actual IPv4 datagrams on a
    // private in-memory wire. All pairs deliberately share both endpoints.
    async fn exchange(mode: Response) -> Result<Answer> {
        let local = SocketAddr::from(([10, 0, 0, 9], 49152));
        let resolver = Ipv4Addr::new(10, 0, 0, 53);
        let (client, server) = piped_pair(ts_netstack_smoltcp::netcore::Config {
            mtu: 8192,
            udp_buffer_size: 64 * 1024,
            loopback: false,
            ..Default::default()
        });
        let (tx, rx) = (client.command_channel(), server.command_channel());
        let tasks = [client.spawn_tokio(), server.spawn_tokio()];
        tx.set_ips([local.ip()]).await.unwrap();
        rx.set_ips([resolver.into()]).await.unwrap();
        let dns = rx.udp_bind((resolver, 53).into()).await.unwrap();
        let policy = Policy {
            servers: if matches!(mode, Response::Denied) {
                vec![resolver, Ipv4Addr::new(10, 0, 0, 54)]
            } else {
                vec![resolver]
            },
            ..Default::default()
        };
        let name = "split.corp.test";
        let respond = async {
            let (src, bytes) = dns.recv_from_bytes().await.unwrap();
            assert_eq!(src, local);
            let request = Packet::parse(&bytes).unwrap();
            assert!(!request.has_flags(PacketFlag::RESPONSE));
            assert_eq!(request.questions.len(), 1);
            let actual = &request.questions[0];
            let expected = question(name).unwrap();
            assert_eq!(actual.qname, expected.qname);
            assert_eq!(actual.qtype, expected.qtype);
            assert_eq!(actual.qclass, expected.qclass);
            let mut reply = Packet::new_reply(request.id());
            reply.questions = request.questions;
            let octet = match mode {
                Response::Address(last) => last,
                _ => 11,
            };
            reply.answers.push(ResourceRecord::new(
                Name::new(name).unwrap(),
                CLASS::IN,
                25,
                RData::A(A {
                    address: if matches!(mode, Response::Denied) {
                        0x7f000001
                    } else {
                        0x0a000000 | u32::from(octet)
                    },
                }),
            ));
            let mut answer = reply.build_bytes_vec_compressed().unwrap();
            if matches!(mode, Response::Oversize) {
                answer.resize(4200, 0);
            }
            if matches!(mode, Response::UnexpectedPort) {
                let other = rx.udp_bind((resolver, 5353).into()).await.unwrap();
                other.send_to(src, &answer).await.unwrap();
            } else {
                dns.send_to(src, &answer).await.unwrap();
            }
        };
        let (result, ()) = timeout(Duration::from_secs(5), async {
            tokio::join!(
                lookup_udp(policy.servers_for(name), name, || tx.udp_bind(local)),
                respond
            )
        })
        .await
        .expect("isolated DNS query timeout");
        for task in tasks {
            task.abort();
            let _ = task.await;
        }
        result
    }

    #[tokio::test]
    async fn failure_tries_all_resolvers_on_this_virtual_link_only() {
        let (client, server) = piped_pair(ts_netstack_smoltcp::netcore::Config {
            loopback: false,
            ..Default::default()
        });
        let (tx, rx) = (client.command_channel(), server.command_channel());
        let tasks = [client.spawn_tokio(), server.spawn_tokio()];
        let local = Ipv4Addr::new(10, 1, 0, 9);
        tx.set_ips([local.into()]).await.unwrap();
        let ips = [53, 54, 55, 56].map(|i| Ipv4Addr::new(10, 1, 0, i));
        rx.set_ips(ips.map(Into::into)).await.unwrap();
        let mut resolvers = Vec::new();
        for ip in ips {
            resolvers.push(rx.udp_bind((ip, 53).into()).await.unwrap());
        }
        let policy = Policy {
            servers: ips.to_vec(),
            ..Default::default()
        };
        let port = std::cell::Cell::new(49000);
        let lookup = lookup_udp(policy.servers_for("db.test"), "db.test", || {
            port.set(port.get() + 1);
            tx.udp_bind((local, port.get()).into())
        });
        let respond = async {
            for (i, socket) in resolvers.into_iter().enumerate() {
                let (src, bytes) = socket.recv_from_bytes().await.unwrap();
                let request = Packet::parse(&bytes).unwrap();
                let mut reply = Packet::new_reply(request.id());
                reply.questions = request.questions;
                if i == 3 {
                    reply.answers.push(ResourceRecord::new(
                        Name::new("db.test").unwrap(),
                        CLASS::IN,
                        25,
                        RData::A(A {
                            address: 0x0a010007,
                        }),
                    ));
                }
                let mut data = reply.build_bytes_vec().unwrap();
                if i != 3 {
                    data[3] |= 2;
                } // SERVFAIL
                socket.send_to(src, &data).await.unwrap();
            }
        };
        let (answer, ()) = timeout(Duration::from_secs(3), async {
            tokio::join!(lookup, respond)
        })
        .await
        .unwrap();
        for task in tasks {
            task.abort();
        }
        assert_eq!(answer.unwrap().addresses, [Ipv4Addr::new(10, 1, 0, 7)]);
    }

    #[tokio::test]
    async fn t03_independent_virtual_resolvers_share_both_addresses() {
        let (a, b) = tokio::join!(
            exchange(Response::Address(11)),
            exchange(Response::Address(12))
        );
        for (answer, expected) in [(a, 11), (b, 12)] {
            let answer = answer.unwrap();
            assert_eq!(answer.addresses, [Ipv4Addr::new(10, 0, 0, expected)]);
            assert_eq!(answer.ttl, Duration::from_secs(25));
        }
    }

    #[tokio::test]
    async fn t03_rejects_unexpected_udp_source_and_oversize_reply() {
        for mode in [Response::UnexpectedPort, Response::Oversize] {
            let result = exchange(mode).await;
            assert!(matches!(result, Err(Fault::Dns)));
        }
        assert!(matches!(
            exchange(Response::Denied).await,
            Err(Fault::AccessDenied)
        ));
    }

    #[test]
    fn accepts_only_correlated_answers_and_retains_chain_for_policy() {
        let mut packet = Packet::new_reply(44);
        packet.questions.push(question("a.test").unwrap());
        packet.answers.push(ResourceRecord::new(
            Name::new("a.test").unwrap(),
            CLASS::IN,
            30,
            RData::CNAME(CNAME(Name::new("b.test").unwrap())),
        ));
        packet.answers.push(ResourceRecord::new(
            Name::new("b.test").unwrap(),
            CLASS::IN,
            10,
            RData::A(A {
                address: 0x0a000008,
            }),
        ));
        let bytes = packet.build_bytes_vec_compressed().unwrap();
        let answer = parse(&bytes, 44, "a.test").unwrap();
        assert_eq!(answer.cnames, ["b.test"]);
        assert_eq!(answer.addresses, [Ipv4Addr::new(10, 0, 0, 8)]);
        assert_eq!(answer.ttl, Duration::from_secs(10));
        assert!(parse(&bytes, 43, "a.test").is_err());
        assert!(parse(&bytes, 44, "x.test").is_err());
    }
    #[test]
    fn handles_multiple_records_and_rejects_ambiguous_cname() {
        let mut packet = Packet::new_reply(8);
        packet.questions.push(question("a.test").unwrap());
        for (address, ttl) in [(0x7f000001, 30), (0x0a000007, 20), (0x0a000008, 5)] {
            packet.answers.push(ResourceRecord::new(
                Name::new("a.test").unwrap(),
                CLASS::IN,
                ttl,
                RData::A(A { address }),
            ));
        }
        let answer = parse(&packet.build_bytes_vec().unwrap(), 8, "a.test").unwrap();
        assert_eq!(
            answer.addresses,
            [Ipv4Addr::new(10, 0, 0, 7), Ipv4Addr::new(10, 0, 0, 8)]
        );
        assert_eq!(answer.ttl, Duration::from_secs(5));
        packet.answers.push(ResourceRecord::new(
            Name::new("a.test").unwrap(),
            CLASS::IN,
            30,
            RData::CNAME(CNAME(Name::new("b.test").unwrap())),
        ));
        assert!(matches!(
            parse(&packet.build_bytes_vec().unwrap(), 8, "a.test"),
            Err(Fault::Dns)
        ));
    }
}
