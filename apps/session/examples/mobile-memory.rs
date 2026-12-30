//! Measure the packet pump and two embedded sessions in a fresh process.
//! No real TUN, system DNS or external sockets. Keep all 96 flows alive
//! together, verify both markers and echo payloads before shutting down.
use etherparse::{PacketBuilder, SlicedPacket, TransportSlice};
use pagalink_contracts::{Phase, Profile, Secret, Settings};
use pagalink_core::{Engine, InProcessLauncher};
use pagalink_tun_core::{
    BATCH, MemoryProfile, PacketDevice,
    dns::{Names, Policy},
    forward,
};
use std::{io, sync::Arc, time::Duration};
use tokio::sync::{Mutex, mpsc, watch};

struct Device {
    rx: Mutex<mpsc::Receiver<Vec<u8>>>,
    tx: mpsc::Sender<Vec<u8>>,
}
impl PacketDevice for Device {
    async fn read_batch(&self) -> io::Result<Vec<Vec<u8>>> {
        let mut input = Vec::new();
        if self.rx.lock().await.recv_many(&mut input, BATCH).await == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Ok(input)
    }
    async fn write_batch(&self, packets: &[Vec<u8>]) -> io::Result<()> {
        for packet in packets {
            self.tx
                .send(packet.clone())
                .await
                .map_err(io::Error::other)?;
        }
        Ok(())
    }
}

const FLOWS: usize = MemoryProfile::MobileLowMem.limits().max_tcp_flows;
const PORT: u16 = 32000;
const DATA: &[u8] = &[0x6b; 1024];
const BLOCKS: usize = 64;

fn segment(i: usize, seq: u32, ack: Option<u32>, data: &[u8]) -> Vec<u8> {
    let packet = PacketBuilder::ipv4([198, 19, 0, 1], [10, 0, 0, 11 + (i % 2) as u8], 64).tcp(
        PORT + i as u16,
        443,
        seq,
        65535,
    );
    let mut result = Vec::new();
    match ack {
        Some(number) => packet.ack(number),
        None => packet.syn(),
    }
    .write(&mut result, data)
    .unwrap();
    result
}

async fn clients(tx: mpsc::Sender<Vec<u8>>, mut rx: mpsc::Receiver<Vec<u8>>) {
    let mut bytes = [0usize; FLOWS];
    let mut expected = [0u32; FLOWS];
    let mut sent = [0usize; FLOWS];
    for i in 0..FLOWS {
        tx.send(segment(i, 100, None, &[])).await.unwrap();
    }
    // Retransmissions and one excess socket must not create extra relays.
    for i in [0, FLOWS] {
        tx.send(segment(i, 100, None, &[])).await.unwrap();
    }
    let mut complete = 0;
    while complete < FLOWS {
        let packet = rx.recv().await.unwrap();
        let Some(TransportSlice::Tcp(tcp)) = SlicedPacket::from_ip(&packet).unwrap().transport
        else {
            continue;
        };
        let i = usize::from(tcp.destination_port() - PORT);
        assert!(i < FLOWS, "TCP limit exceeded");
        assert!(!tcp.rst() && !tcp.fin(), "flow {i} closed early");
        if tcp.syn() && sent[i] == 0 {
            expected[i] = tcp.sequence_number().wrapping_add(1);
            tx.send(segment(i, 101, Some(expected[i]), DATA))
                .await
                .unwrap();
            sent[i] = 1;
        } else if !tcp.payload().is_empty() && tcp.sequence_number() == expected[i] {
            let greeting = if i % 2 == 0 {
                b"A 10.0.0.11:443\n"
            } else {
                b"B 10.0.0.12:443\n"
            };
            let reference = greeting
                .iter()
                .chain(DATA.iter().cycle().take(DATA.len() * BLOCKS))
                .skip(bytes[i])
                .take(tcp.payload().len());
            assert!(reference.eq(tcp.payload()), "wrong VPN response on {i}");
            bytes[i] += tcp.payload().len();
            expected[i] = expected[i].wrapping_add(tcp.payload().len() as u32);
            let seq = 101 + (sent[i] * DATA.len()) as u32;
            let next = if sent[i] < BLOCKS && bytes[i] == greeting.len() + sent[i] * DATA.len() {
                sent[i] += 1;
                DATA
            } else {
                &[]
            };
            tx.send(segment(i, seq, Some(expected[i]), next))
                .await
                .unwrap();
            if bytes[i] == greeting.len() + DATA.len() * BLOCKS {
                complete += 1;
            }
        }
    }
    println!(
        "MobileLowMem verified {FLOWS} concurrent TCP echoes of {BLOCKS} KiB across 2 embedded VPNs"
    );
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let settings = Settings {
        profiles: vec![Profile::demo(false), Profile::demo(true)],
        tunnel_enabled: true,
        ..Default::default()
    };
    let engine =
        Engine::with_launcher(&settings, InProcessLauncher(pagalink_session::embedded)).unwrap();
    for profile in &settings.profiles {
        engine.connect(profile.id, Secret::new("")).unwrap();
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        while !settings
            .profiles
            .iter()
            .all(|p| engine.status(p.id).unwrap().phase == Phase::Ready)
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let (input, rx) = mpsc::channel(128);
    let (tx, output) = mpsc::channel(128);
    let device = Device {
        rx: Mutex::new(rx),
        tx,
    };
    let (_rules, policy) = watch::channel(Policy::new(
        &settings,
        &engine.statuses(),
        &engine.local_networks(),
    ));
    let (_links, link) = watch::channel(Arc::default());
    let (reports, _health) = mpsc::channel(8);
    let names = Arc::new(Names::new(MemoryProfile::MobileLowMem));
    tokio::select! {
        result = forward::run(device,engine.clone(),policy,link,reports,names) => panic!("pump exited {result:?}"),
        result = tokio::time::timeout(Duration::from_secs(30), clients(input,output)) => result.expect("echo timeout"),
    }
    engine.shutdown().await;
}
