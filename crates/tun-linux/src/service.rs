use crate::{
    SOCKET,
    install::{self, Client},
    netlink::{self, Interface},
    resolved::Resolver,
};
use nix::{
    sys::socket::{ControlMessage, MsgFlags, sendmsg},
    unistd::Uid,
};
use pagalink_tun_protocol::{
    self as wire, Plan, Reply, VERSION,
    release::{Hello, Pair},
};
use std::{
    fs,
    io::{self, ErrorKind, IoSlice},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{FileTypeExt, MetadataExt, PermissionsExt},
            net::UnixDatagram,
        },
    },
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::Interest,
    net::{UnixListener, UnixStream},
    process::Command,
    sync::Mutex,
    task::JoinSet,
    time::timeout,
};

const WAIT: Duration = Duration::from_secs(6);
fn start_time(pid: i32) -> io::Result<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    // field 22, after the (possibly space-containing) process name.
    stat.rsplit_once(") ")
        .and_then(|(_, s)| s.split_ascii_whitespace().nth(19))
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| ErrorKind::InvalidData.into())
}
struct Peer {
    pid: i32,
    start: u64,
    exe: PathBuf,
    image: fs::File,
}
impl Peer {
    fn verify(&self, client: &Client) -> io::Result<()> {
        let image = self.image.metadata()?;
        let running = self.exe.metadata()?;
        if start_time(self.pid)? != self.start
            || fs::read_link(&self.exe)? != client.path
            || self.exe.symlink_metadata()?.uid() != client.uid
            || (image.dev(), image.ino()) != (running.dev(), running.ino())
        {
            return Err(ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }
}
async fn authorize(stream: &mut UnixStream, client: &Client) -> io::Result<(Peer, bool)> {
    let creds = stream.peer_cred()?;
    let denied = ErrorKind::PermissionDenied;
    let pid = creds.pid().filter(|p| *p > 0).ok_or(denied)?;
    if creds.uid() != client.uid || client.uid == 0 {
        return Err(denied.into());
    }
    let start = start_time(pid)?;
    let exe = PathBuf::from(format!("/proc/{pid}/exe"));
    let image = fs::File::open(&exe)?;
    let peer = Peer {
        pid,
        start,
        exe,
        image,
    };
    peer.verify(client)?;
    // No --allow-user-interaction. Connecting or probing never prompts.
    let subject = format!("{pid},{start},{}", client.uid);
    let status = timeout(
        WAIT,
        Command::new("/usr/bin/pkcheck")
            .env_clear()
            .args([
                "--action-id",
                "app.pagalink.network.control",
                "--process",
                &subject,
            ])
            .kill_on_drop(true)
            .status(),
    )
    .await??;
    if !status.success() {
        return Err(denied.into());
    }
    let hello = timeout(WAIT, Hello::receive(stream)).await??;
    let image = peer.image.try_clone()?;
    let hash = tokio::task::spawn_blocking(move || wire::digest_file(image)).await??;
    if hash != client.hash {
        // Measure the running service, never a replacement in the portable directory.
        let floor = client.tag.clone().ok_or(denied)?;
        tokio::task::spawn_blocking(move || {
            Pair {
                client: hash,
                service: wire::digest(Path::new("/proc/self/exe"))?,
            }
            .verify_upgrade(&floor, hello.proof.as_deref())
        })
        .await??;
    }
    peer.verify(client)?;
    Ok((peer, hello.start))
}
async fn send_fd(stream: &UnixStream, dev: &Interface) -> io::Result<()> {
    stream
        .async_io(Interest::WRITABLE, || {
            let rights = [dev.file.as_raw_fd()];
            let count = sendmsg::<()>(
                stream.as_raw_fd(),
                &[IoSlice::new(b"T")],
                &[ControlMessage::ScmRights(&rights)],
                MsgFlags::MSG_NOSIGNAL | MsgFlags::MSG_DONTWAIT,
                None,
            )?;
            if count != 1 {
                return Err(ErrorKind::WriteZero.into());
            }
            Ok(())
        })
        .await
}

struct Network {
    // Rust drops fields in declaration order. RevertLink needs a live TUN.
    resolver: Resolver,
    device: Interface,
    plan: Option<Plan>,
}
impl wire::Network for Network {
    fn refresh_sources(&mut self) -> Reply {
        if self.device.guard_sources().is_ok() && self.device.check().is_ok() {
            Reply::Applied
        } else {
            Reply::NetworkChanged
        }
    }
    fn check(&mut self) -> Reply {
        let Some(p) = &self.plan else {
            return Reply::Invalid;
        };
        if !self.device.link(p) {
            return Reply::NetworkChanged;
        }
        if self.device.check().is_err() {
            return Reply::RouteConflict;
        }
        if self.resolver.check(&p.domains).is_err() {
            return Reply::UnsupportedDns;
        }
        Reply::Applied
    }
    fn install(&mut self, p: Plan) -> Reply {
        if !self.device.link(&p) {
            return Reply::NetworkChanged;
        }
        if self.device.apply(&p).is_err() {
            return Reply::RouteConflict;
        }
        if self.resolver.apply(self.device.index, &p.domains).is_err() {
            return Reply::UnsupportedDns;
        }
        self.plan = Some(p);
        self.check()
    }
}
async fn session(mut stream: UnixStream, client: &Client, owner: &Mutex<()>) -> io::Result<()> {
    let (peer, start) = authorize(&mut stream, client).await?;
    let Ok(resolver) = tokio::task::spawn_blocking(Resolver::new).await? else {
        return wire::write(&mut stream, &Reply::UnsupportedDns).await;
    };
    if !start {
        return wire::write(&mut stream, &Reply::Ready(VERSION)).await;
    }
    let Ok(_owner) = owner.try_lock() else {
        return wire::write(&mut stream, &Reply::RouteConflict).await;
    };
    peer.verify(client)?;
    let device = match Interface::start() {
        Ok(dev) => dev,
        Err(e) => {
            let reply = if e.kind() == ErrorKind::NetworkUnreachable {
                Reply::NetworkChanged
            } else {
                Reply::RouteConflict
            };
            return wire::write(&mut stream, &reply).await;
        }
    };
    wire::write(
        &mut stream,
        &Reply::Started {
            index: device.index,
            channel: 0,
        },
    )
    .await?;
    timeout(WAIT, send_fd(&stream, &device)).await??;
    let mut network = Network {
        resolver,
        device,
        plan: None,
    };
    let mut lease = wire::Lease::default();
    loop {
        let req = timeout(wire::LEASE, wire::read(&mut stream)).await??;
        peer.verify(client)?;
        let reply = match lease.handle(&mut network, req) {
            Ok(reply) => reply,
            Err(reply) => {
                drop(network);
                return wire::write(&mut stream, &reply).await;
            }
        };
        timeout(WAIT, wire::write(&mut stream, &reply)).await??;
    }
}

async fn serve() -> io::Result<()> {
    let client = Arc::new(install::client()?);
    let owner = Arc::new(Mutex::new(()));
    let dir = Path::new(SOCKET).parent().unwrap().symlink_metadata()?;
    if dir.uid() != 0 || !dir.is_dir() || dir.mode() & 0o022 != 0 {
        return Err(ErrorKind::PermissionDenied.into());
    }
    if let Ok(existing) = fs::symlink_metadata(SOCKET) {
        if !existing.file_type().is_socket()
            || existing.uid() != client.uid
            || UnixStream::connect(SOCKET).await.is_ok()
        {
            return Err(ErrorKind::AddrInUse.into());
        }
        fs::remove_file(SOCKET)?;
    }
    let listener = UnixListener::bind(SOCKET)?;
    fs::set_permissions(SOCKET, fs::Permissions::from_mode(0o600))?;
    std::os::unix::fs::chown(SOCKET, Some(client.uid), None)?;
    netlink::recover()?;
    let mut stop = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let socket = std::env::var_os("NOTIFY_SOCKET").ok_or(ErrorKind::InvalidInput)?;
    let notify = UnixDatagram::unbound()?;
    use std::os::{
        linux::net::SocketAddrExt,
        unix::{ffi::OsStrExt, net::SocketAddr},
    };
    if let Some(name) = socket.as_bytes().strip_prefix(b"@") {
        notify.send_to_addr(b"READY=1", &SocketAddr::from_abstract_name(name)?)?;
    } else {
        notify.send_to(b"READY=1", socket)?;
    }
    // Permit authenticated read-only probes while a single user owns the TUN.
    let mut tasks = JoinSet::new();
    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);
    let result = loop {
        tokio::select! {
            biased;
            _=stop.recv()=>break Ok(()),
            _=&mut ctrl_c=>break Ok(()),
            _=tasks.join_next(), if !tasks.is_empty()=>(),
            accepted=listener.accept(), if tasks.len() < 4=>{
                let (stream,_) = match accepted {
                    Ok(pair)=>pair,
                    Err(error)=>break Err(error),
                };
                let (client,owner)=(client.clone(),owner.clone());
                tasks.spawn(async move { session(stream,&client,&owner).await });
            }
        }
    };
    tasks.shutdown().await;
    let _ = fs::remove_file(SOCKET);
    result.and(netlink::recover())
}
pub fn service_main() -> io::Result<()> {
    if std::env::args_os().skip(1).eq(["--verify-release"]) {
        return crate::package::Package::verify(Uid::current().as_raw(), true).map(drop);
    }
    if !Uid::effective().is_root() {
        return Err(ErrorKind::PermissionDenied.into());
    }
    let mut args = std::env::args_os().skip(1);
    match (args.next().as_deref().and_then(|a| a.to_str()), args.next()) {
        (Some("install"), None) => install::manage(true),
        (Some("remove"), None) => install::manage(false),
        (Some("serve"), None) => tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?
            .block_on(serve()),
        _ => Err(ErrorKind::InvalidInput.into()),
    }
}
