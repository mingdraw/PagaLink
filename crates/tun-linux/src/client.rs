use crate::{EXE, INTERFACE, SOCKET};
use nix::{
    fcntl::{FcntlArg, OFlag, fcntl},
    sys::socket::{ControlMessageOwned, MsgFlags, recvmsg},
};
use pagalink_tun_core::{
    MemoryProfile, Power, ServiceAction, ServiceState, Status,
    dns::Policy,
    driver::{self, CLOSED, Outcome},
    service::Service,
};
use pagalink_tun_fd::Device;
use pagalink_tun_protocol::{self as wire, Reply, Request, VERSION};
use std::{
    io::{self, IoSliceMut},
    num::NonZeroU32,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    time::Duration,
};
use tokio::{
    io::Interest,
    net::UnixStream,
    process::Command,
    sync::{Notify, watch},
    time::timeout,
};

const REPAIR: &str = "虚拟网卡组件不可用，请检查 systemd 和 polkit 或手动更新组件";
const DNS: &str = "未能使用 systemd-resolved 分域 DNS，已停止接管。可在设置中启用本机 SOCKS5";

async fn connect() -> io::Result<UnixStream> {
    let stream = UnixStream::connect(SOCKET).await?;
    if stream.peer_cred()?.uid() != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(stream)
}

async fn manage(action: ServiceAction) -> io::Result<()> {
    let arg = match action {
        ServiceAction::Install => "install",
        ServiceAction::Remove => "remove",
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    let exe = std::env::current_exe()?.with_file_name(EXE);
    if !exe.symlink_metadata()?.is_file() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let status = Command::new("/usr/bin/pkexec")
        .arg(exe)
        .arg(arg)
        .kill_on_drop(true)
        .status()
        .await?;
    if status.success() {
        Ok(())
    } else {
        Err(io::ErrorKind::PermissionDenied.into())
    }
}

pub async fn manage_service(action: ServiceAction) -> (ServiceState, Option<&'static str>) {
    if action != ServiceAction::Check {
        if !matches!(
            timeout(Duration::from_secs(120), manage(action)).await,
            Ok(Ok(()))
        ) {
            return (
                ServiceState::Update,
                Some("组件操作失败，请核对管理员授权、systemd、polkit 和应用目录权限"),
            );
        }
        if action == ServiceAction::Remove {
            return (ServiceState::Missing, None);
        }
    }
    let probe = async {
        let mut stream = connect().await?;
        wire::write(&mut stream, &Request::Probe(VERSION)).await?;
        wire::read::<Reply>(&mut stream).await
    };
    match timeout(Duration::from_secs(6), probe).await {
        Ok(Ok(Reply::Ready(VERSION))) => (ServiceState::Ready, None),
        Ok(Ok(Reply::UnsupportedDns)) => (ServiceState::UnsupportedDns, Some(DNS)),
        Ok(Err(e)) if e.kind() == io::ErrorKind::NotFound => (ServiceState::Missing, None),
        _ => (ServiceState::Update, Some(REPAIR)),
    }
}

fn receive(stream: &UnixStream) -> io::Result<OwnedFd> {
    let mut tag = [0];
    let mut iov = [IoSliceMut::new(&mut tag)];
    let mut cmsg = nix::cmsg_space!([i32; 4]);
    let msg = recvmsg::<()>(
        stream.as_raw_fd(),
        &mut iov,
        Some(&mut cmsg),
        MsgFlags::MSG_DONTWAIT | MsgFlags::MSG_CMSG_CLOEXEC,
    )?;
    let mut fds = Vec::new();
    for item in msg.cmsgs()? {
        if let ControlMessageOwned::ScmRights(raw) = item {
            for fd in raw {
                // SAFETY: SCM_RIGHTS transferred an independently owned fd
                // to this process. Close every fd, even on validation failure.
                fds.push(unsafe { OwnedFd::from_raw_fd(fd) });
            }
        }
    }
    if msg.bytes != 1 || tag != *b"T" || fds.len() != 1 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let fd = fds.remove(0);
    if fcntl(&fd, FcntlArg::F_GETFL)? & OFlag::O_NONBLOCK.bits() == 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(fd)
}

pub async fn run(
    engine: pagalink_core::Engine,
    policy: watch::Receiver<Policy>,
    status: &watch::Sender<Status>,
    retry: &Notify,
    power: watch::Receiver<Power>,
) -> Outcome<()> {
    let open = async {
        let mut stream = connect().await.map_err(|_| REPAIR)?;
        wire::write(&mut stream, &Request::Start(VERSION))
            .await
            .map_err(|_| CLOSED)?;
        let index = match wire::read(&mut stream).await.map_err(|_| CLOSED)? {
            Reply::Started { index, channel: 0 } => NonZeroU32::new(index).ok_or(CLOSED)?,
            Reply::UnsupportedDns => return Err(DNS),
            Reply::NetworkChanged => return Err(driver::NO_EXIT),
            Reply::RouteConflict => return Err(driver::ROUTES),
            _ => return Err(REPAIR),
        };
        let fd = stream
            .async_io(Interest::READABLE, || receive(&stream))
            .await
            .map_err(|_| CLOSED)?;
        if nix::net::if_::if_nametoindex(INTERFACE).ok() != Some(index.get()) {
            return Err(CLOSED);
        }
        Ok((
            Service::new(stream, index),
            Device::new(fd).map_err(|_| CLOSED)?,
        ))
    };
    let (control, device) = tokio::select! {
        _=status.closed()=>return Ok(()),
        result=timeout(Duration::from_secs(15),open)=>result.map_err(|_|REPAIR)??,
    };
    driver::run(
        control,
        device,
        driver::Session {
            engine,
            policy,
            status,
            retry,
            power,
            memory: MemoryProfile::Desktop,
        },
    )
    .await
}

#[test]
fn descriptor_is_transferred_once_with_close_on_exec() {
    use nix::{
        fcntl::FdFlag,
        sys::socket::{ControlMessage, sendmsg},
    };
    use std::io::IoSlice;
    let rt = tokio::runtime::Runtime::new().unwrap();
    let _guard = rt.enter();
    let (a, b) = UnixStream::pair().unwrap();
    let (read, _write) = nix::unistd::pipe2(OFlag::O_NONBLOCK).unwrap();
    let fds = [read.as_raw_fd()];
    sendmsg::<()>(
        a.as_raw_fd(),
        &[IoSlice::new(b"T")],
        &[ControlMessage::ScmRights(&fds)],
        MsgFlags::empty(),
        None,
    )
    .unwrap();
    let received = receive(&b).unwrap();
    assert_ne!(read.as_raw_fd(), received.as_raw_fd());
    assert_ne!(
        fcntl(&received, FcntlArg::F_GETFD).unwrap() & FdFlag::FD_CLOEXEC.bits(),
        0
    );
}
