use crate::{
    NAME, PIPE, PROBE,
    identity::{Package, wide},
};
use pagalink_tun_core::{
    MemoryProfile, PacketDevice, Power, ServiceAction, ServiceState, Status,
    dns::Policy,
    driver::{self, CLOSED, Outcome},
    service::Service,
};
use pagalink_tun_protocol::{self as wire, Reply, Request, VERSION};
use std::{
    io,
    num::NonZeroU32,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    time::Duration,
};
use tokio::{
    io::{ReadHalf, WriteHalf},
    net::windows::named_pipe::{ClientOptions, NamedPipeClient},
    sync::{Mutex, Notify, watch},
    time::timeout,
};
use windows_service::{
    service::ServiceAccess,
    service_manager::{ServiceManager, ServiceManagerAccess},
};
use windows_sys::Win32::{
    System::{
        Pipes::GetNamedPipeServerProcessId,
        Threading::{GetExitCodeProcess, WaitForSingleObject},
    },
    UI::Shell::*,
};

const REPAIR: &str = "虚拟网卡组件不可用，请在连接概览中更新组件";
const UNTRUSTED: &str = "无法验证虚拟网卡组件的发布来源，请重新解压官方 Windows 完整包";

fn sibling() -> io::Result<Package> {
    Package::open("PagaLink.exe")
}

fn connect(name: &str) -> io::Result<NamedPipeClient> {
    let pipe = ClientOptions::new().open(name)?;
    let mut pid = 0;
    // SAFETY: the pipe is live throughout the PID query.
    if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut pid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(io::Error::other)?;
    let service = manager
        .open_service(NAME, ServiceAccess::QUERY_STATUS)
        .map_err(io::Error::other)?;
    if pid == 0 || service.query_status().map_err(io::Error::other)?.process_id != Some(pid) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(pipe)
}

fn elevate(action: ServiceAction) -> io::Result<()> {
    let package = sibling()?;
    let helper = wide(&package.service);
    let verb = wide("runas");
    let arg = wide(match action {
        ServiceAction::Install => "install",
        ServiceAction::Remove => "remove",
        ServiceAction::Check => return Err(io::ErrorKind::InvalidInput.into()),
    });
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: verb.as_ptr(),
        lpFile: helper.as_ptr(),
        lpParameters: arg.as_ptr(),
        ..Default::default()
    };
    // SAFETY: all strings stay alive. The elevated helper accepts fixed verbs
    // only and receives no configuration or credentials from this process.
    unsafe {
        if ShellExecuteExW(&mut info) == 0 || info.hProcess.is_null() {
            return Err(io::Error::last_os_error());
        }
        let process = OwnedHandle::from_raw_handle(info.hProcess);
        let mut code = 1;
        if WaitForSingleObject(process.as_raw_handle(), 120_000) != 0
            || GetExitCodeProcess(process.as_raw_handle(), &mut code) == 0
            || code != 0
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    Ok(())
}

pub async fn manage_service(action: ServiceAction) -> (ServiceState, Option<&'static str>) {
    if action != ServiceAction::Check {
        let result = tokio::task::spawn_blocking(move || elevate(action)).await;
        if !matches!(result, Ok(Ok(()))) {
            let (state, message) = probe_service().await;
            if state == ServiceState::UntrustedPackage {
                return (state, message);
            }
            let cancelled = matches!(result, Ok(Err(e)) if e.raw_os_error() == Some(windows_sys::Win32::Foundation::ERROR_CANCELLED as i32));
            return (
                state,
                Some(if cancelled {
                    "已取消管理员授权"
                } else {
                    "组件操作未完成，请检查管理员授权、系统安全策略及 Wintun 下载和校验"
                }),
            );
        }
        if action == ServiceAction::Remove {
            return (ServiceState::Missing, None);
        }
    }
    probe_service().await
}

async fn probe_service() -> (ServiceState, Option<&'static str>) {
    let probe = async {
        let mut stream = connect(PROBE)?;
        wire::write(&mut stream, &Request::Probe(VERSION)).await?;
        wire::read::<Reply>(&mut stream).await
    };
    match timeout(Duration::from_secs(5), probe).await {
        Ok(Ok(Reply::Ready(VERSION))) => (ServiceState::Ready, None),
        result => {
            if !matches!(tokio::task::spawn_blocking(sibling).await, Ok(Ok(_))) {
                return (ServiceState::UntrustedPackage, Some(UNTRUSTED));
            }
            if matches!(result, Ok(Err(e)) if e.kind() == io::ErrorKind::NotFound) {
                (ServiceState::Missing, None)
            } else {
                (ServiceState::Update, Some(REPAIR))
            }
        }
    }
}

struct Device {
    reader: Mutex<ReadHalf<NamedPipeClient>>,
    writer: Mutex<WriteHalf<NamedPipeClient>>,
}
impl PacketDevice for Device {
    async fn read_batch(&self) -> io::Result<Vec<Vec<u8>>> {
        crate::read_batch(&mut *self.reader.lock().await).await
    }
    async fn write_batch(&self, packets: &[Vec<u8>]) -> io::Result<()> {
        crate::write_batch(&mut *self.writer.lock().await, packets).await
    }
}
pub async fn run(
    engine: pagalink_core::Engine,
    policy: watch::Receiver<Policy>,
    status: &watch::Sender<Status>,
    retry: &Notify,
    power: watch::Receiver<Power>,
) -> Outcome<()> {
    let open = async {
        let mut stream = connect(PIPE).map_err(|_| REPAIR)?;
        wire::write(&mut stream, &Request::Start(VERSION))
            .await
            .map_err(|_| CLOSED)?;
        let Reply::Started { index, channel } =
            wire::read(&mut stream).await.map_err(|_| REPAIR)?
        else {
            return Err(REPAIR);
        };
        let pipe = connect(&crate::data_pipe(channel)).map_err(|_| REPAIR)?;
        let (reader, writer) = tokio::io::split(pipe);
        Ok((
            Service::new(stream, NonZeroU32::new(index).ok_or(CLOSED)?),
            Device {
                reader: Mutex::new(reader),
                writer: Mutex::new(writer),
            },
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
