//! Wintun 0.14.1 public ABI only. Keep all adapter, packet and session
//! pointers on one worker thread. No vendor structs or private ring layout.
use crate::identity::{signed, wide};
use libloading::os::windows::Library;
use pagalink_tun_protocol::{MTU, digest};
use std::{
    ffi::c_void,
    io,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::JoinHandle,
};
use tokio::sync::{mpsc, oneshot};
use windows_sys::{
    Win32::{
        Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_MORE_ITEMS, HANDLE},
        NetworkManagement::{IpHelper::ConvertInterfaceLuidToIndex, Ndis::NET_LUID_LH},
        System::{LibraryLoader::LOAD_LIBRARY_SEARCH_SYSTEM32, Threading::WaitForSingleObject},
    },
    core::GUID,
};

#[cfg(target_arch = "x86_64")]
const HASH: &str = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce";
#[cfg(target_arch = "aarch64")]
const HASH: &str = "f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80";
const ADAPTER: GUID = GUID::from_u128(0x50414741_4c4e_4b56_84d2_6e340bf6eeb1);
type Handle = *mut c_void;
type Create = unsafe extern "system" fn(*const u16, *const u16, *const GUID) -> Handle;
type Luid = unsafe extern "system" fn(Handle, *mut NET_LUID_LH);
type Start = unsafe extern "system" fn(Handle, u32) -> Handle;
type Close = unsafe extern "system" fn(Handle);
type Event = unsafe extern "system" fn(Handle) -> HANDLE;
type Receive = unsafe extern "system" fn(Handle, *mut u32) -> *mut u8;
type Release = unsafe extern "system" fn(Handle, *const u8);
type Allocate = unsafe extern "system" fn(Handle, u32) -> *mut u8;

struct Ring {
    _library: Library,
    adapter: Handle,
    session: Handle,
    event: HANDLE,
    index: u32,
    close: Close,
    end: Close,
    receive: Receive,
    release: Release,
    allocate: Allocate,
    send: Release,
}
impl Drop for Ring {
    fn drop(&mut self) {
        // SAFETY: no other thread owns these handles. End precedes adapter
        // close, and the library is unloaded only after both calls.
        unsafe {
            if !self.session.is_null() {
                (self.end)(self.session);
            }
            if !self.adapter.is_null() {
                (self.close)(self.adapter);
            }
        }
    }
}
impl Ring {
    fn open(dir: &Path) -> io::Result<Self> {
        let dll = dir.join("wintun.dll");
        if digest(&dll)? != HASH {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        signed(&dll)?;
        // SAFETY: the protected absolute path, exact architecture-specific
        // digest and Authenticode were verified. Resolve only published APIs.
        unsafe {
            let library = Library::load_with_flags(&dll, LOAD_LIBRARY_SEARCH_SYSTEM32)
                .map_err(io::Error::other)?;
            macro_rules! api {
                ($name:literal,$ty:ty) => {
                    *library
                        .get::<$ty>(concat!("Wintun", $name, "\0").as_bytes())
                        .map_err(io::Error::other)?
                };
            }
            let create = api!("CreateAdapter", Create);
            let start = api!("StartSession", Start);
            let event = api!("GetReadWaitEvent", Event);
            let get_luid = api!("GetAdapterLUID", Luid);
            let mut ring = Self {
                close: api!("CloseAdapter", Close),
                end: api!("EndSession", Close),
                receive: api!("ReceivePacket", Receive),
                release: api!("ReleaseReceivePacket", Release),
                allocate: api!("AllocateSendPacket", Allocate),
                send: api!("SendPacket", Release),
                _library: library,
                adapter: std::ptr::null_mut(),
                session: std::ptr::null_mut(),
                index: 0,
                event: std::ptr::null_mut(),
            };
            let name = wide("PagaLink");
            ring.adapter = create(name.as_ptr(), name.as_ptr(), &ADAPTER);
            if ring.adapter.is_null() {
                return Err(io::Error::last_os_error());
            }
            let mut luid = NET_LUID_LH::default();
            get_luid(ring.adapter, &mut luid);
            let code = ConvertInterfaceLuidToIndex(&luid, &mut ring.index);
            if code != 0 {
                return Err(io::Error::from_raw_os_error(code as i32));
            }
            ring.session = start(ring.adapter, 4 * 1024 * 1024);
            if ring.session.is_null() {
                return Err(io::Error::last_os_error());
            }
            ring.event = event(ring.session);
            if ring.event.is_null() {
                return Err(io::Error::last_os_error());
            }
            Ok(ring)
        }
    }
    fn incoming(&self) -> io::Result<Vec<Vec<u8>>> {
        let mut batch = Vec::new();
        for _ in 0..32 {
            let mut len = 0;
            // SAFETY: pointer is held until ReleaseReceivePacket, never sent
            // across the thread boundary. Discard malformed and oversized IP.
            unsafe {
                let data = (self.receive)(self.session, &mut len);
                if data.is_null() {
                    let e = io::Error::last_os_error();
                    if e.raw_os_error() == Some(ERROR_NO_MORE_ITEMS as i32) {
                        break;
                    }
                    return Err(e);
                }
                if (20..=MTU).contains(&(len as usize)) && matches!(*data >> 4, 4 | 6) {
                    batch.push(std::slice::from_raw_parts(data, len as usize).to_vec());
                }
                (self.release)(self.session, data);
            }
        }
        Ok(batch)
    }
    fn outgoing(&self, batch: Vec<Vec<u8>>) -> io::Result<()> {
        for packet in batch {
            if !(20..=MTU).contains(&packet.len()) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            // SAFETY: allocate exactly the validated length and publish once.
            unsafe {
                let target = (self.allocate)(self.session, packet.len() as u32);
                if target.is_null() {
                    let e = io::Error::last_os_error();
                    if e.raw_os_error() == Some(ERROR_BUFFER_OVERFLOW as i32) {
                        continue;
                    }
                    return Err(e);
                }
                std::ptr::copy_nonoverlapping(packet.as_ptr(), target, packet.len());
                (self.send)(self.session, target);
            }
        }
        Ok(())
    }
}

pub struct Adapter {
    pub index: u32,
    stopped: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}
pub struct Packets {
    pub rx: mpsc::Receiver<Vec<Vec<u8>>>,
    pub tx: mpsc::Sender<Vec<Vec<u8>>>,
}
impl Adapter {
    pub async fn start(dir: &Path) -> io::Result<(Self, Packets)> {
        let dir = dir.to_owned();
        let (incoming, rx) = mpsc::channel(32);
        let (tx, mut outgoing) = mpsc::channel(32);
        let (ready, started) = oneshot::channel();
        let stopped = Arc::new(AtomicBool::new(false));
        let cancelled = stopped.clone();
        let thread = std::thread::spawn(move || {
            let ring = match Ring::open(&dir) {
                Ok(r) => r,
                Err(e) => {
                    let _ = ready.send(Err(e));
                    return;
                }
            };
            if ready.send(Ok(ring.index)).is_err() {
                return;
            }
            while !cancelled.load(Ordering::Acquire)
                && !incoming.is_closed()
                && !outgoing.is_closed()
            {
                let Ok(batch) = ring.incoming() else { break };
                let idle = batch.is_empty();
                if !idle {
                    // A slow UI process cannot prevent service shutdown.
                    if let Err(mpsc::error::TrySendError::Closed(_)) = incoming.try_send(batch) {
                        break;
                    }
                }
                if let Ok(batch) = outgoing.try_recv() {
                    if ring.outgoing(batch).is_err() {
                        break;
                    }
                } else if idle {
                    // SAFETY: session still owns this event on this same thread.
                    if unsafe { WaitForSingleObject(ring.event, 2) } == u32::MAX {
                        break;
                    }
                }
            }
        });
        let index = started.await.map_err(io::Error::other)??;
        Ok((
            Self {
                index,
                stopped,
                thread: Some(thread),
            },
            Packets { rx, tx },
        ))
    }
}
impl Drop for Adapter {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
