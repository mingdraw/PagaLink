//! The only unsafe boundary. Rust owns all buffers, Go owns each net.Conn.
//! Handles are monotonically allocated integers, never foreign pointers.
use crate::engine::{ClashCore, CorePublication, Outcome, PolicyInput};
use pagalink_contracts::wire::{ClashAction, ClashOverride};
use pagalink_contracts::{
    Fault, Result, Target, Transport,
    wire::{
        CHUNK, ClashCache, ClashCatalog, ClashChoice, ClashDefaults, ClashMode, ClashState,
        ClashTrace, MAX_DATAGRAM,
    },
};
use pagalink_transport::{Tcp, Udp};
use serde::Deserialize;
use std::{
    ffi::{CString, c_char, c_int, c_void},
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::oneshot,
    task::spawn_blocking,
};
use zeroize::Zeroizing;

unsafe extern "C" {
    // Go c-archive places this constructor in GNU .ctors. MSVC's CRT
    // only runs .CRT$XCU entries, so start it explicitly before first use.
    #[cfg(all(windows, target_env = "msvc"))]
    #[cfg_attr(target_arch = "x86_64", link_name = "_rt0_amd64_windows_lib")]
    #[cfg_attr(target_arch = "aarch64", link_name = "_rt0_arm64_windows_lib")]
    fn go_runtime_init();
    fn PLApply(
        data: *const u8,
        size: c_int,
        replay: c_int,
        save: extern "C" fn(*mut c_void, *const u8, c_int) -> c_int,
        destination: *mut c_void,
        preview: c_int,
        legacy_capture: c_int,
        choices: *const c_char,
        home: *const c_char,
        out: *mut u8,
        cap: c_int,
    ) -> c_int;
    fn PLChoose(group: c_int, member: c_int) -> c_int;
    fn PLDial(
        target: *const c_char,
        group: *const c_char,
        udp: c_int,
        report: *mut *mut c_char,
    ) -> i64;
    fn PLFreeReport(text: *mut c_char);
    fn PLSubmit(
        id: i64,
        buf: *mut u8,
        size: c_int,
        read: c_int,
        op: *mut c_void,
        done: extern "C" fn(*mut c_void, c_int),
    );
    fn PLClose(id: i64);
    fn PLStop();
}

mod network {
    use super::*;
    use crate::engine::{Physical, UnderlayDialer};
    use std::{
        ffi::CStr,
        net::{IpAddr, SocketAddr},
        sync::Once,
    };
    unsafe extern "C" {
        fn PLNetwork(
            bind: extern "C" fn(usize, *const c_char, c_int) -> c_int,
            lookup: extern "C" fn(*const c_char, *mut u8, c_int) -> c_int,
        );
    }

    extern "C" fn bind(fd: usize, address: *const c_char, v6: c_int) -> c_int {
        // SAFETY: Go passes a fresh C string and borrows the live descriptor
        // inside syscall.RawConn.Control. Never close or retain either one.
        let addr = unsafe { CStr::from_ptr(address) }
            .to_str()
            .ok()
            .and_then(|s| s.parse::<SocketAddr>().ok())
            .unwrap_or_else(|| {
                if v6 != 0 {
                    (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
                } else {
                    ([0, 0, 0, 0], 0).into()
                }
            });
        #[cfg(unix)]
        let borrowed = unsafe { std::os::fd::BorrowedFd::borrow_raw(fd as _) };
        #[cfg(windows)]
        let borrowed = unsafe { std::os::windows::io::BorrowedSocket::borrow_raw(fd as _) };
        let socket = socket2::SockRef::from(&borrowed);
        if Physical.bind(&socket, addr).is_ok() {
            0
        } else {
            -1
        }
    }

    extern "C" fn lookup(host: *const c_char, out: *mut u8, cap: c_int) -> c_int {
        // SAFETY: The C string and cap four-byte slots exist only for the call.
        let Ok(host) = unsafe { CStr::from_ptr(host) }.to_str() else {
            return -1;
        };
        if !(1..=32).contains(&cap) {
            return -1;
        }
        let Ok(addrs) = Physical.lookup(host) else {
            return -1;
        };
        let buf = unsafe { std::slice::from_raw_parts_mut(out, cap as usize * 4) };
        let mut n = 0;
        for a in addrs {
            if let IpAddr::V4(ip) = a.ip() {
                buf[n * 4..n * 4 + 4].copy_from_slice(&ip.octets());
                n += 1;
                if n == cap as usize {
                    break;
                }
            }
        }
        n as c_int
    }

    pub fn setup() {
        static ONCE: Once = Once::new();
        // SAFETY: callbacks are static functions and valid for the process lifetime.
        ONCE.call_once(|| unsafe { PLNetwork(bind, lookup) });
    }
}

#[derive(Deserialize)]
pub struct Publication {
    pub state: ClashState,
    catalog: Option<ClashCatalog>,
    pub capture: Option<Vec<String>>,
    pub changed: bool,
    base_mode: Option<ClashMode>,
    base_selected: Option<Vec<u16>>,
    #[serde(skip)]
    pub cache: Option<ClashCache>,
}

pub(crate) struct GoCore;

#[async_trait::async_trait]
impl ClashCore for GoCore {
    async fn load(
        &self,
        input: PolicyInput,
        home: Arc<tempfile::TempDir>,
        preview: bool,
        defaults: Option<ClashDefaults>,
        legacy_capture: bool,
    ) -> Result<CorePublication> {
        let p = load(input, home, preview, defaults, legacy_capture).await?;
        Ok(CorePublication {
            state: p.state,
            cache: p.cache,
            changed: p.changed,
            legacy_capture: p.capture.unwrap_or_default(),
        })
    }

    async fn select(&self, choice: ClashChoice) -> Result<()> {
        choose(choice).await
    }

    async fn dial_tcp(
        &self,
        target: Target,
        policy: Option<ClashOverride>,
        report: bool,
    ) -> Outcome<Tcp> {
        let (stream, trace) = open(target, Transport::Tcp, report, policy).await;
        (stream.map(|conn| Tcp::new(conn, Vec::new())), trace)
    }

    async fn dial_udp(
        &self,
        target: Target,
        policy: Option<ClashOverride>,
        report: bool,
    ) -> Outcome<Udp> {
        let (stream, trace) = open(target, Transport::Udp, report, policy).await;
        (stream.map(Stream::into_udp), trace)
    }
    async fn stop(&self) {
        stop().await
    }
}

extern "C" fn collect_archive(dst: *mut c_void, data: *const u8, n: c_int) -> c_int {
    if dst.is_null() || data.is_null() || !(1..=ClashCache::MAX).contains(&(n as usize)) {
        return 0;
    }
    // SAFETY: PLApply calls synchronously once with our exclusive Vec pointer
    // and a read-only Go byte slice valid until this callback returns.
    let out = unsafe { &mut *dst.cast::<Zeroizing<Vec<u8>>>() };
    if !out.is_empty() || out.try_reserve_exact(n as usize).is_err() {
        return 0;
    }
    out.extend_from_slice(unsafe { std::slice::from_raw_parts(data, n as usize) });
    1
}

fn start_runtime() {
    #[cfg(all(windows, target_env = "msvc"))]
    {
        static BOOT: std::sync::Once = std::sync::Once::new();
        // SAFETY: the Go archive's no-argument CRT constructor is called
        // once per process, before any cgo export is entered.
        BOOT.call_once(|| unsafe { go_runtime_init() });
    }
}

pub async fn load(
    input: PolicyInput,
    dir: Arc<tempfile::TempDir>,
    preview: bool,
    defaults: Option<ClashDefaults>,
    legacy_capture: bool,
) -> Result<Publication> {
    spawn_blocking(move || {
        start_runtime();
        network::setup();
        let home =
            CString::new(dir.path().to_str().ok_or(Fault::Storage)?).map_err(|_| Fault::Storage)?;
        let mut out = Zeroizing::new(vec![0u8; 4 * 1024 * 1024]);
        let mut exported = Zeroizing::new(Vec::<u8>::new());
        let (data, replay) = match &input {
            PolicyInput::Download { doc, .. } => (doc.bytes.as_slice(), false),
            PolicyInput::Cached(cache) => (cache.archive(), true),
        };
        let size = data
            .len()
            .try_into()
            .map_err(|_| Fault::SubscriptionInvalid)?;
        let choices = defaults
            .map(|d| {
                let json = serde_json::to_vec(&d).map_err(|_| Fault::Protocol)?;
                CString::new(json).map_err(|_| Fault::Protocol)
            })
            .transpose()?;
        // SAFETY: PLApply copies both inputs and never writes more than out.len().
        let n = unsafe {
            PLApply(
                data.as_ptr(),
                size,
                replay.into(),
                collect_archive,
                std::ptr::from_mut(&mut exported).cast(),
                preview.into(),
                legacy_capture.into(),
                choices.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
                home.as_ptr(),
                out.as_mut_ptr(),
                out.len() as c_int,
            )
        };
        if n == -4 {
            return Err(Fault::ClashChoiceMissing);
        }
        if replay && matches!(n, -1 | -2) {
            return Err(Fault::ClashCacheMissing);
        }
        if n == -2 {
            return Err(Fault::ClashProvider);
        }
        if n == -1 {
            return Err(Fault::SubscriptionInvalid);
        }
        if n <= 0 || n as usize > out.len() {
            return Err(Fault::Protocol);
        }
        let mut publication: Publication =
            serde_json::from_slice(&out[..n as usize]).map_err(|_| Fault::Protocol)?;
        publication.state.catalog =
            Some(Arc::new(publication.catalog.take().ok_or(Fault::Protocol)?));
        if !publication.state.valid() {
            return Err(Fault::Protocol);
        }
        if let PolicyInput::Download { source, doc } = input {
            let cache = ClashCache::new(
                source,
                (doc.interval.as_secs() / 3600) as u8,
                publication.base_mode.ok_or(Fault::Protocol)?,
                publication.base_selected.take().ok_or(Fault::Protocol)?,
                &exported,
            )?;
            cache.editor_state(&publication.state)?;
            publication.cache = Some(cache);
        }
        Ok(publication)
    })
    .await
    .map_err(|_| Fault::ProcessLost)?
}

pub async fn choose(choice: ClashChoice) -> Result<()> {
    let (g, m) = match choice {
        ClashChoice::Mode(mode) => (
            -1,
            match mode {
                ClashMode::Rule => 0,
                ClashMode::Global => 1,
                ClashMode::Direct => 2,
            },
        ),
        ClashChoice::Select { group, member } => (i32::from(group), i32::from(member)),
    };
    // SAFETY: scalar arguments, rechecked against this session's groups in Go.
    let status = spawn_blocking(move || unsafe { PLChoose(g, m) })
        .await
        .map_err(|_| Fault::ProcessLost)?;
    if status == 0 {
        Ok(())
    } else {
        Err(Fault::Stale)
    }
}

pub async fn stop() {
    // SAFETY: PLStop is idempotent and synchronizes with in-flight calls.
    let _ = spawn_blocking(|| unsafe { PLStop() }).await;
}

#[derive(Default)]
struct Operation {
    bytes: Vec<u8>,
    pending: Option<oneshot::Receiver<io::Result<Vec<u8>>>>,
}

struct Transfer {
    bytes: Vec<u8>,
    read: bool,
    reply: oneshot::Sender<io::Result<Vec<u8>>>,
}

extern "C" fn complete(op: *mut c_void, count: c_int) {
    // SAFETY: PLSubmit returns this Box exactly once after all access to its
    // buffer has stopped. Dropping Stream only drops the oneshot receiver.
    let mut job = unsafe { Box::from_raw(op.cast::<Transfer>()) };
    let result = if count as usize > job.bytes.len() {
        Err(io::ErrorKind::ConnectionReset.into())
    } else if !job.read && count as usize != job.bytes.len() {
        Err(io::ErrorKind::BrokenPipe.into())
    } else {
        job.bytes.truncate(count as usize);
        Ok(job.bytes)
    };
    let _ = job.reply.send(result);
}

impl Operation {
    fn submit(&mut self, id: i64, data: Option<&[u8]>) {
        self.submit_io(id, data, CHUNK);
    }

    fn submit_io(&mut self, id: i64, data: Option<&[u8]>, read_size: usize) {
        debug_assert!(self.pending.is_none());
        let (reply, pending) = oneshot::channel();
        self.pending = Some(pending);
        let mut bytes = std::mem::take(&mut self.bytes);
        bytes.clear();
        if let Some(data) = data {
            bytes.extend_from_slice(data);
        } else {
            bytes.resize(read_size, 0);
        }
        let read = data.is_none();
        let buf = bytes.as_mut_ptr();
        let len = bytes.len() as c_int;
        let op = Box::into_raw(Box::new(Transfer { bytes, read, reply }));
        // SAFETY: ownership of the Box and its stable allocation moves to
        // complete. Neither can be freed or reused while Go is doing I/O.
        unsafe { PLSubmit(id, buf, len, read.into(), op.cast(), complete) }
    }

    fn finish(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(job) = &mut self.pending {
            let result = ready!(Pin::new(job).poll(cx));
            self.pending = None;
            self.bytes = result.map_err(io::Error::other)??;
        }
        Poll::Ready(Ok(()))
    }
}

pub struct Stream {
    id: i64,
    input: Operation,
    consumed: usize,
    output: Operation,
    shutdown: bool,
}

pub async fn open(
    target: Target,
    transport: Transport,
    report: bool,
    policy: Option<ClashOverride>,
) -> (Result<Stream>, Option<Box<ClashTrace>>) {
    if !target.clash_destination() {
        return (Err(Fault::AccessDenied), None);
    }
    let Ok(addr) = CString::new(target.to_string()) else {
        return (Err(Fault::InvalidTarget), None);
    };
    let binding = policy.map(|p| {
        let hit = p.hit();
        let label = match p.action {
            ClashAction::Direct => "DIRECT".to_owned(),
            ClashAction::Reject => "REJECT".to_owned(),
            ClashAction::RejectDrop => "REJECT-DROP".to_owned(),
            // A stale group name must never turn into a built-in exit.
            ClashAction::Group(name)
                if matches!(name.as_str(), "DIRECT" | "REJECT" | "REJECT-DROP") =>
            {
                String::new()
            }
            ClashAction::Group(name) => name,
        };
        (label, hit)
    });
    let Ok(group) = binding
        .as_ref()
        .map(|(name, _)| CString::new(name.as_str()))
        .transpose()
    else {
        return (Err(Fault::Protocol), None);
    };
    // Construct the owner on the blocking worker so a cancelled wait still
    // closes a late successful dial. No async queue is held during network I/O.
    spawn_blocking(move || {
        let mut raw = std::ptr::null_mut();
        let out = if report {
            &mut raw
        } else {
            std::ptr::null_mut()
        };
        // SAFETY: PLDial copies the address and optional group label and writes at most one allocated
        // NUL-terminated string to out. No borrowed data survives this call.
        let label = group
            .as_ref()
            .map_or(std::ptr::null(), |name| name.as_ptr());
        let udp = transport == Transport::Udp;
        let result = match unsafe { PLDial(addr.as_ptr(), label, udp.into(), out) } {
            -4 if udp => Err(Fault::UdpUnsupported),
            -3 => Err(Fault::ClashGroupMissing),
            -2 => Err(Fault::ClashRejected),
            id if id > 0 => Ok(Stream {
                id,
                input: Operation::default(),
                consumed: 0,
                output: Operation::default(),
                shutdown: false,
            }),
            _ => Err(Fault::Network),
        };
        let trace = if raw.is_null() {
            None
        } else {
            // SAFETY: the returned C string belongs to this call. Deserialize
            // owned fields before releasing it in the same allocator.
            let data = unsafe { std::ffi::CStr::from_ptr(raw) };
            let decoded = serde_json::from_slice::<ClashTrace>(data.to_bytes());
            unsafe { PLFreeReport(raw) };
            decoded
                .ok()
                .map(|mut trace| {
                    if trace.mode == ClashMode::Rule
                        && let Some((_, hit)) = binding
                    {
                        trace.rule = Some(hit);
                    }
                    trace
                })
                .filter(|t| t.valid(result.as_ref().err().copied()))
                .map(Box::new)
        };
        (result, trace)
    })
    .await
    .unwrap_or((Err(Fault::ProcessLost), None))
}

impl Stream {
    pub fn into_udp(mut self) -> pagalink_transport::Udp {
        pagalink_transport::Udp::new(Vec::new(), move |mut link| async move {
            let (tx, mut rx) = link.split();
            let id = self.id;
            // A single Go operation is a whole datagram, including an empty
            // one. Never run these through the TCP chunk/EOF implementation.
            let upload = async {
                loop {
                    let packet = rx.recv().await?;
                    self.output.submit(id, Some(&packet));
                    std::future::poll_fn(|cx| self.output.finish(cx))
                        .await
                        .map_err(|_| Fault::Network)?;
                }
            };
            let download = async {
                loop {
                    self.input.submit_io(id, None, MAX_DATAGRAM + 1);
                    std::future::poll_fn(|cx| self.input.finish(cx))
                        .await
                        .map_err(|_| Fault::Network)?;
                    if self.input.bytes.len() <= MAX_DATAGRAM {
                        tx.send(self.input.bytes.clone()).await?;
                    }
                }
            };
            tokio::select! { result = upload => result, result = download => result }
        })
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        let id = self.id;
        // SAFETY: Go removes the opaque handle once and wakes blocked I/O.
        // In particular cancellation must not wait for another remote packet.
        unsafe { PLClose(id) }
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if s.consumed == s.input.bytes.len() && s.input.pending.is_none() {
            s.consumed = 0;
            s.input.submit(s.id, None);
        }
        ready!(s.input.finish(cx))?;
        let end = (s.consumed + buf.remaining()).min(s.input.bytes.len());
        buf.put_slice(&s.input.bytes[s.consumed..end]);
        s.consumed = end;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.shutdown {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(self.output.finish(cx))?;
        let n = buf.len().min(CHUNK);
        if n != 0 {
            let id = self.id;
            self.output.submit(id, Some(&buf[..n]));
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.output.finish(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.output.finish(cx))?;
        if !self.shutdown {
            self.shutdown = true;
            let id = self.id;
            self.output.submit(id, Some(&[]));
            return self.output.finish(cx);
        }
        Poll::Ready(Ok(()))
    }
}
