//! A mobile VPN service/extension owns one physical network callback. Copy
//! the Arc before invoking the host so reentrant lifecycle calls cannot lock.
use std::{
    io::{self, ErrorKind},
    net::IpAddr,
    num::NonZeroU32,
    sync::{Arc, Mutex},
};

pub trait SocketProtector: Send + Sync {
    /// Android must return VpnService.protect(fd) with the app also excluded.
    /// The caller owns the descriptor. The callback must never close it.
    fn protect(&self, fd: i32) -> bool;
    fn interface(&self, ipv6: bool) -> Option<NonZeroU32>;
    /// Use the physical Network's resolver, never the virtual server.
    fn resolve(&self, host: &str) -> Vec<IpAddr>;
}

static HOST: Mutex<Option<Arc<dyn SocketProtector>>> = Mutex::new(None);
pub struct Registration(());
pub fn register(host: Arc<dyn SocketProtector>) -> io::Result<Registration> {
    let mut current = HOST.lock().map_err(|_| ErrorKind::BrokenPipe)?;
    if current.is_some() {
        return Err(ErrorKind::AlreadyExists.into());
    }
    *current = Some(host);
    Ok(Registration(()))
}
impl Drop for Registration {
    fn drop(&mut self) {
        let old = HOST.lock().unwrap_or_else(|e| e.into_inner()).take();
        drop(old);
    }
}
fn host() -> io::Result<Arc<dyn SocketProtector>> {
    HOST.lock()
        .map_err(|_| ErrorKind::BrokenPipe)?
        .clone()
        .ok_or_else(|| ErrorKind::NetworkUnreachable.into())
}
pub fn interface(ipv6: bool) -> io::Result<NonZeroU32> {
    host()?
        .interface(ipv6)
        .ok_or_else(|| ErrorKind::NetworkUnreachable.into())
}
pub fn resolve(name: &str) -> io::Result<Vec<IpAddr>> {
    let host = host()?;
    if host
        .interface(false)
        .or_else(|| host.interface(true))
        .is_none()
    {
        return Err(ErrorKind::NetworkUnreachable.into());
    }
    Ok(host
        .resolve(name)
        .into_iter()
        .filter(|ip| {
            !super::virtual_ip(*ip)
                && !ip.is_loopback()
                && !ip.is_multicast()
                && !ip.is_unspecified()
                && ip.to_canonical() == *ip
                && host.interface(ip.is_ipv6()).is_some()
        })
        .take(32)
        .collect())
}
#[cfg(any(target_os = "android", target_os = "ios"))]
pub(super) fn bind(socket: &socket2::Socket, v6: bool, index: NonZeroU32) -> io::Result<()> {
    let current = host()?;
    if current.interface(v6) != Some(index) {
        return Err(ErrorKind::NetworkUnreachable.into());
    }
    #[cfg(target_os = "android")]
    {
        use std::os::fd::AsRawFd;
        if !current.protect(socket.as_raw_fd()) {
            return Err(ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }
    #[cfg(target_os = "ios")]
    if v6 {
        socket.bind_device_by_index_v6(Some(index))
    } else {
        socket.bind_device_by_index_v4(Some(index))
    }
}

#[test]
fn callbacks_are_exclusive_and_synthetic_answers_cannot_escape() {
    struct TestHost;
    impl SocketProtector for TestHost {
        fn interface(&self, v6: bool) -> Option<NonZeroU32> {
            NonZeroU32::new(u32::from(!v6))
        }
        fn protect(&self, _: i32) -> bool {
            false
        }
        fn resolve(&self, _: &str) -> Vec<IpAddr> {
            vec![
                [198, 19, 1, 2].into(),
                [192, 0, 2, 1].into(),
                [127, 0, 0, 1].into(),
                "2001:db8::1".parse().unwrap(),
            ]
        }
    }
    assert!(interface(false).is_err());
    let guard = register(Arc::new(TestHost)).unwrap();
    assert!(register(Arc::new(TestHost)).is_err());
    assert_eq!(
        resolve("test.invalid").unwrap(),
        [IpAddr::from([192, 0, 2, 1])]
    );
    drop(guard);
    assert!(resolve("test.invalid").is_err());
}
