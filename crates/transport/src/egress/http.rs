//! Only clients marked with GatewayLayer receive the socket hook. In
//! particular it does not capture another session's business traffic.
use super::{bind_gateway, node_addresses};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
};
use tower_layer::Layer;
use tower_service::Service;

pub struct GatewayDns;
impl Resolve for GatewayDns {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addresses =
                tokio::task::spawn_blocking(move || node_addresses(&format!("{host}:0"))).await??;
            Ok(Box::new(addresses.into_iter()) as Addrs)
        })
    }
}

type Setup = fn(&socket2::Socket, SocketAddr) -> io::Result<()>;

#[derive(Clone, Copy)]
pub struct GatewayLayer(Setup);
impl Default for GatewayLayer {
    fn default() -> Self {
        Self(bind_gateway)
    }
}
#[derive(Clone)]
pub struct Connection<S>(S, Setup);
impl<S> Layer<S> for GatewayLayer {
    type Service = Connection<S>;
    fn layer(&self, inner: S) -> Self::Service {
        Connection(inner, self.0)
    }
}

impl<S, Req> Service<Req> for Connection<S>
where
    S: Service<Req>,
    S::Future: Send + 'static,
    S::Response: 'static,
    S::Error: 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.0.poll_ready(cx)
    }
    fn call(&mut self, req: Req) -> Self::Future {
        Box::pin(hyper_util::client::legacy::connect::with_socket_setup(
            self.1,
            self.0.call(req),
        ))
    }
}

#[tokio::test]
async fn setup_failure_aborts_candidates_before_connect_and_scope_ends() {
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client = reqwest::Client::builder()
        .no_proxy()
        .resolve_to_addrs("test.invalid", &[addr, addr])
        .connector_layer(GatewayLayer(|_, _| {
            CALLS.fetch_add(1, Ordering::Relaxed);
            Err(io::ErrorKind::PermissionDenied.into())
        }))
        .build()
        .unwrap();
    assert!(
        client
            .get(format!("http://test.invalid:{}/", addr.port()))
            .send()
            .await
            .is_err()
    );
    // A setup error must abort the candidate list immediately.
    assert_eq!(CALLS.load(Ordering::Relaxed), 1);
    assert!(
        tokio::time::timeout(Duration::from_millis(30), listener.accept())
            .await
            .is_err()
    );
    let other = reqwest::Client::builder().no_proxy().build().unwrap();
    tokio::select! {
        _ = other.get(format!("http://{addr}/")).send() => panic!("unrelated connection failed"),
        result = listener.accept() => { result.unwrap(); },
        _ = tokio::time::sleep(Duration::from_secs(2)) => panic!("unrelated socket was blocked"),
    }
}
