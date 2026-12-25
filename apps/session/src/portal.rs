//! The optional HTTP portal is used for one unauthenticated origin lookup.
//! Only the subsequent, certificate-checked protocol client handles credentials.
use pagalink_contracts::{Fault, GatewayAddress, Result, Scheme};
use reqwest::{Client, StatusCode, header::LOCATION, redirect, retry};
use std::time::Duration;

pub async fn secure_address(address: GatewayAddress) -> Result<GatewayAddress> {
    if address.scheme == Scheme::Https {
        return Ok(address);
    }
    let builder = Client::builder();
    #[cfg(target_os = "macos")]
    let builder = {
        let host = address.target.host.clone();
        match tokio::task::spawn_blocking(move || pagalink_transport::egress::interface(&host))
            .await
            .map_err(|_| Fault::Gateway)?
            .map_err(|_| Fault::Gateway)?
        {
            Some(name) => builder.interface(&name),
            None => builder,
        }
    };
    let client = builder
        .no_proxy()
        .redirect(redirect::Policy::none())
        .retry(retry::never())
        .connect_timeout(Duration::from_secs(6))
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|_| Fault::Gateway)?;
    let response = client.get(address.to_string()).send().await.map_err(|e| {
        if e.is_timeout() {
            Fault::Timeout
        } else {
            Fault::Gateway
        }
    })?;
    if !matches!(
        response.status(),
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    ) {
        return Err(Fault::GatewayUpgrade);
    }
    let mut locations = response.headers().get_all(LOCATION).iter();
    let location = locations.next().ok_or(Fault::GatewayUpgrade)?;
    if locations.next().is_some() {
        return Err(Fault::GatewayUpgrade);
    }
    https_origin(
        &address,
        location.to_str().map_err(|_| Fault::GatewayUpgrade)?,
    )
}

fn https_origin(original: &GatewayAddress, location: &str) -> Result<GatewayAddress> {
    // Never forward paths, parameters, set-cookie values or userinfo supplied
    // by a cleartext endpoint. The adapters own their fixed API paths.
    let (scheme, rest) = location.split_once("://").ok_or(Fault::GatewayUpgrade)?;
    if !scheme.eq_ignore_ascii_case("https") || location.contains(['\\', ' ', '\t', '\r', '\n']) {
        return Err(Fault::GatewayUpgrade);
    }
    let authority = rest
        .split(['/', '?', '#'])
        .next()
        .ok_or(Fault::GatewayUpgrade)?;
    let next = GatewayAddress::parse(&format!("https://{authority}"))
        .map_err(|_| Fault::GatewayUpgrade)?;
    if next.target.host != original.target.host {
        return Err(Fault::GatewayUpgrade);
    }
    Ok(next)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rejects_plain_http_and_ambiguous_or_untrusted_redirects() {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };
        for response in [
            "200 OK",
            "302 Found",
            "302 Found\r\nLocation: http://127.0.0.1",
            "308 Permanent Redirect\r\nLocation: https://localhost",
            "301 Moved Permanently\r\nLocation: https://127.0.0.1\r\nLocation: https://127.0.0.1:8443",
        ] {
            let portal = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let address =
                GatewayAddress::parse(&format!("http://{}", portal.local_addr().unwrap())).unwrap();
            let serve = async {
                let (mut connection, _) = portal.accept().await.unwrap();
                let mut buf = Vec::new();
                while !buf.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                    assert!(buf.len() < 4096);
                    assert_ne!(connection.read_buf(&mut buf).await.unwrap(), 0);
                }
                let header = format!(
                    "HTTP/1.1 {response}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                connection.write_all(header.as_bytes()).await.unwrap();
            };
            let (result, ()) = tokio::time::timeout(Duration::from_secs(3), async {
                tokio::join!(secure_address(address), serve)
            })
            .await
            .unwrap();
            assert_eq!(result, Err(Fault::GatewayUpgrade));
        }
    }

    #[test]
    fn only_the_same_hosts_secure_origin_can_be_used() {
        let from = GatewayAddress::parse("http://vpn.example:8080").unwrap();
        for (redirect, expected) in [
            ("https://vpn.example/login?a=1", "https://vpn.example"),
            (
                "HTTPS://VPN.EXAMPLE:8443/portal",
                "https://vpn.example:8443",
            ),
        ] {
            let to = https_origin(&from, redirect).unwrap();
            assert_eq!(to.to_string(), expected);
        }
        for invalid in [
            "/login",
            "//vpn.example",
            "http://vpn.example",
            "https://other.example",
            "https://vpn.example.evil.test",
            "https://invalid@vpn.example",
            "https://@vpn.example",
            "https://vpn.example@other.example",
            "https://vpn.example:0",
            "https://vpn.example\\@other.example",
            "https:///vpn.example",
        ] {
            assert_eq!(https_origin(&from, invalid), Err(Fault::GatewayUpgrade));
        }
    }
}
