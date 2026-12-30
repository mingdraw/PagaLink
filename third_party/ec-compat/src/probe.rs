//! PagaLink, 2026-12-23. Only the HTTPS session transport from upstream probe.rs.
use crate::{Error, Result, TransportFailure, xml::MAX_XML_BYTES};
use reqwest::{
    blocking::Client,
    header::{ACCEPT, CONTENT_TYPE, USER_AGENT},
    redirect::Policy,
};
use std::{
    collections::BTreeMap,
    io::Read,
    sync::{Arc, Mutex},
    time::Duration,
};
use url::Url;
use zeroize::Zeroizing;

pub const DEFAULT_TIMEOUT_SECONDS: u64 = 20;

// rustls is usually nested inside an io::Error. Its source() can skip the
// wrapped error, so use get_ref() before following the normal source chain.
pub(crate) fn transport_failure(error: &(dyn std::error::Error + 'static)) -> Error {
    use TransportFailure as Kind;
    use rustls::CertificateError as Cert;
    let mut fallback = Kind::Transfer;
    let mut cause = Some(error);
    while let Some(current) = cause {
        if let Some(tls) = current.downcast_ref::<rustls::Error>() {
            return Error::Transport(match tls {
                rustls::Error::InvalidCertificate(Cert::UnknownIssuer) => Kind::UnknownIssuer,
                rustls::Error::InvalidCertificate(Cert::ApplicationVerificationFailure) => {
                    Kind::CertificateChanged
                }
                rustls::Error::InvalidCertificate(
                    Cert::NotValidForName | Cert::NotValidForNameContext { .. },
                ) => Kind::WrongHost,
                rustls::Error::InvalidCertificate(
                    Cert::Expired
                    | Cert::ExpiredContext { .. }
                    | Cert::NotValidYet
                    | Cert::NotValidYetContext { .. },
                ) => Kind::CertificateTime,
                rustls::Error::InvalidCertificate(_) | rustls::Error::NoCertificatesPresented => {
                    Kind::Certificate
                }
                _ => Kind::Tls,
            });
        }
        if let Some(io) = current.downcast_ref::<std::io::Error>() {
            match io.kind() {
                std::io::ErrorKind::ConnectionRefused => return Error::Transport(Kind::Refused),
                std::io::ErrorKind::TimedOut => return Error::Transport(Kind::Timeout),
                _ => {}
            }
            if let Some(inner) = io.get_ref() {
                cause = Some(inner);
                continue;
            }
        }
        if let Some(http) = current.downcast_ref::<reqwest::Error>() {
            if http.is_timeout() {
                fallback = Kind::Timeout;
            } else if http.is_connect() && fallback == Kind::Transfer {
                fallback = Kind::Connect;
            }
        }
        cause = current.source();
    }
    Error::Transport(fallback)
}

fn endpoint_url(base: &str, path: &str) -> Result<String> {
    let origin = Url::parse(base).map_err(|_| Error("invalid HTTPS origin".into()))?;
    let url = origin
        .join(path)
        .map_err(|_| Error("invalid gateway endpoint".into()))?;
    if !path.starts_with('/')
        || path.starts_with("//")
        || url.origin() != origin.origin()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.scheme() != "https"
    {
        return Err(Error("disallowed gateway endpoint".into()));
    }
    Ok(url.to_string())
}
pub struct GatewaySession {
    base_url: String,
    origin_url: Url,
    user_agent: String,
    client: Mutex<(Option<String>, Client)>,
    tls: rustls::ClientConfig,
    timeout: u64,
    jar: Arc<reqwest::cookie::Jar>,
    twfid: Arc<Mutex<Zeroizing<String>>>,
}

impl GatewaySession {
    pub fn new_with_pin(
        base_url: String,
        user_agent: String,
        timeout: u64,
        pin: Option<[u8; 32]>,
        review: Option<pagalink_gateway_tls::Review>,
    ) -> Result<Self> {
        let parsed = Url::parse(&base_url).map_err(|_| Error("invalid base_url".into()))?;
        if parsed.scheme() != "https" {
            return Err(Error("gateway base URL must use HTTPS".into()));
        }
        if user_agent.is_empty()
            || user_agent.len() > 128
            || !user_agent
                .bytes()
                .all(|byte| byte.is_ascii_graphic() || byte == b' ')
        {
            return Err(Error("gateway user agent has an invalid shape".into()));
        }
        let jar = Arc::new(reqwest::cookie::Jar::default());
        let host = parsed
            .host_str()
            .ok_or_else(|| Error("missing gateway host".into()))?;
        let tls = crate::trust::tls_config(host, pin, review)?;
        let scope = Self::scope(host)?;
        let client = Self::build_client(&tls, timeout, &jar, scope.as_deref())?;
        Ok(Self {
            base_url,
            origin_url: parsed,
            user_agent,
            client: Mutex::new((scope, client)),
            tls,
            timeout,
            jar,
            twfid: Arc::new(Mutex::new(Zeroizing::new(String::new()))),
        })
    }

    fn scope(_host: &str) -> Result<Option<String>> {
        #[cfg(target_os = "macos")]
        return Ok(pagalink_transport::egress::interface(_host)?);
        #[cfg(not(target_os = "macos"))]
        Ok(None)
    }

    fn build_client(
        tls: &rustls::ClientConfig,
        timeout: u64,
        jar: &Arc<reqwest::cookie::Jar>,
        _scope: Option<&str>,
    ) -> Result<Client> {
        Client::builder()
            .connector_layer(pagalink_transport::egress::GatewayLayer::default())
            .dns_resolver(Arc::new(pagalink_transport::egress::GatewayDns))
            .pool_max_idle_per_host(if cfg!(target_os = "macos") { 1 } else { 0 })
            .use_preconfigured_tls(tls.clone())
            .timeout(Duration::from_secs(timeout))
            .connect_timeout(Duration::from_secs(timeout.min(8)))
            .redirect(Policy::none())
            .retry(reqwest::retry::never())
            .https_only(true)
            .no_proxy()
            .cookie_provider(jar.clone())
            .build()
            .map_err(|error| Error(format!("cannot build HTTPS session: {error}")))
    }

    // The HTTPS pool can predate TUN activation or outlive its removal.
    // Rebuild only the pool when the route changes, keeping the session,
    // trust settings, and cookie jar. Never replay an in-flight request.
    fn current_client(&self) -> Result<Client> {
        let scope = Self::scope(
            self.origin_url
                .host_str()
                .ok_or_else(|| Error("missing gateway host".into()))?,
        )?;
        let mut current = self
            .client
            .lock()
            .map_err(|_| Error("gateway client unavailable".into()))?;
        if current.0 != scope {
            let client = Self::build_client(&self.tls, self.timeout, &self.jar, scope.as_deref())?;
            *current = (scope, client);
        }
        Ok(current.1.clone())
    }

    /// Synchronize an XML-delivered `TwfID` into the HTTPS cookie jar so
    /// subsequent CAPTCHA / secondary-auth requests carry `Cookie: TWFID=...`
    /// even on gateways that omit `Set-Cookie`.
    pub(crate) fn set_twfid(&self, twfid: &str) {
        let trimmed = twfid.trim();
        if trimmed.is_empty()
            || trimmed.len() > 256
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_graphic() && !matches!(b, b';' | b',' | b'"'))
        {
            return;
        }
        let cookie = Zeroizing::new(format!("TWFID={trimmed}; Path=/; Secure"));
        self.jar.add_cookie_str(&cookie, &self.origin_url);
        if let Ok(mut guard) = self.twfid.lock() {
            *guard = Zeroizing::new(trimmed.to_owned());
        }
    }

    pub(crate) fn twfid(&self) -> Option<Zeroizing<String>> {
        self.twfid
            .lock()
            .ok()
            .filter(|value| !value.is_empty())
            .map(|value| Zeroizing::new(value.as_str().to_owned()))
    }

    pub(crate) fn fetch_binary(
        &self,
        stage: &'static str,
        path: &str,
        max_bytes: usize,
    ) -> Result<(Vec<u8>, Option<String>)> {
        let (body, headers, _) = self.request_with_options(
            stage,
            path,
            reqwest::Method::GET,
            None,
            None,
            "image/*,*/*;q=0.1",
            max_bytes,
        )?;
        Ok((body, headers.get("content-type").cloned()))
    }

    pub fn request(
        &self,
        stage: &'static str,
        path: &str,
        method: reqwest::Method,
        form: Option<&BTreeMap<String, String>>,
    ) -> Result<(Vec<u8>, BTreeMap<String, String>, u16)> {
        self.request_with_timeout(stage, path, method, form, None)
    }

    /// Short, non-retrying queries must not hold up tunnel cancellation.
    pub(crate) fn get_once_with_timeout(
        &self,
        stage: &'static str,
        path: &str,
        timeout: Duration,
    ) -> Result<Vec<u8>> {
        self.request_with_timeout(stage, path, reqwest::Method::GET, None, Some(timeout))
            .map(|(body, _, _)| body)
    }

    fn request_with_timeout(
        &self,
        stage: &'static str,
        path: &str,
        method: reqwest::Method,
        form: Option<&BTreeMap<String, String>>,
        timeout: Option<Duration>,
    ) -> Result<(Vec<u8>, BTreeMap<String, String>, u16)> {
        self.request_with_options(
            stage,
            path,
            method,
            form,
            timeout,
            "application/xml,text/xml,*/*;q=0.1",
            MAX_XML_BYTES,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn request_with_options(
        &self,
        stage: &'static str,
        path: &str,
        method: reqwest::Method,
        form: Option<&BTreeMap<String, String>>,
        timeout: Option<Duration>,
        accept: &str,
        max_bytes: usize,
    ) -> Result<(Vec<u8>, BTreeMap<String, String>, u16)> {
        let url = endpoint_url(&self.base_url, path)?;
        let mut request = self
            .current_client()?
            .request(method, &url)
            .header(USER_AGENT, &self.user_agent)
            .header(ACCEPT, accept);
        if let Some(limit) = timeout {
            request = request.timeout(limit);
        }
        if let Some(form) = form {
            request = request
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .form(form);
        }
        // No retry at the HTTP layer, particularly for password and challenge requests.
        let mut response = request.send().map_err(|error| transport_failure(&error))?;
        if !response.status().is_success() {
            return Err(Error::Http(stage, response.status().as_u16()));
        }
        if response.url().scheme() != "https" {
            return Err(Error(format!(
                "gateway {stage} attempted a non-HTTPS response"
            )));
        }
        let status = response.status().as_u16();
        let headers = response
            .headers()
            .iter()
            .filter(|(name, _)| matches!(name.as_str(), "content-type" | "last-modified"))
            .filter_map(|(name, value)| {
                value
                    .to_str()
                    .ok()
                    .map(|value| (name.as_str().to_owned(), value.trim().to_owned()))
            })
            .collect();
        let mut body = Vec::new();
        response
            .by_ref()
            .take((max_bytes + 1) as u64)
            .read_to_end(&mut body)
            .map_err(|error| transport_failure(&error))?;
        if body.len() > max_bytes {
            return Err(Error::Response(stage));
        }
        Ok((body, headers, status))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_offsite_and_cleartext() {
        assert!(endpoint_url("https://vpn.example", "/auth").is_ok());
        assert_eq!(
            endpoint_url("https://vpn.example:4430", "/auth").unwrap(),
            "https://vpn.example:4430/auth"
        );
        for bad in [
            "//evil.example",
            "http://vpn.example",
            "/\\evil.example",
            "//vpn.example:4430/auth",
            "/\\vpn.example:4430/auth",
        ] {
            assert!(endpoint_url("https://vpn.example", bad).is_err());
        }
    }
}
