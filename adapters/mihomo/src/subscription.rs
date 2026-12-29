use flate2::read::MultiGzDecoder;
use pagalink_contracts::{
    Fault, GatewayCertificate, Profile, Protocol, Result, Secret, SubscriptionFailure as Failure,
    Target, subscription_origin, wire::ChallengeKind,
};
use pagalink_gateway_tls::Review;
use pagalink_transport::Prompts;
use reqwest::{Client, Url, header, redirect::Policy};
use std::{io::Read, time::Duration};
use zeroize::Zeroizing;

const LIMIT: usize = 8 * 1024 * 1024;

// Some subscription servers negotiate the document format from the first
// product token. Request a complete Clash profile for every pull, including
// refreshes. Keep the original signed URL and make just one request.
const PROFILE_AGENT: &str = "clash-verge/v2.6.1";

fn gzip_encoding(headers: &header::HeaderMap) -> Result<bool> {
    let mut values = headers.get_all(header::CONTENT_ENCODING).iter();
    let Some(value) = values.next() else {
        return Ok(false);
    };
    if values.next().is_some() {
        return Err(Failure::Encoding.into());
    }
    let enc = value.as_bytes().trim_ascii();
    if enc.eq_ignore_ascii_case(b"gzip") || enc.eq_ignore_ascii_case(b"x-gzip") {
        Ok(true)
    } else if enc.eq_ignore_ascii_case(b"identity") {
        Ok(false)
    } else {
        Err(Failure::Encoding.into())
    }
}

fn unpack(bytes: Zeroizing<Vec<u8>>) -> Result<Zeroizing<Vec<u8>>> {
    // Bound the expanded document as well as the wire response. Some sites
    // serve gzipped files without specifying Content-Encoding.
    let mut plain = Zeroizing::new(Vec::new());
    MultiGzDecoder::new(bytes.as_slice())
        .take((LIMIT + 1) as u64)
        .read_to_end(&mut plain)
        .map_err(|_| Failure::Encoding)?;
    if plain.len() > LIMIT {
        return Err(Failure::TooLarge.into());
    }
    Ok(plain)
}

fn check_document(bytes: &[u8]) -> Result<()> {
    let start = bytes
        .strip_prefix(b"\xef\xbb\xbf")
        .unwrap_or(bytes)
        .trim_ascii_start();
    if start.is_empty() {
        return Err(Failure::Empty.into());
    }
    // Real profiles are sometimes served with a text/html content type.
    if [b"<!doctype html".as_slice(), b"<html"]
        .iter()
        .any(|prefix| {
            start
                .get(..prefix.len())
                .is_some_and(|s| s.eq_ignore_ascii_case(prefix))
        })
    {
        return Err(Failure::WebPage.into());
    }
    Ok(())
}

fn same_site(url: &Url, site: &Target) -> bool {
    url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
        && url.host_str() == Some(&site.host)
        && url.port_or_known_default() == Some(site.port)
        && url.as_str().len() <= 4096
}

pub struct Subscription {
    link: Secret,
    site: Target,
    pin: Option<[u8; 32]>,
}

pub struct Document {
    pub bytes: Zeroizing<Vec<u8>>,
    pub interval: Duration,
}

impl Subscription {
    pub fn new(profile: &Profile, link: Secret) -> Result<Self> {
        profile.validate_login()?;
        if profile.protocol != Protocol::Mihomo {
            return Err(Fault::PluginMismatch);
        }
        let site = profile.https_endpoint()?;
        if subscription_origin(link.expose())?.target != site {
            return Err(Fault::InvalidGateway);
        }
        Ok(Self {
            link,
            site,
            pin: profile.certificate.as_ref().map(|c| c.sha256),
        })
    }

    pub async fn login(
        profile: &Profile,
        link: Secret,
        prompts: &Prompts,
    ) -> Result<(Self, Document)> {
        let mut sub = Self::new(profile, link)?;
        let review = (sub.pin.is_none() && prompts.can_review_certificate()).then(Review::default);
        let first = sub.download(review.clone()).await;
        if first.is_err()
            && let Some(leaf) = review.and_then(|r| r.rejected())
        {
            let cert = GatewayCertificate {
                profile: profile.id,
                protocol: profile.protocol,
                target: sub.site.clone(),
                sha256: leaf.sha256,
                not_after: leaf.not_after,
                name_matches: leaf.name_matches,
            };
            let reply = prompts
                .ask(ChallengeKind::Certificate(cert), vec![])
                .await?;
            if !reply.matches(b"confirmed") {
                return Err(Fault::Cancelled);
            }
            sub.pin = Some(leaf.sha256);
            let doc = sub.download(None).await?;
            return Ok((sub, doc));
        }
        Ok((sub, first?))
    }

    pub async fn download(&self, review: Option<Review>) -> Result<Document> {
        let url = Url::parse(self.link.expose()).map_err(|_| Fault::InvalidGateway)?;
        if !same_site(&url, &self.site) {
            return Err(Fault::InvalidGateway);
        }
        let tls = pagalink_gateway_tls::client(&self.site.host, self.pin, review)
            .map_err(|_| Fault::Certificate)?;
        let expected = self.site.clone();
        let builder = Client::builder()
            .https_only(true)
            .no_proxy()
            .no_gzip()
            .retry(reqwest::retry::never())
            .referer(false)
            .redirect(Policy::custom(move |attempt| {
                if attempt.previous().len() <= 3 && same_site(attempt.url(), &expected) {
                    attempt.follow()
                } else {
                    attempt.stop()
                }
            }))
            .use_preconfigured_tls(tls)
            .connect_timeout(Duration::from_secs(6))
            .timeout(Duration::from_secs(14))
            .user_agent(PROFILE_AGENT);
        #[cfg(target_os = "macos")]
        let builder = {
            let site = self.site.clone();
            let (ips, interface) = tokio::task::spawn_blocking(move || {
                use pagalink_transport::egress::{control_addresses, interface};
                let mut ips = control_addresses(&site.to_string())?;
                ips.retain(|a| !pagalink_transport::egress::virtual_ip(a.ip()));
                Ok::<_, std::io::Error>((ips, interface(&site.host)?))
            })
            .await
            .map_err(|_| Fault::ProcessLost)??;
            if ips.is_empty() {
                return Err(Fault::GatewayConnect);
            }
            let builder = builder.resolve_to_addrs(&self.site.host, &ips);
            if let Some(device) = interface {
                builder.interface(&device)
            } else {
                builder
            }
        };
        let client = builder.build().map_err(|_| Fault::GatewayTls)?;
        let mut response = client
            .get(url)
            .header(header::ACCEPT_ENCODING, "gzip")
            .send()
            .await
            .map_err(|e| {
                if e.is_timeout() {
                    Fault::GatewayTimeout
                } else if e.is_connect() {
                    Fault::GatewayConnect
                } else {
                    Failure::NoResponse.into()
                }
            })?;
        match response.status().as_u16() {
            200 => {}
            status @ (301 | 302 | 303 | 307 | 308) => return Err(Failure::Redirect(status).into()),
            status => return Err(Failure::Http(status).into()),
        }
        if response.content_length().is_some_and(|n| n > LIMIT as u64) {
            return Err(Failure::TooLarge.into());
        }
        let gzip = gzip_encoding(response.headers())?;
        let hours = response
            .headers()
            .get("profile-update-interval")
            .and_then(|x| x.to_str().ok())
            .and_then(|x| x.parse::<u64>().ok())
            .unwrap_or(6)
            .clamp(1, 24);
        let mut bytes = Zeroizing::new(Vec::new());
        while let Some(chunk) = response.chunk().await.map_err(|_| Failure::Interrupted)? {
            if chunk.len() > LIMIT - bytes.len() {
                return Err(Failure::TooLarge.into());
            }
            bytes.extend_from_slice(&chunk);
        }
        if gzip || bytes.starts_with(b"\x1f\x8b") {
            bytes = tokio::task::spawn_blocking(move || unpack(bytes))
                .await
                .map_err(|_| Fault::ProcessLost)??;
        }
        check_document(&bytes)?;
        Ok(Document {
            bytes,
            interval: Duration::from_secs(hours * 3600),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};
    use std::io::Write;

    fn compress(length: usize) -> Zeroizing<Vec<u8>> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(&vec![b'x'; length]).unwrap();
        Zeroizing::new(encoder.finish().unwrap())
    }

    #[test]
    fn gzip_bound_applies_to_all_members_and_truncation_fails_closed() {
        let mut full = compress(LIMIT);
        assert_eq!(unpack(full.clone()).unwrap().len(), LIMIT);
        full.extend_from_slice(&compress(1));
        assert_eq!(unpack(full), Err(Failure::TooLarge.into()));
        let mut broken = compress(1234);
        broken.pop();
        assert_eq!(unpack(broken), Err(Failure::Encoding.into()));
    }

    #[test]
    fn reject_stacked_encodings_and_disguised_login_pages() {
        let mut headers = header::HeaderMap::new();
        headers.append(
            header::CONTENT_ENCODING,
            header::HeaderValue::from_static("gzip"),
        );
        headers.append(
            header::CONTENT_ENCODING,
            header::HeaderValue::from_static("br"),
        );
        assert_eq!(gzip_encoding(&headers), Err(Failure::Encoding.into()));
        assert_eq!(
            check_document(b"\t\r\n <HTML lang='en'>"),
            Err(Failure::WebPage.into())
        );
        assert_eq!(check_document(b" \r\n "), Err(Failure::Empty.into()));
        assert!(check_document(b"# <html>\nrules: ['MATCH,DIRECT']").is_ok());
    }
}
