//! Common, process-local server authentication for VPN gateways.
//! Gateway reviews identify a rejected leaf. Data-node reviews also bind the
//! presented chain. Creating a review never grants trust.
#![forbid(unsafe_code)]
use rustls::{
    CertificateError as Cert, ClientConfig, DigitallySignedStruct, Error, RootCertStore,
    SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        verify_server_name,
    },
    pki_types::{CertificateDer, ServerName, UnixTime},
    server::ParsedCertificate,
};
use sha2::{Digest, Sha256};
use std::sync::{Arc, OnceLock};
use x509_parser::parse_x509_certificate;

pub type Fingerprint = [u8; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Presented {
    pub sha256: Fingerprint,
    pub not_after: u64,
    pub name_matches: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Review(Arc<OnceLock<Option<Presented>>>);

/// An explicit exception can identify only this exact expired presentation.
/// The endpoint and VPN identity are checked separately by the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExpiredPeer {
    pub sha256: Fingerprint,
    pub chain_sha256: Fingerprint,
    pub expired_at: u64,
    pub name_matches: bool,
}

#[derive(Clone, Debug, Default)]
pub struct NodeReview {
    approved: Option<ExpiredPeer>,
    rejected: Arc<OnceLock<ExpiredPeer>>,
}

/// Only the aTrust data transport can choose this policy. It is never
/// part of the client used for gateway discovery, login or refresh.
#[derive(Debug)]
pub enum NodePolicy {
    Review(NodeReview),
    SkipCertificateCheck,
}

impl NodeReview {
    pub fn new(approved: Option<ExpiredPeer>) -> Self {
        Self {
            approved,
            rejected: Arc::default(),
        }
    }
    pub fn rejected(&self) -> Option<ExpiredPeer> {
        self.rejected.get().copied()
    }
}

impl Review {
    pub fn rejected(&self) -> Option<Presented> {
        self.0.get().copied().flatten()
    }
}

/// Retry only an initial handshake rejected before any HTTP data was sent.
/// Success permanently closes the review for this attempt: a later failure
/// (e.g. while fetching resources) must never replay an authentication.
pub fn with_first_handshake_review<T, E>(
    pin: Option<Fingerprint>,
    interactive: bool,
    mut connect: impl FnMut(Option<Fingerprint>, Option<Review>) -> Result<T, E>,
    confirm: impl FnOnce(Presented) -> Result<(), E>,
) -> Result<T, E> {
    if !interactive || pin.is_some() {
        return connect(pin, None);
    }
    let review = Review::default();
    let result = connect(None, Some(review.clone()));
    if result.is_err()
        && let Some(leaf) = review.rejected()
    {
        confirm(leaf)?;
        return connect(Some(leaf.sha256), None);
    }
    result
}

fn roots() -> Arc<RootCertStore> {
    static ROOTS: OnceLock<Arc<RootCertStore>> = OnceLock::new();
    ROOTS
        .get_or_init(|| {
            let mut store =
                RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            store.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
            Arc::new(store)
        })
        .clone()
}

#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// The caller restricts the client to the exact port and origin. The verifier
/// independently checks the TLS server name and never consults another profile.
pub fn client(
    host: &str,
    pin: Option<Fingerprint>,
    review: Option<Review>,
) -> Result<ClientConfig, Error> {
    client_config(host, pin, review, None)
}

/// Use the same trust policy after the Headscale preflight, including on
/// reconnect. The control transport preserves its own TLS and ALPN settings.
pub fn control_verifier(
    host: &str,
    pin: Option<Fingerprint>,
) -> Result<Arc<dyn ServerCertVerifier>, Error> {
    Ok(Arc::new(GatewayVerifier::new(host, pin, None)?))
}

/// Used only for the aTrust data connection. Login and gateway discovery
/// never receive this exception, even if both services share an origin.
pub fn node_client(
    host: &str,
    pin: Option<Fingerprint>,
    policy: NodePolicy,
) -> Result<ClientConfig, Error> {
    client_config(host, pin, None, Some(policy))
}

fn client_config(
    host: &str,
    pin: Option<Fingerprint>,
    review: Option<Review>,
    node: Option<NodePolicy>,
) -> Result<ClientConfig, Error> {
    let builder =
        ClientConfig::builder_with_provider(provider()).with_safe_default_protocol_versions()?;
    if pin.is_none() && review.is_none() && node.is_none() {
        return Ok(builder
            .with_root_certificates(roots())
            .with_no_client_auth());
    }
    let mut verifier = GatewayVerifier::new(host, pin, review)?;
    verifier.node = node;
    let mut cfg = builder
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    // Require a fresh certificate and proof of key possession on every connection.
    cfg.resumption = rustls::client::Resumption::disabled();
    Ok(cfg)
}

/// The EasyConnect data channels provide their own handshake and Finished
/// verification. Authenticate their certificate independently of the token TLS.
pub fn verify_chain(
    host: &str,
    pin: Option<Fingerprint>,
    leaf: &CertificateDer<'_>,
    chain: &[CertificateDer<'_>],
) -> Result<(), Error> {
    let verifier = GatewayVerifier::new(host, pin, None)?;
    verifier.verify_server_cert(leaf, chain, &verifier.name, &[], UnixTime::now())?;
    Ok(())
}

#[derive(Debug)]
struct GatewayVerifier {
    pki: Arc<WebPkiServerVerifier>,
    name: ServerName<'static>,
    pin: Option<Fingerprint>,
    review: Option<Review>,
    node: Option<NodePolicy>,
}

impl GatewayVerifier {
    fn new(host: &str, pin: Option<Fingerprint>, review: Option<Review>) -> Result<Self, Error> {
        let name = ServerName::try_from(host.to_owned()).map_err(|_| Error::UnsupportedNameType)?;
        let pki = WebPkiServerVerifier::builder_with_provider(roots(), provider())
            .build()
            .map_err(|_| Error::General("cannot initialize gateway trust".into()))?;
        Ok(Self {
            pki,
            name,
            pin,
            review,
            node: None,
        })
    }
}

fn inspect_leaf(
    leaf: &CertificateDer<'_>,
    now: UnixTime,
    name: &ServerName<'_>,
) -> Result<Presented, Error> {
    let invalid = || Error::InvalidCertificate(Cert::BadEncoding);
    let parsed = ParsedCertificate::try_from(leaf)?;
    let (rest, cert) = parse_x509_certificate(leaf.as_ref()).map_err(|_| invalid())?;
    if !rest.is_empty() {
        return Err(invalid());
    }
    let validity = cert.validity();
    let time = i64::try_from(now.as_secs()).map_err(|_| invalid())?;
    let start = validity.not_before.timestamp();
    if time < start {
        return Err(Error::InvalidCertificate(Cert::NotValidYetContext {
            time: now,
            not_before: UnixTime::since_unix_epoch(std::time::Duration::from_secs(start as u64)),
        }));
    }
    let end = validity.not_after.timestamp();
    if start > end || end < 0 {
        return Err(invalid());
    }
    if cert.is_ca()
        || cert
            .extended_key_usage()
            .map_err(|_| invalid())?
            .is_some_and(|ext| !ext.value.server_auth && !ext.value.any)
    {
        return Err(Error::InvalidCertificate(Cert::InvalidPurpose));
    }
    Ok(Presented {
        sha256: Sha256::digest(leaf.as_ref()).into(),
        not_after: end as u64,
        name_matches: verify_server_name(&parsed, name).is_ok(),
    })
}

fn check_leaf(
    leaf: &CertificateDer<'_>,
    now: UnixTime,
    name: &ServerName<'_>,
) -> Result<Presented, Error> {
    let presented = inspect_leaf(leaf, now, name)?;
    if now.as_secs() >= presented.not_after {
        return Err(Error::InvalidCertificate(Cert::ExpiredContext {
            time: now,
            not_after: UnixTime::since_unix_epoch(std::time::Duration::from_secs(
                presented.not_after,
            )),
        }));
    }
    Ok(presented)
}

impl NodeReview {
    fn verify_expired(
        &self,
        leaf: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        now: UnixTime,
        original: Error,
    ) -> Result<ServerCertVerified, Error> {
        let presented = inspect_leaf(leaf, now, name)?;
        let expired_at = match &original {
            Error::InvalidCertificate(Cert::ExpiredContext { not_after, .. }) => {
                not_after.as_secs()
            }
            _ => presented.not_after,
        };
        if expired_at >= now.as_secs() {
            return Err(original);
        }
        // Bind the review to the entire presentation, including the specific
        // expired intermediate, if any. Never override a future certificate.
        let mut digest = Sha256::new();
        let mut identified = presented.not_after == expired_at;
        for cert in chain {
            let Ok(([], parsed)) = parse_x509_certificate(cert.as_ref()) else {
                return Err(original);
            };
            let dates = parsed.validity();
            let start = dates.not_before.timestamp();
            let end = dates.not_after.timestamp();
            if start > end || start > now.as_secs() as i64 {
                return Err(original);
            }
            identified |= u64::try_from(end) == Ok(expired_at);
            digest.update((cert.len() as u64).to_be_bytes());
            digest.update(cert.as_ref());
        }
        if !identified {
            return Err(original);
        }
        let peer = ExpiredPeer {
            sha256: presented.sha256,
            chain_sha256: digest.finalize().into(),
            expired_at,
            name_matches: presented.name_matches,
        };
        if self.approved == Some(peer) {
            // rustls still checks CertificateVerify with this very leaf.
            return Ok(ServerCertVerified::assertion());
        }
        let _ = self.rejected.set(peer);
        Err(original)
    }
}

impl ServerCertVerifier for GatewayVerifier {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        // A different leaf is rejected even if its public chain now verifies.
        if name != &self.name
            || self
                .pin
                .is_some_and(|pin| Fingerprint::from(Sha256::digest(leaf.as_ref())) != pin)
        {
            return Err(Error::InvalidCertificate(
                Cert::ApplicationVerificationFailure,
            ));
        }
        if let Some(NodePolicy::SkipCertificateCheck) = self.node {
            // The session explicitly opts out of PKI identity checks for a
            // published data node. Honor any explicit pin above and let rustls
            // verify the handshake signature with this leaf's public key.
            ParsedCertificate::try_from(leaf)?;
            return Ok(ServerCertVerified::assertion());
        }
        let err = match self.pki.verify_server_cert(leaf, chain, name, ocsp, now) {
            Err(err @ Error::InvalidCertificate(Cert::Expired | Cert::ExpiredContext { .. }))
                if let Some(NodePolicy::Review(review)) = &self.node =>
            {
                return review.verify_expired(leaf, chain, name, now, err);
            }
            Err(
                err @ Error::InvalidCertificate(
                    Cert::UnknownIssuer
                    | Cert::NotValidForName
                    | Cert::NotValidForNameContext { .. },
                ),
            ) => err,
            result => {
                if let Some(review) = &self.review {
                    let _ = review.0.set(None);
                }
                return result;
            }
        };
        // Unknown issuers may mask an expired leaf or missing IP SAN. Only the
        // data-node path can offer an expired TLS server certificate.
        let presented = match check_leaf(leaf, now, name) {
            Err(err @ Error::InvalidCertificate(Cert::ExpiredContext { .. }))
                if let Some(NodePolicy::Review(review)) = &self.node =>
            {
                return review.verify_expired(leaf, chain, name, now, err);
            }
            other => other?,
        };
        if self.pin == Some(presented.sha256) {
            return Ok(ServerCertVerified::assertion());
        }
        if let Some(review) = &self.review {
            let _ = review.0.set(Some(presented));
        }
        Err(err)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.pki.verify_tls12_signature(message, cert, signature)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.pki.verify_tls13_signature(message, cert, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.pki.supported_verify_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaf(host: &str) -> CertificateDer<'static> {
        rcgen::generate_simple_self_signed(vec![host.into()])
            .unwrap()
            .cert
            .der()
            .clone()
    }

    #[test]
    fn reviewing_is_not_consent_and_pins_require_the_same_host_and_leaf() {
        let der = leaf("gateway.test");
        let review = Review::default();
        let check = GatewayVerifier::new("127.0.0.1", None, Some(review.clone())).unwrap();
        let now = UnixTime::now();
        assert!(matches!(
            check.verify_server_cert(&der, &[], &check.name, &[], now),
            Err(Error::InvalidCertificate(Cert::UnknownIssuer))
        ));
        let observed = review.rejected().unwrap();
        assert!(!observed.name_matches);
        assert!(observed.not_after > now.as_secs());
        assert_eq!(
            observed.sha256,
            Fingerprint::from(Sha256::digest(der.as_ref()))
        );
        let pinned = GatewayVerifier::new("127.0.0.1", Some(observed.sha256), None).unwrap();
        let other = ServerName::try_from("gateway.test").unwrap();
        assert!(
            pinned
                .verify_server_cert(&der, &[], &pinned.name, &[], now)
                .is_ok()
        );
        assert!(
            pinned
                .verify_server_cert(&der, &[], &other, &[], now)
                .is_err()
        );
        assert!(
            pinned
                .verify_server_cert(&leaf("gateway.test"), &[], &pinned.name, &[], now)
                .is_err()
        );
        assert!(verify_chain("127.0.0.1", None, &der, &[]).is_err());
    }

    #[test]
    fn later_certificate_failure_cannot_replay_a_login_that_already_sent_http() {
        let trusted = leaf("vpn.test");
        let untrusted = leaf("vpn.test");
        let mut calls = 0;
        let result = with_first_handshake_review(
            None,
            true,
            |pin, review| {
                calls += 1;
                let mut roots = RootCertStore::empty();
                roots.add(trusted.clone()).unwrap();
                let mut verifier = GatewayVerifier::new("vpn.test", pin, review).unwrap();
                verifier.pki =
                    WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider())
                        .build()
                        .unwrap();
                let verify = |cert| {
                    verifier.verify_server_cert(cert, &[], &verifier.name, &[], UnixTime::now())
                };
                verify(&trusted).unwrap();
                verify(&untrusted)
            },
            |_| panic!("a later handshake must not trigger interactive trust"),
        );
        assert!(result.is_err());
        assert_eq!(calls, 1);
    }

    #[test]
    fn a_valid_replacement_cannot_bypass_an_existing_project_pin() {
        let original = leaf("vpn.test");
        let replacement = leaf("vpn.test");
        let mut store = RootCertStore::empty();
        store.add(replacement.clone()).unwrap();
        let review = Review::default();
        let mut verifier = GatewayVerifier::new("vpn.test", None, Some(review.clone())).unwrap();
        verifier.pki = WebPkiServerVerifier::builder_with_provider(Arc::new(store), provider())
            .build()
            .unwrap();
        let verify = |v: &GatewayVerifier| {
            v.verify_server_cert(&replacement, &[], &v.name, &[], UnixTime::now())
        };
        // Both certificates belong to this host. The new one is a trusted
        // endpoint for an unpinned project but not for the original project.
        verify(&verifier).unwrap();
        verifier.pin = Some(Sha256::digest(original.as_ref()).into());
        assert!(matches!(
            verify(&verifier),
            Err(Error::InvalidCertificate(
                Cert::ApplicationVerificationFailure
            ))
        ));
        assert!(review.rejected().is_none());
        verifier.pin = None;
        verify(&verifier).unwrap();
    }

    #[test]
    fn pinned_handshake_still_requires_the_server_to_own_the_key() {
        check_handshake(false, false);
    }

    #[test]
    fn confirmed_expired_node_still_requires_the_server_to_own_the_key() {
        check_handshake(true, false);
    }

    #[test]
    fn unverified_node_still_requires_the_server_to_own_the_key() {
        check_handshake(true, true);
    }

    fn check_handshake(expired_node: bool, skip_check: bool) {
        use rustls::{
            ClientConnection, ServerConfig, ServerConnection,
            pki_types::PrivatePkcs8KeyDer,
            sign::{CertifiedKey, SingleCertAndKey},
        };
        let key = rcgen::KeyPair::generate().unwrap();
        let unrelated = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["gateway.test".to_string()]).unwrap();
        if expired_node {
            params.not_after = rcgen::date_time_ymd(2010, 1, 1);
        }
        let cert = params.self_signed(&key).unwrap();
        let pin: Fingerprint = Sha256::digest(cert.der()).into();
        // In-memory peers only. Offer the same certificate in both cases.
        let handshake = |version: &'static rustls::SupportedProtocolVersion,
                         signer: &rcgen::KeyPair|
         -> Result<(), Error> {
            let signing_key = provider()
                .key_provider
                .load_private_key(PrivatePkcs8KeyDer::from(signer.serialize_der()).into())?;
            let resolver =
                SingleCertAndKey::from(CertifiedKey::new(vec![cert.der().clone()], signing_key));
            let server = ServerConfig::builder_with_provider(provider())
                .with_protocol_versions(&[version])?
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(resolver));
            let mut server = ServerConnection::new(Arc::new(server))?;
            let config = if skip_check {
                node_client("gateway.test", None, NodePolicy::SkipCertificateCheck)?
            } else if expired_node {
                let peer = ExpiredPeer {
                    sha256: pin,
                    chain_sha256: Sha256::digest([]).into(),
                    expired_at: 1_262_304_000,
                    name_matches: true,
                };
                node_client(
                    "gateway.test",
                    None,
                    NodePolicy::Review(NodeReview::new(Some(peer))),
                )?
            } else {
                client("gateway.test", Some(pin), None)?
            };
            let mut peer = ClientConnection::new(
                Arc::new(config),
                ServerName::try_from("gateway.test").unwrap(),
            )?;
            for _ in 0..8 {
                let mut buf = Vec::new();
                while peer.wants_write() {
                    peer.write_tls(&mut buf).unwrap();
                }
                if !buf.is_empty() {
                    server.read_tls(&mut buf.as_slice()).unwrap();
                    server.process_new_packets().unwrap();
                }
                buf.clear();
                while server.wants_write() {
                    server.write_tls(&mut buf).unwrap();
                }
                if !buf.is_empty() {
                    peer.read_tls(&mut buf.as_slice()).unwrap();
                    peer.process_new_packets()?;
                }
                if !peer.is_handshaking() && !server.is_handshaking() {
                    return Ok(());
                }
            }
            panic!("local handshake did not complete");
        };
        for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
            handshake(version, &key).unwrap();
            assert!(matches!(
                handshake(version, &unrelated),
                Err(Error::InvalidCertificate(Cert::BadSignature))
            ));
        }
    }

    #[test]
    fn expired_intermediate_requires_review_of_the_exact_presented_chain() {
        use rcgen::{CertificateParams, CertifiedIssuer, KeyPair};
        let ca = |name: &str| {
            let mut params = CertificateParams::default();
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, name);
            params
        };
        let root = CertifiedIssuer::self_signed(ca("root"), KeyPair::generate().unwrap()).unwrap();
        let mut expired = ca("intermediate");
        expired.not_after = rcgen::date_time_ymd(2010, 1, 1);
        let intermediate =
            CertifiedIssuer::signed_by(expired, KeyPair::generate().unwrap(), &root).unwrap();
        let cert = CertificateParams::new(vec!["node.test".into()])
            .unwrap()
            .signed_by(&KeyPair::generate().unwrap(), &intermediate)
            .unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(root.der().clone()).unwrap();
        let mut v = GatewayVerifier::new("node.test", None, None).unwrap();
        v.pki = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider())
            .build()
            .unwrap();
        let verify = |v: &GatewayVerifier, chain: &[CertificateDer<'_>]| {
            v.verify_server_cert(cert.der(), chain, &v.name, &[], UnixTime::now())
        };
        let chain = std::slice::from_ref(intermediate.der());
        assert!(matches!(
            verify(&v, chain),
            Err(Error::InvalidCertificate(Cert::ExpiredContext { .. }))
        ));
        let review = NodeReview::default();
        v.node = Some(NodePolicy::Review(review.clone()));
        assert!(verify(&v, chain).is_err());
        let peer = review.rejected().unwrap();
        assert_eq!(peer.expired_at, 1_262_304_000);
        assert!(peer.name_matches);
        let approved = NodeReview::new(Some(peer));
        v.node = Some(NodePolicy::Review(approved.clone()));
        verify(&v, chain).unwrap();
        assert!(verify(&v, &[intermediate.der().clone(), root.der().clone()]).is_err());
        assert_ne!(approved.rejected().unwrap().chain_sha256, peer.chain_sha256);
        let pinned = NodeReview::new(Some(peer));
        v.node = Some(NodePolicy::Review(pinned.clone()));
        v.pin = Some([0; 32]);
        assert!(verify(&v, chain).is_err());
        assert_eq!(pinned.rejected(), None);
        v.node = Some(NodePolicy::SkipCertificateCheck);
        assert!(verify(&v, chain).is_err(), "an explicit pin still applies");
        v.pin = None;
        verify(&v, chain).unwrap();
    }

    #[test]
    fn no_gateway_exception_for_expired_future_malformed_ca_or_wrong_purpose() {
        let key = rcgen::KeyPair::generate().unwrap();
        let new = || rcgen::CertificateParams::new(vec!["gateway.test".into()]).unwrap();
        let mut expired = new();
        expired.not_after = rcgen::date_time_ymd(2001, 1, 1);
        let mut future = new();
        future.not_before = rcgen::date_time_ymd(2090, 1, 1);
        let mut client = new();
        client.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let mut ca = new();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        client.not_after = expired.not_after;
        ca.not_after = expired.not_after;
        for (index, cert) in [expired, future, client, ca]
            .into_iter()
            .map(|params| params.self_signed(&key).unwrap().der().clone())
            .chain([CertificateDer::from(vec![1, 2, 3])])
            .enumerate()
        {
            for pin in [None, Some(Sha256::digest(cert.as_ref()).into())] {
                let review = Review::default();
                let check =
                    GatewayVerifier::new("gateway.test", pin, Some(review.clone())).unwrap();
                assert!(
                    check
                        .verify_server_cert(&cert, &[], &check.name, &[], UnixTime::now())
                        .is_err()
                );
                assert!(review.rejected().is_none());
                let node = NodeReview::default();
                let mut check = GatewayVerifier::new("gateway.test", pin, None).unwrap();
                check.node = Some(NodePolicy::Review(node.clone()));
                assert!(
                    check
                        .verify_server_cert(&cert, &[], &check.name, &[], UnixTime::now())
                        .is_err()
                );
                assert_eq!(node.rejected().is_some(), index == 0);
                check.node = Some(NodePolicy::SkipCertificateCheck);
                assert_eq!(
                    check
                        .verify_server_cert(&cert, &[], &check.name, &[], UnixTime::now())
                        .is_ok(),
                    index != 4,
                    "malformed certificates cannot supply a public key"
                );
            }
        }
    }
}
