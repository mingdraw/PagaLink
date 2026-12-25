//! The DERP map can specify a certificate identity distinct from its routing name.
use super::{ROOT_CERT_STORE, ServerName, TlsStream, default_provider};
use std::{io, sync::Arc};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{
    TlsConnector,
    rustls::{
        self, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
        client::{
            WebPkiServerVerifier,
            danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        },
        pki_types::{CertificateDer, UnixTime},
    },
};

/// Send the node hostname in SNI while validating the certificate against the
/// DERP map's CertName. Never consult the HTTPS control server's exceptions.
pub async fn connect_derp<Io>(
    hostname: ServerName<'_>,
    cert_name: ServerName<'_>,
    io: Io,
) -> io::Result<TlsStream<Io>>
where
    Io: AsyncRead + AsyncWrite + Unpin,
{
    if hostname == cert_name {
        return super::connect(hostname, io).await;
    }
    let config = derp_config(cert_name.to_owned(), ROOT_CERT_STORE.clone())?;
    TlsConnector::from(Arc::new(config))
        .connect(hostname.to_owned(), io)
        .await
}

fn derp_config(name: ServerName<'static>, roots: Arc<RootCertStore>) -> io::Result<ClientConfig> {
    let provider = Arc::new(default_provider());
    let webpki = WebPkiServerVerifier::builder_with_provider(roots, provider.clone())
        .build()
        .map_err(io::Error::other)?;
    Ok(ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(CertName { name, webpki }))
        .with_no_client_auth())
}

// Only substitute the reference name. WebPKI still performs every check,
// including signature verification for both TLS versions.
#[derive(Debug)]
struct CertName {
    name: ServerName<'static>,
    webpki: Arc<WebPkiServerVerifier>,
}

impl ServerCertVerifier for CertName {
    fn verify_server_cert(
        &self,
        end: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.webpki
            .verify_server_cert(end, chain, &self.name, ocsp, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.webpki.verify_tls12_signature(message, cert, signature)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.webpki.verify_tls13_signature(message, cert, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.webpki.supported_verify_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_rustls::{
        TlsAcceptor,
        rustls::{ServerConfig, pki_types::PrivateKeyDer},
    };

    #[tokio::test]
    async fn sni_is_the_node_but_only_the_certificate_name_is_accepted() {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["identity.example".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let server = ServerConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server));
        let mut roots = RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        for (name, valid) in [("identity.example", true), ("relay.example", false)] {
            let config =
                derp_config(ServerName::try_from(name).unwrap(), Arc::new(roots.clone())).unwrap();
            let (client, server) = tokio::io::duplex(64 * 1024);
            let connector = TlsConnector::from(Arc::new(config));
            let (client, server) = tokio::join!(
                connector.connect(ServerName::try_from("relay.example").unwrap(), client),
                acceptor.accept(server),
            );
            assert_eq!(client.is_ok(), valid);
            if valid {
                assert_eq!(
                    server.unwrap().get_ref().1.server_name(),
                    Some("relay.example")
                );
            }
        }
    }
}
