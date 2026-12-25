//! PagaLink: HTTPS and token connections share the same project trust policy.
use crate::{Error, Result};
use pagalink_gateway_tls::{Fingerprint, Review};

pub fn tls_config(
    host: &str,
    pin: Option<Fingerprint>,
    review: Option<Review>,
) -> Result<rustls::ClientConfig> {
    pagalink_gateway_tls::client(host, pin, review)
        .map_err(|_| Error::Transport(crate::TransportFailure::Tls))
}
