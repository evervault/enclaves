mod cert_resolver;
#[cfg(test)]
pub(crate) mod test_certs;
mod tls_server;
pub mod trusted_cert_container;
pub use tls_server::*;

use std::sync::Arc;

use openssl::pkey::{PKeyRef, Private};
use tokio_rustls::rustls::crypto::aws_lc_rs::sign::any_ecdsa_type;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio_rustls::rustls::sign::{CertifiedKey, SigningKey};

/// Convert an OpenSSL ECDSA private key into a rustls signing key backed by aws-lc-rs.
pub(crate) fn ecdsa_signing_key(
    private_key: &PKeyRef<Private>,
) -> Result<Arc<dyn SigningKey>, crate::server::error::TlsError> {
    let pkcs8_der = private_key.private_key_to_pkcs8()?;
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_der));
    Ok(any_ecdsa_type(&key_der)?)
}

/// Build a rustls [`CertifiedKey`] from DER-encoded certificates and an OpenSSL ECDSA private key.
pub(crate) fn certified_key_from_der(
    cert_chain: Vec<Vec<u8>>,
    private_key: &PKeyRef<Private>,
) -> Result<CertifiedKey, crate::server::error::TlsError> {
    let signing_key = ecdsa_signing_key(private_key)?;
    let cert_chain = cert_chain.into_iter().map(CertificateDer::from).collect();
    Ok(CertifiedKey::new(cert_chain, signing_key))
}
