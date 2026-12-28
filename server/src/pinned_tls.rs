//! An HTTPS client that accepts exactly one pinned, self-signed server key,
//! for the project's registry service (ADR-0053): the SHA-256 of the
//! certificate's SubjectPublicKeyInfo equals the pin, and the certificate is
//! its own trust anchor, within its validity period, valid for server
//! authentication and names the host asked for. No system trust store, no
//! redirects, HTTP/1.1 only. The apps check the same way
//! (`docs/protocol/transport.md`).
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, RootCertStore, SignatureScheme};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::Duration;

/// The 32 bytes of a pin given as 64 lowercase hex digits.
pub fn parse_pin(pin: &str) -> Option<[u8; 32]> {
    if pin.len() != 64
        || !pin
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut bytes = [0u8; 32];
    for (at, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&pin[at * 2..at * 2 + 2], 16).ok()?;
    }
    Some(bytes)
}

#[derive(Debug)]
struct PinVerifier {
    pin: [u8; 32],
    provider: Arc<CryptoProvider>,
}

fn equal(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if !intermediates.is_empty() {
            // Exactly one self-signed leaf.
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        let leaf = webpki::EndEntityCert::try_from(end_entity)
            .map_err(|_| rustls::Error::InvalidCertificate(CertificateError::BadEncoding))?;
        let actual = Sha256::digest(leaf.subject_public_key_info().as_ref());
        if !equal(&actual, &self.pin) {
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        // The pinned leaf is its own trust anchor: webpki then checks the
        // self-signature, validity period, server-auth usage and host name.
        let mut roots = RootCertStore::empty();
        roots.add(end_entity.clone().into_owned())?;
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), self.provider.clone())
            .build()
            .map_err(|_| rustls::Error::General("verifier".into()))?
            .verify_server_cert(end_entity, &[], server_name, ocsp_response, now)
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// A client for one server whose TLS key is `pin` (64 lowercase hex
/// digits); each request sets its own time, `timeout` bounds them all.
pub fn client(pin: &str, timeout: Duration) -> Result<reqwest::Client, Box<dyn std::error::Error>> {
    Ok(builder(pin, timeout)?.build()?)
}

/// `client`, reaching the host `name` at `address` instead of where the
/// name leads (the port is the URL's): the same server by another way.
pub fn client_at(
    pin: &str,
    timeout: Duration,
    name: &str,
    address: std::net::SocketAddr,
) -> Result<reqwest::Client, Box<dyn std::error::Error>> {
    Ok(builder(pin, timeout)?.resolve(name, address).build()?)
}

fn builder(
    pin: &str,
    timeout: Duration,
) -> Result<reqwest::ClientBuilder, Box<dyn std::error::Error>> {
    let pin = parse_pin(pin).ok_or("a pin is 64 lowercase hex digits")?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = PinVerifier {
        pin,
        provider: provider.clone(),
    };
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(reqwest::Client::builder()
        .use_preconfigured_tls(config)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .http1_only()
        .timeout(timeout))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pin_is_64_lowercase_hex_digits() {
        assert_eq!(parse_pin(&"ab".repeat(32)), Some([0xab; 32]));
        assert_eq!(parse_pin(&"AB".repeat(32)), None);
        assert_eq!(parse_pin(&"ab".repeat(31)), None);
        assert_eq!(parse_pin(&format!("{}+1", "ab".repeat(31))), None);
        assert!(client("00", Duration::from_secs(1)).is_err());
    }
}
