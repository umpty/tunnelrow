//! Whether the server is the right one, and how this client shows who it is.

use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, TrustAnchor, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use std::fmt::Write;
use std::sync::Arc;
use tunnelrow_core::kind::Fingerprint;
use tunnelrow_core::profile::{By, OpenVpn, ServerName as ExpectedName};
use webpki::{EndEntityCert, KeyUsage, anchor_from_trusted_cert};

/// The number of the purpose "for servers" in a certificate, 1.3.6.1.5.5.7.3.1.
const FOR_SERVERS: &[u8] = &[43, 6, 1, 5, 5, 7, 3, 1];

#[derive(Debug)]
struct Judge {
    anchors: Vec<TrustAnchor<'static>>,
    fingerprints: Vec<Fingerprint>,
    name: Option<ExpectedName>,
    server_only: bool,
    provider: Arc<CryptoProvider>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum BadCertificate {
    #[error("the certificate that vouches for the server cannot be read")]
    Authority,
    #[error("the certificate of this client cannot be read")]
    Own,
    #[error("the private key cannot be read")]
    Key,
    #[error("the private key has a passphrase, which is not supported yet")]
    Locked,
    #[error("the certificate of this client and its key cannot be used: {0}")]
    Unusable(String),
}

fn wrong(text: impl Into<String>) -> rustls::Error {
    rustls::Error::General(text.into())
}

fn print(certificate: &CertificateDer<'_>) -> Option<Fingerprint> {
    let digest = ring::digest::digest(&ring::digest::SHA256, certificate);
    let mut text = String::new();
    for byte in digest.as_ref() {
        let _ = write!(text, "{byte:02x}");
    }
    Fingerprint::try_from(text).ok()
}

/// The name that a certificate is made out to.
fn subject(certificate: &CertificateDer<'_>, whole: bool) -> Option<String> {
    let (_, certificate) = x509_parser::parse_x509_certificate(certificate).ok()?;
    if whole {
        return Some(certificate.subject().to_string());
    }
    let name = certificate
        .subject()
        .iter_common_name()
        .next()?
        .as_str()
        .ok()?;
    Some(name.to_owned())
}

impl ServerCertVerifier for Judge {
    fn verify_server_cert(
        &self,
        certificate: &CertificateDer<'_>,
        between: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if !self.fingerprints.is_empty()
            && !print(certificate).is_some_and(|print| self.fingerprints.contains(&print))
        {
            return Err(wrong(
                "the certificate of the server is not the one that the file names",
            ));
        }
        if !self.anchors.is_empty() {
            let usage = if self.server_only {
                KeyUsage::required(FOR_SERVERS)
            } else {
                // A certificate for clients says so, and is not taken for a server either way.
                KeyUsage::server_auth()
            };
            let end =
                EndEntityCert::try_from(certificate).map_err(|error| wrong(refused(&error)))?;
            let algorithms = self.provider.signature_verification_algorithms.all;
            end.verify_for_usage(algorithms, &self.anchors, between, now, usage, None, None)
                .map_err(|error| wrong(refused(&error)))?;
        }
        if let Some(ExpectedName { text: wanted, by }) = &self.name {
            let name = subject(certificate, *by == By::Subject).unwrap_or_default();
            let fits = match by {
                By::Prefix => name.starts_with(wanted.as_str()),
                By::Name | By::Subject => name == *wanted,
            };
            if !fits {
                return Err(wrong(format!(
                    "the server is \"{}\" and not \"{wanted}\"",
                    tunnelrow_core::text::shown(&name)
                )));
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls12_signature(message, certificate, signed, algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls13_signature(message, certificate, signed, algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn refused(error: &webpki::Error) -> String {
    use webpki::Error;
    match error {
        Error::UnknownIssuer => {
            "the certificate of the server is not from who should vouch for it".to_owned()
        }
        Error::CertExpired { .. } => "the certificate of the server has expired".to_owned(),
        Error::CertNotValidYet { .. } => {
            "the certificate of the server is not valid yet. Is the clock of this machine right?"
                .to_owned()
        }
        Error::RequiredEkuNotFoundContext(_) => "the certificate is not one for servers".to_owned(),
        other => format!("the certificate of the server cannot be used: {other}"),
    }
}

pub(crate) fn config(
    profile: &OpenVpn,
    key: Option<&str>,
) -> Result<Arc<ClientConfig>, BadCertificate> {
    let mut anchors = Vec::new();
    for certificate in CertificateDer::pem_slice_iter(profile.authorities.as_bytes()) {
        let certificate = certificate.map_err(|_| BadCertificate::Authority)?;
        let anchor =
            anchor_from_trusted_cert(&certificate).map_err(|_| BadCertificate::Authority)?;
        anchors.push(anchor.to_owned());
    }
    if anchors.is_empty() && profile.fingerprints.is_empty() {
        return Err(BadCertificate::Authority);
    }
    #[expect(
        deprecated,
        reason = "the other one is a large library in C, and the servers do not know its new methods"
    )]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let judge = Judge {
        anchors,
        fingerprints: profile.fingerprints.clone(),
        name: profile.server_name.clone(),
        server_only: profile.server_only,
        provider: Arc::clone(&provider),
    };
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| BadCertificate::Unusable(error.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(judge));
    let mut config = match (&profile.certificate, key) {
        (Some(chain), Some(key)) => {
            let chain: Vec<_> = CertificateDer::pem_slice_iter(chain.as_bytes())
                .collect::<Result<_, _>>()
                .map_err(|_| BadCertificate::Own)?;
            if chain.is_empty() {
                return Err(BadCertificate::Own);
            }
            if key.contains("ENCRYPTED") {
                return Err(BadCertificate::Locked);
            }
            let key =
                PrivateKeyDer::from_pem_slice(key.as_bytes()).map_err(|_| BadCertificate::Key)?;
            builder
                .with_client_auth_cert(chain, key)
                .map_err(|error| BadCertificate::Unusable(error.to_string()))?
        }
        _ => builder.with_no_client_auth(),
    };
    config.enable_sni = false;
    config.resumption = Resumption::disabled();
    Ok(Arc::new(config))
}
