//! Whether the server is the right one, and how this client shows who it is.

use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{
    CertificateDer, CertificateRevocationListDer, PrivateKeyDer, PrivatePkcs1KeyDer,
    PrivateSec1KeyDer, ServerName, TrustAnchor, UnixTime,
};
use rustls::version::TLS13;
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme, SupportedProtocolVersion};
use std::fmt::Write;
use std::sync::Arc;
use tunnelrow_core::kind::Fingerprint;
use tunnelrow_core::profile::{By, OpenVpn, ServerName as ExpectedName};
use webpki::{
    CertRevocationList, EndEntityCert, ExpirationPolicy, KeyUsage, OwnedCertRevocationList,
    RevocationCheckDepth, RevocationOptionsBuilder, anchor_from_trusted_cert,
};
use zeroize::Zeroizing;

/// The number of the purpose "for servers" in a certificate, 1.3.6.1.5.5.7.3.1.
const FOR_SERVERS: &[u8] = &[43, 6, 1, 5, 5, 7, 3, 1];

#[derive(Debug)]
struct Judge {
    anchors: Vec<TrustAnchor<'static>>,
    fingerprints: Vec<Fingerprint>,
    name: Option<ExpectedName>,
    server_only: bool,
    revoked: Vec<CertRevocationList<'static>>,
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
    #[error("the list of revoked certificates cannot be read")]
    Revoked,
    #[error("the passphrase of the private key is wrong")]
    Passphrase,
    #[error("the private key is locked in a way that is not known")]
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
            let revoked: Vec<&CertRevocationList<'_>> = self.revoked.iter().collect();
            let revocation = RevocationOptionsBuilder::new(&revoked).ok().map(|options| {
                options
                    .with_depth(RevocationCheckDepth::EndEntity)
                    .with_expiration_policy(ExpirationPolicy::Enforce)
                    .build()
            });
            end.verify_for_usage(
                algorithms,
                &self.anchors,
                between,
                now,
                usage,
                revocation,
                None,
            )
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
        Error::CertRevoked => "the certificate of the server was revoked".to_owned(),
        Error::CrlExpired { .. } => "the list of revoked certificates is too old".to_owned(),
        other => format!("the certificate of the server cannot be used: {other}"),
    }
}

/// True when the key needs a passphrase.
pub(crate) fn is_locked(key: &str) -> bool {
    key.contains("ENCRYPTED")
}

/// Reads a private key, in the newer form or the older one of OpenSSL.
fn key(text: &str, passphrase: Option<&str>) -> Result<PrivateKeyDer<'static>, BadCertificate> {
    if !is_locked(text) {
        return PrivateKeyDer::from_pem_slice(text.as_bytes()).map_err(|_| BadCertificate::Key);
    }
    let passphrase = passphrase.ok_or(BadCertificate::Passphrase)?;
    if text.contains("BEGIN ENCRYPTED PRIVATE KEY") {
        // Tools write remarks around it, which the reader does not take.
        let start = text
            .find("-----BEGIN ENCRYPTED")
            .ok_or(BadCertificate::Key)?;
        let (_, document) = pkcs8::SecretDocument::from_pem(text[start..].trim_end())
            .map_err(|_| BadCertificate::Key)?;
        let locked = pkcs8::EncryptedPrivateKeyInfoRef::try_from(document.as_bytes())
            .map_err(|_| BadCertificate::Locked)?;
        let open = locked.decrypt(passphrase).map_err(|error| match error {
            pkcs8::Error::EncryptedPrivateKey(pkcs8::pkcs5::Error::DecryptFailed) => {
                BadCertificate::Passphrase
            }
            _ => BadCertificate::Locked,
        })?;
        return PrivateKeyDer::try_from(open.as_bytes().to_vec())
            .map_err(|_| BadCertificate::Passphrase);
    }
    old_key(text, passphrase)
}

/// The form with `DEK-Info`, whose key comes out of the passphrase through MD5.
fn old_key(text: &str, passphrase: &str) -> Result<PrivateKeyDer<'static>, BadCertificate> {
    use aes::cipher::block_padding::Pkcs7;
    use aes::cipher::{BlockModeDecrypt, KeyIvInit};
    use base64::Engine;
    use md5::{Digest, Md5};
    let locked = || BadCertificate::Locked;
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    let about = lines
        .iter()
        .find_map(|line| line.strip_prefix("DEK-Info:"))
        .ok_or_else(locked)?;
    let (cipher, iv) = about.trim().split_once(',').ok_or_else(locked)?;
    let digits = iv.trim().as_bytes().chunks(2);
    let iv: Vec<u8> = digits
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap_or_default(), 16))
        .collect::<Result<_, _>>()
        .map_err(|_| locked())?;
    let salt = iv.get(..8).ok_or_else(locked)?;
    let start = lines
        .iter()
        .position(|line| line.starts_with("-----BEGIN ") && line.ends_with("PRIVATE KEY-----"));
    let start = start.ok_or_else(locked)?;
    let kind = lines[start]
        .trim_start_matches("-----BEGIN ")
        .trim_end_matches(" PRIVATE KEY-----");
    let body: String = lines[start + 1..]
        .iter()
        .take_while(|line| !line.starts_with("-----END"))
        .filter(|line| !line.contains(':'))
        .copied()
        .collect();
    let body = base64::engine::general_purpose::STANDARD
        .decode(body)
        .map_err(|_| locked())?;
    let mut stretched = Zeroizing::new(Vec::new());
    let mut last = Zeroizing::new(Vec::new());
    while stretched.len() < 32 {
        let mut digest = Md5::new();
        digest.update(last.as_slice());
        digest.update(passphrase.as_bytes());
        digest.update(salt);
        last = Zeroizing::new(digest.finalize().to_vec());
        stretched.extend(last.iter());
    }
    let open = match cipher.trim() {
        "AES-128-CBC" => cbc::Decryptor::<aes::Aes128>::new_from_slices(&stretched[..16], &iv)
            .map_err(|_| locked())?
            .decrypt_padded_vec::<Pkcs7>(&body),
        "AES-192-CBC" => cbc::Decryptor::<aes::Aes192>::new_from_slices(&stretched[..24], &iv)
            .map_err(|_| locked())?
            .decrypt_padded_vec::<Pkcs7>(&body),
        "AES-256-CBC" => cbc::Decryptor::<aes::Aes256>::new_from_slices(&stretched[..32], &iv)
            .map_err(|_| locked())?
            .decrypt_padded_vec::<Pkcs7>(&body),
        "DES-EDE3-CBC" => cbc::Decryptor::<des::TdesEde3>::new_from_slices(&stretched[..24], &iv)
            .map_err(|_| locked())?
            .decrypt_padded_vec::<Pkcs7>(&body),
        _ => return Err(locked()),
    };
    let open = open.map_err(|_| BadCertificate::Passphrase)?;
    // A wrong passphrase can leave something that looks well padded. Every key begins like this.
    if open.first() != Some(&0x30) {
        return Err(BadCertificate::Passphrase);
    }
    match kind {
        "RSA" => Ok(PrivatePkcs1KeyDer::from(open).into()),
        "EC" => Ok(PrivateSec1KeyDer::from(open).into()),
        _ => Err(locked()),
    }
}

pub(crate) fn config(
    profile: &OpenVpn,
    private: Option<(&str, Option<&str>)>,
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
    let mut revoked = Vec::new();
    for list in CertificateRevocationListDer::pem_slice_iter(
        profile.revoked.as_deref().unwrap_or_default().as_bytes(),
    ) {
        let list = list.map_err(|_| BadCertificate::Revoked)?;
        let list = OwnedCertRevocationList::from_der(&list).map_err(|_| BadCertificate::Revoked)?;
        revoked.push(list.into());
    }
    if profile.revoked.is_some() && revoked.is_empty() {
        return Err(BadCertificate::Revoked);
    }
    let judge = Judge {
        revoked,
        anchors,
        fingerprints: profile.fingerprints.clone(),
        name: profile.server_name.clone(),
        server_only: profile.server_only,
        provider: Arc::clone(&provider),
    };
    let versions: &[&SupportedProtocolVersion] = if profile.newest_only {
        &[&TLS13]
    } else {
        rustls::DEFAULT_VERSIONS
    };
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(|error| BadCertificate::Unusable(error.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(judge));
    let mut config = match (&profile.certificate, private) {
        (Some(chain), Some((private, passphrase))) => {
            let chain: Vec<_> = CertificateDer::pem_slice_iter(chain.as_bytes())
                .collect::<Result<_, _>>()
                .map_err(|_| BadCertificate::Own)?;
            if chain.is_empty() {
                return Err(BadCertificate::Own);
            }
            let key = key(private, passphrase)?;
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
