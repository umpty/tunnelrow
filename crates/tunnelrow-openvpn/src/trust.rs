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
use x509_parser::certificate::X509Certificate;
use zeroize::Zeroizing;

/// Somebody at the top, and from when until when they count. The library below does not look at that.
#[derive(Debug)]
struct Authority {
    anchor: TrustAnchor<'static>,
    counts: [i64; 2],
}

#[derive(Debug)]
struct Judge {
    authorities: Vec<Authority>,
    /// Certificates of the file that are signed by somebody else. They only lead to the top.
    between: Vec<CertificateDer<'static>>,
    fingerprints: Vec<Fingerprint>,
    name: Option<ExpectedName>,
    server_only: bool,
    names_usage: bool,
    revoked: Vec<CertRevocationList<'static>>,
    provider: Arc<CryptoProvider>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum BadCertificate {
    #[error("<ca> is missing, the certificate that vouches for the server")]
    NoAuthority,
    #[error("the certificate that vouches for the server cannot be read")]
    Authority,
    #[error("the file holds no certificate that stands by itself, only some that others vouch for")]
    NoTop,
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

/// The short names that OpenSSL gives to the parts of a name.
const SHORT: [(&str, &str); 20] = [
    ("2.5.4.3", "CN"),
    ("2.5.4.4", "SN"),
    ("2.5.4.5", "serialNumber"),
    ("2.5.4.6", "C"),
    ("2.5.4.7", "L"),
    ("2.5.4.8", "ST"),
    ("2.5.4.9", "street"),
    ("2.5.4.10", "O"),
    ("2.5.4.11", "OU"),
    ("2.5.4.12", "title"),
    ("2.5.4.13", "description"),
    ("2.5.4.17", "postalCode"),
    ("2.5.4.41", "name"),
    ("2.5.4.42", "GN"),
    ("2.5.4.43", "initials"),
    ("2.5.4.46", "dnQualifier"),
    ("0.9.2342.19200300.100.1.1", "UID"),
    ("0.9.2342.19200300.100.1.25", "DC"),
    ("1.2.840.113549.1.9.1", "emailAddress"),
    ("1.2.840.113549.1.9.2", "unstructuredName"),
];

/// The name that a certificate is made out to: the whole of it as `OpenVPN` writes it, or the last common name.
fn subject(certificate: &X509Certificate<'_>, whole: bool) -> Option<String> {
    let subject = certificate.subject();
    if !whole {
        return Some(subject.iter_common_name().last()?.as_str().ok()?.to_owned());
    }
    let mut parts = Vec::new();
    for together in subject.iter() {
        let mut texts = Vec::new();
        for part in together.iter() {
            let number = part.attr_type().to_id_string();
            let short = SHORT.iter().find(|(known, _)| *known == number);
            let name = short.map_or(number.as_str(), |(_, short)| short);
            texts.push(format!("{name}={}", part.as_str().ok()?));
        }
        parts.push(texts.join(" + "));
    }
    Some(parts.join(", "))
}

/// Ways of signing that nobody trusts any more, by the numbers of MD5 and SHA-1 with RSA, DSA and curves.
const OLD_SIGNATURES: [&str; 5] = [
    "1.2.840.113549.1.1.4",
    "1.2.840.113549.1.1.5",
    "1.2.840.10040.4.3",
    "1.3.14.3.2.29",
    "1.2.840.10045.4.1",
];

/// Why a certificate is too weak, in words that say more than those of the library.
fn weak(certificate: &X509Certificate<'_>) -> Option<String> {
    use x509_parser::public_key::PublicKey;
    let signed = certificate.signature_algorithm.algorithm.to_id_string();
    if OLD_SIGNATURES.contains(&signed.as_str()) {
        return Some(
            "the certificate of the server is signed with SHA-1 or MD5, which is not safe any more"
                .to_owned(),
        );
    }
    match certificate.public_key().parsed() {
        Ok(PublicKey::RSA(key)) if key.key_size() < 2048 => Some(format!(
            "the key of the server has {} bits, and less than 2048 is not safe",
            key.key_size()
        )),
        _ => None,
    }
}

fn opened<'a>(certificate: &'a CertificateDer<'_>) -> Result<X509Certificate<'a>, rustls::Error> {
    x509_parser::parse_x509_certificate(certificate)
        .map(|(_, certificate)| certificate)
        .map_err(|_| wrong("the certificate of the server cannot be read"))
}

impl Judge {
    /// Whether somebody at the top vouches for the server today, over every step in between.
    fn vouched(
        &self,
        certificate: &CertificateDer<'_>,
        between: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<(), rustls::Error> {
        let seconds = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
        let anchors: Vec<TrustAnchor<'_>> = self
            .authorities
            .iter()
            .filter(|authority| (authority.counts[0]..=authority.counts[1]).contains(&seconds))
            .map(|authority| authority.anchor.clone())
            .collect();
        if anchors.is_empty() {
            return Err(wrong(
                "the certificate of who vouches for the server has expired, or does not count yet",
            ));
        }
        for one in std::iter::once(certificate).chain(between) {
            if let Some(problem) = weak(&opened(one)?) {
                return Err(wrong(problem));
            }
        }
        let between: Vec<CertificateDer<'_>> =
            self.between.iter().chain(between).cloned().collect();
        let end = EndEntityCert::try_from(certificate).map_err(|error| wrong(refused(&error)))?;
        let revoked: Vec<&CertRevocationList<'_>> = self.revoked.iter().collect();
        // As OpenVPN does: with a list, everybody on the way to the top has to be in the list of who signed them.
        let revocation = RevocationOptionsBuilder::new(&revoked).ok().map(|options| {
            options
                .with_depth(RevocationCheckDepth::Chain)
                .with_expiration_policy(ExpirationPolicy::Enforce)
                .build()
        });
        // A certificate that says what it is for is not taken for anything else. One that says nothing is looked at
        // below, because only the server itself has to be one "for servers".
        end.verify_for_usage(
            self.provider.signature_verification_algorithms.all,
            &anchors,
            &between,
            now,
            KeyUsage::server_auth(),
            revocation,
            None,
        )
        .map(drop)
        .map_err(|error| wrong(refused(&error)))
    }

    /// What the file wants to read in the certificate itself.
    fn is_as_expected(&self, certificate: &X509Certificate<'_>) -> Result<(), rustls::Error> {
        if self.server_only {
            let purposes = certificate.extended_key_usage().ok().flatten();
            if !purposes.is_some_and(|purposes| purposes.value.server_auth) {
                return Err(wrong(NOT_FOR_SERVERS));
            }
        }
        if self.names_usage && !matches!(certificate.key_usage(), Ok(Some(_))) {
            return Err(wrong(
                "the certificate of the server does not say what its key is for",
            ));
        }
        let Some(ExpectedName { text: wanted, by }) = &self.name else {
            return Ok(());
        };
        let name = subject(certificate, *by == By::Subject).unwrap_or_default();
        let fits = match by {
            By::Prefix => name.starts_with(wanted.as_str()),
            By::Name | By::Subject => name == *wanted,
        };
        if fits {
            return Ok(());
        }
        Err(wrong(format!(
            "the server is \"{}\" and not \"{wanted}\"",
            tunnelrow_core::text::shown(&name)
        )))
    }
}

const NOT_FOR_SERVERS: &str = "the certificate is not one for servers";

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
        if !self.authorities.is_empty() {
            self.vouched(certificate, between, now)?;
        }
        self.is_as_expected(&opened(certificate)?)?;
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
        Error::RequiredEkuNotFoundContext(_) => NOT_FOR_SERVERS.to_owned(),
        Error::UnknownRevocationStatus => {
            "there is no list of revoked certificates from everybody who vouches for the server"
                .to_owned()
        }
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
    let (mut authorities, mut between) = (Vec::new(), Vec::new());
    for certificate in CertificateDer::pem_slice_iter(profile.authorities.as_bytes()) {
        let certificate = certificate.map_err(|_| BadCertificate::Authority)?;
        let anchor = anchor_from_trusted_cert(&certificate)
            .map_err(|_| BadCertificate::Authority)?
            .to_owned();
        let read = opened(&certificate).map_err(|_| BadCertificate::Authority)?;
        // One that others vouch for is no top. Otherwise it would still count when those do not any more.
        if read.subject() == read.issuer() {
            let counts = [&read.validity().not_before, &read.validity().not_after];
            let counts = counts.map(x509_parser::time::ASN1Time::timestamp);
            authorities.push(Authority { anchor, counts });
        } else {
            between.push(certificate.into_owned());
        }
    }
    if authorities.is_empty() && !between.is_empty() {
        return Err(BadCertificate::NoTop);
    }
    if authorities.is_empty() && profile.fingerprints.is_empty() {
        if profile.authorities.trim().is_empty() {
            return Err(BadCertificate::NoAuthority);
        }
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
        authorities,
        between,
        fingerprints: profile.fingerprints.clone(),
        name: profile.server_name.clone(),
        server_only: profile.server_only,
        names_usage: profile.names_usage,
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
