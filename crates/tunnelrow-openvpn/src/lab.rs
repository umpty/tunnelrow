//! The other side, only for tests: a server without a network that says what it is told to say. It can be polite,
//! wrong or hostile.

use crate::channel::{ACK, CONTROL, RESET_CLIENT, RESET_CLIENT_OWN, RESET_SERVER};
use crate::data::{Cipher, Keys};
use crate::keys::{self, Block, Chosen};
use crate::session::PING;
use crate::wrap::{HEAD, Wrap};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ServerConfig, ServerConnection};
use std::io::{Read, Write};
use std::sync::Arc;
use tunnelrow_core::profile::{Digest, Hidden};
use zeroize::Zeroizing;

const SESSION: [u8; 8] = *b"a server";
const PIECE: usize = 1100;
const OLD: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];

/// Somebody who vouches, and a server that is vouched for. Made anew each time.
pub struct Papers {
    pub authority: String,
    /// With the one in between behind it, if there is one.
    pub certificate: String,
    pub key: String,
    /// A list of revoked certificates without the server, and one with it.
    pub lists: [String; 2],
    /// The same two about the one in between, from the top.
    pub above: [String; 2],
}

/// How the papers differ from those that are in order.
#[derive(Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each is one thing that is odd"
)]
pub struct Odd<'a> {
    /// Another authority signs the server.
    pub between: bool,
    /// The one at the top does not count any more.
    pub old_top: bool,
    /// The certificate does not say what it is for.
    pub no_purpose: bool,
    pub no_usage: bool,
    /// A second common name after the first.
    pub second_name: Option<&'a str>,
    pub mail: Option<&'a str>,
    /// The lists are from long ago.
    pub old_lists: bool,
}

impl Papers {
    pub fn new(server: &str) -> Self {
        Self::odd(server, &Odd::default())
    }

    pub fn odd(server: &str, odd: &Odd<'_>) -> Self {
        use rcgen::{
            BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose,
            IsCa, KeyPair, KeyUsagePurpose, SerialNumber,
        };
        let named = |name: &str| {
            let mut params = CertificateParams::default();
            params.distinguished_name.push(DnType::CommonName, name);
            params
        };
        let vouches = |name: &str| {
            let mut above = named(name);
            above.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            above.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            above
        };
        let key = || KeyPair::generate().expect("a key");
        let mut top = vouches("Nobody");
        if odd.old_top {
            top.not_before = rcgen::date_time_ymd(2000, 1, 1);
            top.not_after = rcgen::date_time_ymd(2001, 1, 1);
        }
        let top = CertifiedIssuer::self_signed(top, key()).expect("an authority");
        let serial = |number: u8| SerialNumber::from(vec![1, 2, number]);
        let mut below = named(server);
        if let Some(second) = odd.second_name {
            let name = DnType::CustomDnType(vec![2, 5, 4, 3]);
            below.distinguished_name.push(name, second);
        }
        if let Some(mail) = odd.mail {
            let name = DnType::CustomDnType(vec![1, 2, 840, 113_549, 1, 9, 1]);
            below.distinguished_name.push(name, mail);
        }
        below.serial_number = Some(serial(3));
        if !odd.no_purpose {
            below.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        }
        if !odd.no_usage {
            below.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        }
        let own = key();
        let above = lists(&top, &serial(2), odd.old_lists);
        let (certificate, lists) = if odd.between {
            let mut middle = vouches("Somebody");
            middle.serial_number = Some(serial(2));
            let middle = CertifiedIssuer::signed_by(middle, key(), &top).expect("an authority");
            let certificate = below.signed_by(&own, &middle).expect("a certificate");
            let lists = lists(&middle, &serial(3), odd.old_lists);
            (format!("{}{}", certificate.pem(), middle.pem()), lists)
        } else {
            let certificate = below.signed_by(&own, &top).expect("a certificate");
            (certificate.pem(), lists(&top, &serial(3), odd.old_lists))
        };
        Self {
            authority: top.pem(),
            certificate,
            key: own.serialize_pem(),
            lists,
            above,
        }
    }
}

/// What a server has.
pub struct Setup<'a> {
    pub certificate: &'a str,
    pub key: &'a str,
    pub hidden: Option<(Hidden, &'a str)>,
    /// What it answers to a client that asks for its options.
    pub push: &'a str,
    /// It knows nothing newer than TLS 1.2.
    pub old: bool,
}

pub struct Server {
    config: Arc<ServerConfig>,
    hidden: Option<(Hidden, String)>,
    push: String,
    client: Option<Client>,
    /// Packets that came out of the tunnel.
    pub packets: Vec<Vec<u8>>,
    /// What the client said about itself: options, name, password and the rest.
    pub said: Vec<String>,
    /// Bytes that it says right after the agreement instead of a proper answer.
    pub nonsense: Option<Vec<u8>>,
    /// It says nothing at all.
    pub asleep: bool,
}

struct Client {
    wrap: Wrap,
    session: [u8; 8],
    tls: ServerConnection,
    next: u32,
    expected: u32,
    chosen: Option<Chosen>,
    keys: Option<Keys>,
    records: Vec<u8>,
}

fn turned(block: &Block) -> Block {
    let mut other = block.clone();
    other.rotate_left(keys::KEYS / 2);
    other
}

fn cut(bytes: &[u8]) -> Option<(String, &[u8])> {
    let (length, rest) = bytes.split_first_chunk::<2>()?;
    let (text, rest) = rest.split_at_checked(usize::from(u16::from_be_bytes(*length)))?;
    let text = String::from_utf8_lossy(text)
        .trim_end_matches('\0')
        .to_owned();
    Some((text, rest))
}

impl Server {
    pub fn new(setup: &Setup<'_>) -> Self {
        let chain = CertificateDer::pem_slice_iter(setup.certificate.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .expect("a certificate");
        let key = PrivateKeyDer::from_pem_slice(setup.key.as_bytes()).expect("a key");
        #[expect(deprecated, reason = "the client has the same one")]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(if setup.old {
                OLD
            } else {
                rustls::DEFAULT_VERSIONS
            })
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .expect("a pair");
        Self {
            config: Arc::new(config),
            hidden: setup.hidden.map(|(hidden, key)| (hidden, key.to_owned())),
            push: setup.push.to_owned(),
            client: None,
            packets: Vec::new(),
            said: Vec::new(),
            nonsense: None,
            asleep: false,
        }
    }

    /// Takes a datagram and gives those that go back.
    pub fn take(&mut self, data: &[u8]) -> Vec<Vec<u8>> {
        if self.asleep {
            return Vec::new();
        }
        let kind = data.first().map_or(0, |first| first >> 3);
        if matches!(kind, 6 | 9) {
            let keys = self.client.as_mut().and_then(|client| client.keys.as_mut());
            let Some((keys, packet)) = keys.and_then(|keys| {
                let packet = keys.open(data)?;
                Some((keys, packet))
            }) else {
                return Vec::new();
            };
            if packet == PING {
                return keys.seal(&PING).into_iter().collect();
            }
            self.packets.push(packet);
            return Vec::new();
        }
        if matches!(kind, RESET_CLIENT | RESET_CLIENT_OWN) {
            let hidden = self
                .hidden
                .as_ref()
                .map(|(hidden, key)| (*hidden, key.as_str()));
            let mut wrap = Wrap::new(hidden, Digest::Sha1).expect("a key");
            wrap.turn();
            let Some(message) = wrap.open(data) else {
                return Vec::new();
            };
            self.said.clear();
            let mut client = Client {
                wrap,
                session: message.session,
                tls: ServerConnection::new(Arc::clone(&self.config)).expect("a server"),
                next: 0,
                expected: 1,
                chosen: None,
                keys: None,
                records: Vec::new(),
            };
            let back = client.send(RESET_SERVER, &[], Some(0));
            self.client = Some(client);
            return vec![back];
        }
        self.control(data).unwrap_or_default()
    }

    fn control(&mut self, data: &[u8]) -> Option<Vec<Vec<u8>>> {
        let client = self.client.as_mut()?;
        let message = client.wrap.open(data)?;
        let (count, rest) = message.body.split_first()?;
        let skip = usize::from(*count) * 4 + if *count > 0 { 8 } else { 0 };
        let rest = rest.get(skip..)?;
        if message.kind == ACK {
            return Some(Vec::new());
        }
        let (number, payload) = rest.split_first_chunk::<4>()?;
        let number = u32::from_be_bytes(*number);
        if number == client.expected {
            client.expected += 1;
            client.records.extend(payload);
        }
        let mut back = vec![client.acknowledge(number)];
        let records = std::mem::take(&mut client.records);
        let mut left = records.as_slice();
        while !left.is_empty() {
            client.tls.read_tls(&mut left).ok()?;
            client.tls.process_new_packets().ok()?;
        }
        let mut plain = Vec::new();
        let _ = client.tls.reader().read_to_end(&mut plain);
        if !plain.is_empty() {
            let answer =
                client.answer(&plain, &self.push, &mut self.said, self.nonsense.as_deref())?;
            client.tls.writer().write_all(&answer).ok()?;
        }
        back.extend(client.flush());
        Some(back)
    }

    /// Says a text to the client, such as that it has to leave.
    pub fn say(&mut self, text: &str) -> Vec<Vec<u8>> {
        self.mumble(&format!("{text}\0"))
    }

    /// Says a text that has no end.
    pub fn mumble(&mut self, text: &str) -> Vec<Vec<u8>> {
        let Some(client) = self.client.as_mut() else {
            return Vec::new();
        };
        let _ = client.tls.writer().write_all(text.as_bytes());
        client.flush()
    }

    /// Says that the messages of another session arrived.
    pub fn confuse(&mut self) -> Option<Vec<u8>> {
        Some(self.client.as_mut()?.confuse())
    }

    /// Sends a packet into the tunnel.
    pub fn send(&mut self, packet: &[u8]) -> Option<Vec<u8>> {
        self.client.as_mut()?.keys.as_mut()?.seal(packet)
    }
}

impl Client {
    /// Says that everything of another session arrived.
    fn confuse(&mut self) -> Vec<u8> {
        let mut head = [0; HEAD];
        head[0] = ACK << 3;
        head[1..].copy_from_slice(&SESSION);
        let mut body = vec![4];
        for number in 0..4_u32 {
            body.extend(number.to_be_bytes());
        }
        body.extend(b"other one");
        body.truncate(1 + 16 + 8);
        self.wrap.seal(head, &body, 1)
    }

    fn send(&mut self, kind: u8, payload: &[u8], acknowledges: Option<u32>) -> Vec<u8> {
        let mut head = [0; HEAD];
        head[0] = kind << 3;
        head[1..].copy_from_slice(&SESSION);
        let mut body = Vec::new();
        match acknowledges {
            Some(number) => {
                body.push(1);
                body.extend(number.to_be_bytes());
                body.extend(self.session);
            }
            None => body.push(0),
        }
        if kind != ACK {
            body.extend(self.next.to_be_bytes());
            body.extend(payload);
            self.next += 1;
        }
        self.wrap.seal(head, &body, 1)
    }

    fn acknowledge(&mut self, number: u32) -> Vec<u8> {
        self.send(ACK, &[], Some(number))
    }

    fn flush(&mut self) -> Vec<Vec<u8>> {
        let mut bytes = Vec::new();
        while self.tls.wants_write() {
            if self.tls.write_tls(&mut bytes).is_err() {
                break;
            }
        }
        bytes
            .chunks(PIECE)
            .map(|piece| self.send(CONTROL, piece, None))
            .collect()
    }

    fn answer(
        &mut self,
        plain: &[u8],
        push: &str,
        said: &mut Vec<String>,
        nonsense: Option<&[u8]>,
    ) -> Option<Vec<u8>> {
        if self.chosen.is_some() {
            let text = String::from_utf8_lossy(plain)
                .trim_end_matches('\0')
                .to_owned();
            let asks = text == "PUSH_REQUEST";
            said.push(text);
            return Some(if asks {
                [push.as_bytes(), &[0]].concat()
            } else {
                Vec::new()
            });
        }
        let rest = plain.strip_prefix(&[0, 0, 0, 0, 2])?;
        let (secret, rest) = rest.split_first_chunk::<48>()?;
        let (first, rest) = rest.split_first_chunk::<32>()?;
        let (second, mut rest) = rest.split_first_chunk::<32>()?;
        for _ in 0..4 {
            let (text, left) = cut(rest)?;
            said.push(text);
            rest = left;
        }
        let chosen = Chosen {
            secret: Zeroizing::new(*secret),
            first: *first,
            second: *second,
        };
        let (mine, own) = ([[7; 32], [9; 32]], &SESSION);
        let block = keys::agree(&chosen, (&mine[0], &mine[1]), (&self.session, own));
        self.keys = Keys::new(&turned(&block), Cipher::Gcm256, Digest::Sha1, 0, Some(0));
        self.chosen = Some(chosen);
        if let Some(nonsense) = nonsense {
            return Some(nonsense.to_vec());
        }
        let options = b"V4,dev-type tun,cipher AES-256-GCM\0";
        let length = u16::try_from(options.len()).ok()?.to_be_bytes();
        Some([&[0, 0, 0, 0, 2][..], &mine[0], &mine[1], &length, options].concat())
    }
}

fn lists<S: rcgen::SigningKey>(
    issuer: &rcgen::Issuer<'_, S>,
    serial: &rcgen::SerialNumber,
    old: bool,
) -> [String; 2] {
    let revoked = rcgen::RevokedCertParams {
        serial_number: serial.clone(),
        revocation_time: rcgen::date_time_ymd(2020, 1, 1),
        reason_code: None,
        invalidity_date: None,
    };
    [Vec::new(), vec![revoked]].map(|revoked_certs| {
        let list = rcgen::CertificateRevocationListParams {
            this_update: rcgen::date_time_ymd(2020, 1, 1),
            next_update: rcgen::date_time_ymd(if old { 2021 } else { 2120 }, 1, 1),
            crl_number: rcgen::SerialNumber::from(vec![1]),
            issuing_distribution_point: None,
            revoked_certs,
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        };
        list.signed_by(issuer)
            .and_then(|list| list.pem())
            .expect("a list")
    })
}

/// What the options of a server come to, for tests that try all of them.
pub fn pushed(options: &str) -> tunnelrow_core::profile::Offer {
    let options: Vec<String> = options.split(',').map(str::to_owned).collect();
    crate::push::Pushed::of_file(&options)
}

pub fn unpacked(data: &[u8], most: usize) -> Option<Vec<u8>> {
    crate::lzo::open(data, most)
}
