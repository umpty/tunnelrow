//! A server that speaks the SSL VPN of a `FortiGate`, as far as the tests need it. Written after the description in
//! the comments of openconnect and what its own test server does. A real one can differ.

use crate::world::World;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig, ServerConnection};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

const LCP: u16 = 0xc021;
const IPCP: u16 = 0x8021;
const IP: u16 = 0x0021;
const MAGIC: u16 = 0x5050;
const TURN: Duration = Duration::from_millis(5);
const LARGEST: usize = 1 << 16;
/// Stands for the traffic of the user. It is in what the server sends by itself.
pub const MARK: &str = "PRIVATE-CONTENT-OF-THE-USER";

/// How a second step is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Second {
    Token,
    /// Without a code it waits for a phone, which always agrees here.
    Phone,
    Page,
}

/// What follows a wrong code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WrongCode {
    /// The sign-in is over, with an answer that has no words.
    Ends,
    /// The sign-in is over, with a line as for a wrong password.
    EndsWithLine,
    /// Another code is asked for, in the same sign-in.
    Asks,
}

/// When it wants its own program to look at the machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    InsteadOfSession,
    AfterSession,
}

/// How a server that means harm answers whoever only wants its page to sign in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trick {
    /// Sends on to another place on the web, or on this port.
    Elsewhere(&'static str, Option<u16>),
    Circles,
    ScriptInCircles,
    EndlessHead,
    EndlessBody,
}

/// A place where the traffic of the user could get into an error. Each happens in the first tunnel only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// Packets of data before the tunnel is agreed on, so many bytes of them.
    Early(usize),
    /// Data in place of a packet.
    Garbage,
    /// A length that is not that of the packet.
    WrongLength,
    /// A protocol that nobody knows.
    Strange,
    /// The tunnel ends with a text.
    Ends,
    /// An answer of a web server in place of the tunnel.
    Page,
    /// The line breaks in the middle of a packet.
    Half,
}

/// What the server does. A test changes it while it runs.
#[derive(Debug, Clone)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each is one fault that a test switches on"
)]
pub struct Manner {
    pub user: String,
    pub password: String,
    pub realm: String,
    pub second: Option<(Second, String)>,
    pub wrong_code: WrongCode,
    /// Asks for a code after a wrong password too, and refuses only then.
    pub hides_wrong_password: bool,
    /// A browser can sign in, and comes back with this ticket.
    pub ticket: Option<String>,
    /// Without it only a browser signs in.
    pub passwords: bool,
    pub needs_certificate: bool,
    pub checks_device: Option<Check>,
    /// Refuses a password with the whole page to sign in, and not with a line.
    pub refuses_with_page: bool,
    /// Takes nothing older than TLS 1.3. Otherwise it takes nothing newer than 1.2.
    pub new_tls: bool,
    pub refuses_tunnel: bool,
    pub networks: Vec<(&'static str, &'static str)>,
    pub excluded: Vec<(&'static str, &'static str)>,
    /// Cuts the line when a password comes, without an answer.
    pub hangs_up_on_password: bool,
    /// Takes a password and gives no answer to it.
    pub keeps_waiting: bool,
    /// Cuts the line as soon as the client ends the inner protocol, and does not wait for it to do so.
    pub hangs_up_at_the_end: bool,
    pub trick: Option<Trick>,
    /// So many connections break before the server says anything.
    pub breaks: usize,
    /// Every length of time that it names.
    pub time: &'static str,
    /// The domains that it names, each with this server for all of them.
    pub domains: String,
    /// So many more networks than the ones it names, and as many exceptions.
    pub more_networks: usize,
    /// Reads and answers nothing. The connections of that time stay open and silent, also afterwards.
    pub stalled: bool,
    /// Its certificate is only good for clients.
    pub for_clients: bool,
    /// Why it refuses a password.
    pub refusal: &'static str,
    /// What it does with [`MARK`] in it.
    pub fault: Option<Fault>,
    /// Writes what it was told into its answers, where a log could hold it.
    pub repeats: bool,
}

impl Default for Manner {
    fn default() -> Self {
        Self {
            user: "eva".to_owned(),
            password: "right & s\u{e4}fe".to_owned(),
            realm: String::new(),
            second: None,
            wrong_code: WrongCode::Ends,
            hides_wrong_password: false,
            ticket: Some("ticket-1".to_owned()),
            passwords: true,
            needs_certificate: false,
            checks_device: None,
            refuses_with_page: false,
            new_tls: true,
            refuses_tunnel: false,
            networks: vec![
                ("10.9.0.0", "255.255.0.0"),
                ("198.51.100.0", "255.255.255.0"),
            ],
            excluded: vec![("10.9.5.0", "255.255.255.0")],
            hangs_up_on_password: false,
            keeps_waiting: false,
            hangs_up_at_the_end: false,
            trick: None,
            breaks: 0,
            time: "300",
            domains: "corp.example".to_owned(),
            more_networks: 0,
            stalled: false,
            for_clients: false,
            refusal: "sslvpn_login_permission_denied",
            fault: None,
            repeats: false,
        }
    }
}

pub struct State {
    pub manner: Manner,
    pub world: World,
    /// How often a password, a code or a ticket came.
    pub tried: usize,
    /// How often a password came.
    pub passwords: usize,
    /// The sessions that are valid.
    pub sessions: Vec<String>,
    /// How many tunnels were opened.
    pub tunnels: usize,
    pub goodbyes: usize,
    /// The packets that came out of the tunnel.
    pub packets: usize,
    pub address: Ipv4Addr,
    /// How many connections came.
    pub connections: usize,
    pub requests: usize,
    /// How many connections are open now.
    pub open: usize,
    made: usize,
    /// Whether it waits for a code, and if the password before it was right.
    second_step: Option<bool>,
    cut: usize,
}

/// A running server. It stops when this is dropped.
pub struct Gate {
    pub address: SocketAddr,
    /// The SHA-256 of its certificate, in hexadecimal digits.
    pub fingerprint: Mutex<String>,
    state: Arc<Mutex<State>>,
    settings: Arc<Mutex<Arc<ServerConfig>>>,
    open: Arc<AtomicBool>,
}

/// A certificate and its key, both in PEM.
pub struct Client {
    pub certificate: String,
    pub key: String,
}

fn certificate(
    place: IpAddr,
    for_clients: bool,
) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let mut wish =
        rcgen::CertificateParams::new(vec!["gate.example.com".to_owned(), place.to_string()])
            .expect("a name");
    wish.extended_key_usages = vec![if for_clients {
        rcgen::ExtendedKeyUsagePurpose::ClientAuth
    } else {
        rcgen::ExtendedKeyUsagePurpose::ServerAuth
    }];
    let pair = rcgen::KeyPair::generate().expect("a key");
    let made = wish.self_signed(&pair).expect("a certificate");
    let key = PrivateKeyDer::try_from(pair.serialize_der()).expect("a key");
    (made.der().clone(), key)
}

fn settings(
    place: IpAddr,
    trusted: &CertificateDer<'static>,
    manner: &Manner,
) -> (Arc<ServerConfig>, String) {
    let (own, key) = certificate(place, manner.for_clients);
    let digest = ring::digest::digest(&ring::digest::SHA256, &own);
    let fingerprint = digest
        .as_ref()
        .iter()
        .fold(String::new(), |text, byte| format!("{text}{byte:02x}"));
    #[expect(
        deprecated,
        reason = "enough for a server of the tests, and needs no other compiler"
    )]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(trusted.clone()).expect("a root");
    let clients =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .allow_unauthenticated()
            .build()
            .expect("a verifier");
    let version = if manner.new_tls {
        &rustls::version::TLS13
    } else {
        &rustls::version::TLS12
    };
    let settings = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[version])
        .expect("versions")
        .with_client_cert_verifier(clients)
        .with_single_cert(vec![own], key)
        .expect("settings");
    (Arc::new(settings), fingerprint)
}

impl Gate {
    /// Listens on this machine. The client is one that the server knows.
    pub fn open(manner: Manner) -> io::Result<(Self, Client)> {
        Self::open_at(manner, (Ipv4Addr::LOCALHOST, 0).into())
    }

    pub fn open_at(manner: Manner, place: SocketAddr) -> io::Result<(Self, Client)> {
        let made = rcgen::generate_simple_self_signed(vec!["client".to_owned()])
            .map_err(io::Error::other)?;
        let client = Client {
            certificate: made.cert.pem(),
            key: made.signing_key.serialize_pem(),
        };
        let trusted = made.cert.der().clone();
        let (first, fingerprint) = settings(place.ip(), &trusted, &manner);
        let listener = TcpListener::bind(place)?;
        listener.set_nonblocking(true)?;
        let mut world = World::new(&["10.9.0.2", "10.9.0.3"]);
        world.name("intranet.corp.example", "10.9.0.7");
        world.name("host.one.example", "10.9.0.8");
        let gate = Self {
            address: listener.local_addr()?,
            fingerprint: Mutex::new(fingerprint),
            state: Arc::new(Mutex::new(State {
                manner,
                world,
                tried: 0,
                passwords: 0,
                sessions: Vec::new(),
                tunnels: 0,
                goodbyes: 0,
                packets: 0,
                address: Ipv4Addr::new(10, 9, 0, 2),
                connections: 0,
                requests: 0,
                open: 0,
                made: 0,
                second_step: None,
                cut: 0,
            })),
            settings: Arc::new(Mutex::new(first)),
            open: Arc::new(AtomicBool::new(true)),
        };
        let (open, state) = (Arc::clone(&gate.open), Arc::clone(&gate.state));
        let current = Arc::clone(&gate.settings);
        thread::spawn(move || {
            while open.load(Ordering::Relaxed) {
                let Ok((stream, _)) = listener.accept() else {
                    thread::sleep(TURN);
                    continue;
                };
                let settings = Arc::clone(&current.lock().unwrap_or_else(PoisonError::into_inner));
                let (open, state) = (Arc::clone(&open), Arc::clone(&state));
                thread::spawn(move || {
                    let lock = || state.lock().unwrap_or_else(PoisonError::into_inner);
                    lock().open += 1;
                    talk(stream, settings, &state, &open);
                    lock().open -= 1;
                });
            }
        });
        Ok((gate, client))
    }

    pub fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// From now on it shows another certificate.
    pub fn change_certificate(&self) {
        let place = self.address.ip();
        let (settings, fingerprint) =
            settings(place, &certificate(place, false).0, &self.state().manner);
        *self.settings.lock().unwrap_or_else(PoisonError::into_inner) = settings;
        *self
            .fingerprint
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = fingerprint;
    }

    fn show(&self, directory: &str) -> io::Result<()> {
        let bad = |error: rustls::Error| io::Error::other(error);
        let file = |name: &str| format!("{directory}/{name}");
        let own = CertificateDer::from_pem_file(file("cert.pem")).map_err(io::Error::other)?;
        let key = PrivateKeyDer::from_pem_file(file("key.pem")).map_err(io::Error::other)?;
        #[expect(
            deprecated,
            reason = "enough for a server of the tests, and needs no other compiler"
        )]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let settings = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(bad)?
            .with_no_client_auth()
            .with_single_cert(vec![own], key)
            .map_err(bad)?;
        *self.settings.lock().unwrap_or_else(PoisonError::into_inner) = Arc::new(settings);
        Ok(())
    }

    /// Cuts all connections. The sessions stay valid.
    pub fn cut(&self) {
        self.state().cut += 1;
    }

    /// Does what one line of a live test says. False when it knows no such order.
    pub fn obey(&self, order: &str) -> bool {
        let (word, rest) = order.split_once(' ').unwrap_or((order, ""));
        match word {
            "cut" => self.cut(),
            "expire" => self.expire(),
            "certificate" => self.change_certificate(),
            "code" if !rest.is_empty() => {
                self.state().manner.second = Some((Second::Token, rest.to_owned()));
            }
            "code" => self.state().manner.second = None,
            "passwords" => self.state().manner.passwords = rest == "yes",
            "password" => rest.clone_into(&mut self.state().manner.password),
            "slow" => self.state().manner.keeps_waiting = true,
            "fast" => self.state().manner.keeps_waiting = false,
            "stall" => self.state().manner.stalled = true,
            "go" => self.state().manner.stalled = false,
            "domains" => rest.clone_into(&mut self.state().manner.domains),
            // A certificate and a key that somebody else made, both in PEM.
            "shows" => return self.show(rest).is_ok(),
            "clients" => {
                self.state().manner.for_clients = rest == "yes";
                self.change_certificate();
            }
            "everything" => self.state().manner.networks.clear(),
            _ => return false,
        }
        true
    }

    /// What a live test wants to know about the sessions.
    pub fn tale(&self) -> String {
        let state = self.state();
        format!(
            "gate tried {} sessions {} tunnels {} goodbyes {}",
            state.tried,
            state.sessions.len(),
            state.tunnels,
            state.goodbyes
        )
    }

    /// Ends all sessions, as at the end of the working day.
    pub fn expire(&self) {
        let mut state = self.state();
        state.sessions.clear();
        state.cut += 1;
    }
}

impl Drop for Gate {
    fn drop(&mut self) {
        self.open.store(false, Ordering::Relaxed);
    }
}

struct Talk {
    known: bool,
    waiting: Vec<u8>,
    tunnel: bool,
    /// The line is cut after what is said now.
    over: bool,
}

/// What a server sends in place of a tunnel, or before it, and whether the line stays.
fn broken(fault: Fault) -> (Vec<u8>, bool) {
    let from = SocketAddr::from(([10, 9, 0, 7], 7));
    let to = SocketAddr::from(([10, 9, 0, 2], 4000));
    let text = MARK.repeat(1000 / MARK.len());
    let packet = tunnelrow_core::packet::datagram(from, to, text.as_bytes()).unwrap_or_default();
    let begin = frame(LCP, &message(1, 1, &[]));
    match fault {
        Fault::Early(bytes) => {
            let mut early = Vec::new();
            while early.len() < bytes {
                early.extend(frame(IP, &packet));
            }
            (early.into_iter().chain(begin).collect(), true)
        }
        Fault::Garbage => (text.into_bytes(), true),
        Fault::WrongLength => {
            let mut wrong = frame(IP, &packet);
            wrong[1] = wrong[1].wrapping_add(9);
            ([begin, wrong].concat(), true)
        }
        Fault::Strange => (
            [
                begin,
                frame(0x4021, text.as_bytes()),
                frame(LCP, text.as_bytes()),
            ]
            .concat(),
            true,
        ),
        Fault::Ends => (
            [begin, frame(LCP, &message(5, 9, text.as_bytes()))].concat(),
            true,
        ),
        Fault::Page => (
            page(
                &format!("200 {MARK}"),
                &format!("X: {MARK}\r\n{MARK}\r\n"),
                &text,
            ),
            false,
        ),
        Fault::Half => ([begin, frame(IP, &packet)[..500].to_vec()].concat(), false),
    }
}

fn was_aborted(stream: &TcpStream) -> bool {
    let looked = stream.peek(&mut [0]);
    looked.is_err_and(|error| error.kind() == io::ErrorKind::ConnectionReset)
}

fn talk(
    mut stream: TcpStream,
    settings: Arc<ServerConfig>,
    state: &Mutex<State>,
    open: &AtomicBool,
) {
    let Ok(mut tls) = ServerConnection::new(settings) else {
        return;
    };
    let lock = || state.lock().unwrap_or_else(PoisonError::into_inner);
    let started = {
        let mut state = lock();
        state.connections += 1;
        if state.manner.breaks > 0 {
            state.manner.breaks -= 1;
            let _ = stream.write_all(b"this is not TLS");
            return;
        }
        state.cut
    };
    let mut talk = Talk {
        known: false,
        waiting: Vec::new(),
        tunnel: false,
        over: false,
    };
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(TURN));
    let mut buffer = vec![0; LARGEST];
    let mut stalled = false;
    while open.load(Ordering::Relaxed) && lock().cut == started {
        stalled |= lock().manner.stalled;
        if stalled {
            if was_aborted(&stream) {
                return;
            }
            thread::sleep(TURN);
            continue;
        }
        match stream.read(&mut buffer) {
            Ok(0) => return,
            Ok(length) => {
                let mut data = &buffer[..length];
                while !data.is_empty() {
                    if tls.read_tls(&mut data).is_err() || tls.process_new_packets().is_err() {
                        let _ = tls.write_tls(&mut stream);
                        return;
                    }
                    let mut part = Vec::new();
                    let _ = tls.reader().read_to_end(&mut part);
                    talk.waiting.extend(part);
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            Err(_) => return,
        }
        talk.known = tls.peer_certificates().is_some();
        let mut state = lock();
        let trick = state.manner.trick;
        let (mut answer, going) = talk.turn(&mut state);
        drop(state);
        let more = match trick {
            Some(Trick::EndlessHead) => "X-More: ".to_owned() + &"more".repeat(1000) + "\r\n",
            Some(Trick::EndlessBody) => "fa0\r\n".to_owned() + &"more".repeat(1000) + "\r\n",
            _ => String::new(),
        };
        if !more.is_empty() && !answer.is_empty() {
            loop {
                if tls.writer().write_all(&answer).is_err() {
                    return;
                }
                while tls.wants_write() {
                    if tls.write_tls(&mut stream).is_err() {
                        return;
                    }
                }
                answer = more.clone().into_bytes();
            }
        }
        for part in answer.chunks(1 << 14) {
            if tls.writer().write_all(part).is_err() {
                return;
            }
            while tls.wants_write() {
                if tls.write_tls(&mut stream).is_err() {
                    return;
                }
            }
        }
        while tls.wants_write() {
            if tls.write_tls(&mut stream).is_err() {
                return;
            }
        }
        if !going {
            tls.send_close_notify();
            let _ = tls.write_tls(&mut stream);
            return;
        }
    }
}

/// Both ways to sign in on one page, with every word in it that could be mistaken for an answer.
fn sign_in_page(state: &State) -> String {
    let browser = if state.manner.ticket.is_some() {
        "<a href=\"/remote/saml/start\" id=\"saml_login_bn\">Single Sign-On</a><input type=\"hidden\" name=\"saml_login_id\"><input type=\"hidden\" name=\"saml_login\" value=\"1\">"
    } else {
        ""
    };
    format!(
        "<!DOCTYPE html><html><head><title>Please Login</title><script>var fgt_lang = {{\"sslvpn_login_permission_denied\": \"Permission denied\", \"hostcheck\": \"/remote/hostcheck_install\"}};</script></head>\n\
         <body class=\"sslvpn\"><form action=\"/remote/logincheck\" method=\"post\"><input name=\"username\"><input type=\"password\" name=\"credential\">{browser}</form></body></html>"
    )
}

fn page(status: &str, more: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\n{more}Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn frame(protocol: u16, data: &[u8]) -> Vec<u8> {
    let length = u16::try_from(data.len() + 4).unwrap_or(0);
    let mut frame = Vec::with_capacity(data.len() + 10);
    for number in [length + 6, MAGIC, length, 0xff03, protocol] {
        frame.extend(number.to_be_bytes());
    }
    frame.extend(data);
    frame
}

fn message(code: u8, id: u8, data: &[u8]) -> Vec<u8> {
    let mut message = vec![code, id];
    message.extend(u16::try_from(data.len() + 4).unwrap_or(0).to_be_bytes());
    message.extend(data);
    message
}

fn field(form: &str, name: &str) -> Option<String> {
    let value = form
        .split('&')
        .find_map(|part| part.strip_prefix(name)?.strip_prefix('='))?;
    let mut plain = Vec::new();
    let mut bytes = value.bytes();
    while let Some(byte) = bytes.next() {
        plain.push(match byte {
            b'+' => b' ',
            b'%' => {
                let digit = |byte: Option<u8>| char::from(byte?).to_digit(16);
                u8::try_from(digit(bytes.next())? << 4 | digit(bytes.next())?).ok()?
            }
            other => other,
        });
    }
    String::from_utf8(plain).ok()
}

impl Talk {
    fn turn(&mut self, state: &mut State) -> (Vec<u8>, bool) {
        let mut answer = Vec::new();
        loop {
            if self.tunnel {
                let going = !self.over && self.packets(state, &mut answer);
                if going {
                    for packet in state.world.tick() {
                        answer.extend(frame(IP, &packet));
                    }
                }
                return (answer, going);
            }
            let Some(end) = self.waiting.windows(4).position(|four| four == b"\r\n\r\n") else {
                return (answer, true);
            };
            let head = String::from_utf8_lossy(&self.waiting[..end]).into_owned();
            let length = head
                .lines()
                .find_map(|line| line.strip_prefix("Content-Length: ")?.parse().ok())
                .unwrap_or(0);
            if self.waiting.len() < end + 4 + length {
                return (answer, true);
            }
            let body =
                String::from_utf8_lossy(&self.waiting[end + 4..end + 4 + length]).into_owned();
            self.waiting.drain(..end + 4 + length);
            state.requests += 1;
            match self.request(&head, &body, state) {
                // The first line of an answer has room for words after its number.
                Some(part) if state.manner.repeats && part.starts_with(b"HTTP/1.1 200 OK\r\n") => {
                    let told = format!(
                        "HTTP/1.1 200 {} {}\r\n",
                        state.manner.password,
                        state.sessions.join(" ")
                    );
                    answer.extend(told.into_bytes());
                    answer.extend(&part[b"HTTP/1.1 200 OK\r\n".len()..]);
                }
                Some(part) => answer.extend(part),
                None => return (answer, false),
            }
        }
    }

    fn request(&mut self, head: &str, body: &str, state: &mut State) -> Option<Vec<u8>> {
        let mut first = head.split(' ');
        let (method, path) = (first.next()?, first.next()?);
        let session = head
            .lines()
            .find_map(|line| line.strip_prefix("Cookie: ")?.split("SVPNCOOKIE=").nth(1))
            .map(|rest| rest.split(';').next().unwrap_or_default().to_owned());
        let valid = session
            .as_ref()
            .is_some_and(|session| state.sessions.contains(session));
        let to_login = || page("302 Found", "Location: /remote/login\r\n", "");
        if state.manner.needs_certificate && !self.known {
            return Some(page("403 Forbidden", "", "no certificate"));
        }
        if method == "GET"
            && !path.starts_with("/remote/saml")
            && !path.starts_with("/remote/logout")
            && !valid
        {
            match state.manner.trick {
                Some(Trick::Elsewhere(host, port)) => {
                    let port = port.map_or(String::new(), |port| format!(":{port}"));
                    let place = format!("Location: https://{host}{port}/remote/login\r\n");
                    return Some(page("302 Found", &place, ""));
                }
                Some(Trick::Circles) => {
                    return Some(page("302 Found", "Location: /remote/login?again\r\n", ""));
                }
                Some(Trick::ScriptInCircles) => {
                    let script = "<html><script>top.location=\"/remote/login\";</script></html>";
                    return Some(page("200 OK", "", script));
                }
                Some(Trick::EndlessHead) => return Some(b"HTTP/1.1 200 OK\r\n".to_vec()),
                Some(Trick::EndlessBody) => {
                    return Some(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec());
                }
                None => {}
            }
        }
        Some(match (method, path.split('?').next()?) {
            ("GET", "/remote/login") if !state.manner.passwords => {
                page("302 Found", "Location: /remote/saml/start\r\n", "")
            }
            // Only this one has the form.
            ("GET", "/remote/login") if !path.contains("lang=") => {
                let sign = if path.contains('?') { '&' } else { '?' };
                page(
                    "303 See Other",
                    &format!("Location: {path}{sign}lang=en\r\n"),
                    "",
                )
            }
            ("GET", "/remote/saml/start") => page(
                "302 Found",
                "Location: https://login.example.com/saml?SAMLRequest=x\r\n",
                "",
            ),
            ("GET", "/remote/login") => page("200 OK", "", &sign_in_page(state)),
            ("GET", "/remote/info") if !valid => page("403 Forbidden", "", ""),
            ("GET", "/remote/saml/auth_id") => {
                state.tried += 1;
                let ticket = state.manner.ticket.clone()?;
                if path.split_once("?id=").is_some_and(|(_, id)| id == ticket) {
                    Self::welcome(state)
                } else {
                    page("403 Forbidden", "", "no")
                }
            }
            ("POST", "/remote/logincheck") => return Self::sign_in(body, state),
            ("GET", "/remote/logout") => {
                state.goodbyes += 1;
                state
                    .sessions
                    .retain(|other| Some(other) != session.as_ref());
                page("200 OK", "", "bye")
            }
            ("GET", "/remote/fortisslvpn_xml") if valid => {
                page("200 OK", "Content-Type: application/xml\r\n", &offer(state))
            }
            ("GET", "/remote/sslvpn-tunnel") if valid && state.manner.refuses_tunnel => {
                page("403 Forbidden", "", "no tunnel")
            }
            ("GET", "/remote/sslvpn-tunnel") if valid => {
                self.tunnel = true;
                state.tunnels += 1;
                if state.tunnels == 1
                    && let Some(fault) = state.manner.fault
                {
                    let (answer, stays) = broken(fault);
                    self.over = !stays;
                    return Some(answer);
                }
                frame(LCP, &message(1, 1, &[]))
            }
            ("GET", "/remote/fortisslvpn_xml" | "/remote/sslvpn-tunnel" | "/") => to_login(),
            ("GET", realm) => {
                let place = format!("Location: /remote/login?realm={}\r\n", &realm[1..]);
                page("302 Found", &place, "")
            }
            _ => page("404 Not Found", "", "nothing"),
        })
    }

    fn welcome(state: &mut State) -> Vec<u8> {
        let check = "ret=1,redir=/remote/hostcheck_install?auth_type=2&user=someone";
        if state.manner.checks_device == Some(Check::InsteadOfSession) {
            return page("200 OK", "", check);
        }
        state.made += 1;
        let session = format!("session{}made", state.made);
        state.sessions.push(session.clone());
        let cookie = format!("Set-Cookie: SVPNCOOKIE={session}; path=/; secure; httponly\r\n");
        if state.manner.checks_device == Some(Check::AfterSession) {
            // The session is there, and is good for nothing before the check.
            state.sessions.clear();
            return page("200 OK", &cookie, check);
        }
        page("200 OK", &cookie, "ret=1,redir=/remote/fortisslvpn_xml")
    }

    fn sign_in(form: &str, state: &mut State) -> Option<Vec<u8>> {
        let whole = state.manner.refuses_with_page.then(|| sign_in_page(state));
        let refused = || {
            let word = if state.manner.repeats {
                field(form, "credential").unwrap_or_default()
            } else {
                state.manner.refusal.to_owned()
            };
            let line = format!("ret=0,redir=/remote/login?&err={word}&lang=en");
            page("200 OK", "", whole.as_deref().unwrap_or(&line))
        };
        state.tried += 1;
        if state.manner.hangs_up_on_password {
            return None;
        }
        if state.manner.keeps_waiting {
            return Some(Vec::new());
        }
        let right = |name: &str, value: &str| field(form, name).as_deref() == Some(value);
        if !right("username", &state.manner.user) || !state.manner.passwords {
            return Some(refused());
        }
        // Somebody who left in the second step begins again with a password.
        let has_code = ["magic", "ftmpush"]
            .iter()
            .any(|name| field(form, name).is_some());
        let step = state.second_step.take().filter(|_| has_code);
        state.passwords += usize::from(step.is_none());
        let Some((second, code)) = state.manner.second.clone() else {
            let fits =
                right("credential", &state.manner.password) && right("realm", &state.manner.realm);
            return Some(if fits {
                Self::welcome(state)
            } else {
                refused()
            });
        };
        let asks = |words: &str| {
            let kind = if second == Second::Phone {
                "ftm_push"
            } else {
                ""
            };
            if second == Second::Page {
                let body = format!(
                    "<html><body><form action=\"/remote/logincheck\" method=\"POST\"><b>{words}</b>\
                    <input type=\"hidden\" name=\"magic\" value=\"1-7\"><input type=\"hidden\" name=\"username\" value=\"eva\">\
                    <input type=\"password\" name=\"credential\"></form></body></html>"
                );
                page("401 Unauthorized", "Content-Type: text/html\r\n", &body)
            } else {
                page(
                    "200 OK",
                    "",
                    &format!(
                        "ret=2,reqid=11,polid=1-1-22,grp=staff,portal=full,magic=1-7,tokeninfo={kind},chal_msg={words}"
                    ),
                )
            }
        };
        let Some(fits) = step else {
            let fits =
                right("credential", &state.manner.password) && right("realm", &state.manner.realm);
            if !fits && !state.manner.hides_wrong_password {
                return Some(refused());
            }
            state.second_step = Some(fits);
            return Some(asks("Your code"));
        };
        let phone =
            second == Second::Phone && right("ftmpush", "1") && field(form, "magic").is_none();
        let name = if second == Second::Page {
            "credential"
        } else {
            "code"
        };
        let typed = right(name, &code) && right("magic", "1-7");
        Some(match state.manner.wrong_code {
            _ if fits && (phone || typed) => Self::welcome(state),
            WrongCode::Ends => page("405 Method Not Allowed", "", "no"),
            WrongCode::EndsWithLine => refused(),
            WrongCode::Asks => {
                state.second_step = Some(fits);
                asks("Wrong code, try again")
            }
        })
    }

    fn packets(&mut self, state: &mut State, answer: &mut Vec<u8>) -> bool {
        while self.waiting.len() >= 6 {
            let number = |at: usize| u16::from_be_bytes([self.waiting[at], self.waiting[at + 1]]);
            let length = usize::from(number(4));
            if number(2) != MAGIC || usize::from(number(0)) != length + 6 {
                return false;
            }
            if self.waiting.len() < length + 6 {
                break;
            }
            let whole: Vec<u8> = self.waiting.drain(..length + 6).skip(6).collect();
            let data = whole.strip_prefix(&[0xff, 3]).unwrap_or(&whole);
            let (protocol, data) = match data {
                [low, rest @ ..] if low & 1 == 1 => (u16::from(*low), rest),
                [high, low, rest @ ..] => (u16::from_be_bytes([*high, *low]), rest),
                _ => return false,
            };
            match protocol {
                IP => {
                    state.packets += 1;
                    for packet in state.world.take(data.to_vec()) {
                        answer.extend(frame(IP, &packet));
                    }
                }
                LCP => match data {
                    [1, id, _, _, rest @ ..] => answer.extend(frame(LCP, &message(2, *id, rest))),
                    [9, id, _, _, rest @ ..] if rest.len() >= 4 => {
                        let echo = [&[0; 4], &rest[4..]].concat();
                        answer.extend(frame(LCP, &message(10, *id, &echo)));
                    }
                    [5, id, ..] => {
                        answer.extend(frame(LCP, &message(6, *id, &[])));
                        if state.manner.hangs_up_at_the_end {
                            return false;
                        }
                    }
                    _ => {}
                },
                IPCP => {
                    if let [1, id, _, _, rest @ ..] = data {
                        answer.extend(addresses(state.address, *id, rest));
                    }
                }
                other => {
                    let refused = [&other.to_be_bytes()[..], data].concat();
                    answer.extend(frame(LCP, &message(8, 9, &refused)));
                }
            }
        }
        true
    }
}

/// Agrees on the address that was assigned, and refuses what it does not know.
fn addresses(own: Ipv4Addr, id: u8, mut options: &[u8]) -> Vec<u8> {
    let all = options;
    let (mut unknown, mut other) = (Vec::new(), Vec::new());
    while let [kind, length, ..] = *options {
        let length = usize::from(length);
        if length < 2 || length > options.len() {
            return Vec::new();
        }
        let (option, rest) = options.split_at(length);
        if kind != 3 {
            unknown.extend(option);
        } else if option[2..] != own.octets() {
            other.extend([3, 6]);
            other.extend(own.octets());
        }
        options = rest;
    }
    if !unknown.is_empty() {
        return frame(IPCP, &message(4, id, &unknown));
    }
    if !other.is_empty() {
        return frame(IPCP, &message(3, id, &other));
    }
    let ours = frame(IPCP, &message(1, 7, &[3, 6, 10, 9, 0, 1]));
    [frame(IPCP, &message(2, id, all)), ours].concat()
}

fn offer(state: &State) -> String {
    let list = |networks: &[(&str, &str)]| {
        networks
            .iter()
            .fold(String::new(), |text, (address, mask)| {
                format!("{text}<addr ip='{address}' mask='{mask}'/>")
            })
    };
    let part = |start: &str, networks: &[(&str, &str)]| {
        if networks.is_empty() {
            String::new()
        } else {
            format!("<{start}>{}</split-tunnel-info>", list(networks))
        }
    };
    let time = state.manner.time;
    let more = (0..state.manner.more_networks).fold(String::new(), |text, number| {
        let [_, high, middle, low] = u32::try_from(number).unwrap_or(0).to_be_bytes();
        let first = 11 + high;
        text + &format!("<addr ip='{first}.{middle}.{low}.0' mask='255.255.255.0'/>")
    });
    let named = |start: &str, networks: &[(&str, &str)]| {
        part(start, networks) + &format!("<{start}>{more}</split-tunnel-info>")
    };
    format!(
        "<?xml version='1.0' encoding='utf-8'?><sslvpn-tunnel ver='2' dtls='1' patch='1'>\
         <dtls-config heartbeat-interval='{time}' heartbeat-fail-count='{time}' heartbeat-idle-timeout='{time}' client-hello-timeout='{time}'/>\
         <fos platform='Lab' major='7' minor='4' patch='0' build='1' branch='1'/>\
         <auth-ses check-src-ip='0' tun-connect-without-reauth='1' tun-user-ses-timeout='{time}'/>\
         <ipv4><dns ip='10.9.0.53' domain='{}'/>\
         <split-dns domains='one.example,two.example' dnsserver1='10.9.0.54'/>\
         <assigned-addr ipv4='{}'/>{}{}</ipv4>\
         <idle-timeout val='{time}'/><auth-timeout val='{time}'/></sslvpn-tunnel>",
        state.manner.domains,
        state.address,
        named("split-tunnel-info", &state.manner.networks),
        named("split-tunnel-info negate='1'", &state.manner.excluded),
    )
}
