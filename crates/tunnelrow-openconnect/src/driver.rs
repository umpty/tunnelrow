//! What happens between the program, the service and the user. A password and a code are each sent once.

use crate::process::{self, Heard, Process};
use crate::tells;
use crate::turns::Turns;
use crate::words::Offered;
use std::collections::BTreeMap;
use std::io;
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixDatagram;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel, sync_channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};
use tunnelrow_core::kind::{
    Answer, Driver, Fingerprint, News, Outside, Purpose, Question, Running, Start, Teller,
};
use tunnelrow_core::profile::{Endpoint, FortiGate, Kind, MOST_ADDRESSES, SecretText, Secrets};
use tunnelrow_core::text::shown;
use tunnelrow_system::socket;

const FIRST_PAUSE: Duration = Duration::from_secs(2);
const LONGEST_PAUSE: Duration = Duration::from_secs(60);
/// Somebody on the way can spoil a connection, so a few that fail say nothing about the server. These take minutes.
const MOST_FAILURES: u32 = 8;
const LOOK: Duration = Duration::from_secs(1);
/// So long it may take to connect again before it counts as lost.
const GAP: Duration = Duration::from_secs(8);
/// So long a server may take for each answer before anything secret was sent.
const SILENCE: Duration = Duration::from_secs(20);
/// Somebody may have to find a phone first.
const LONGEST_SIGN_IN: Duration = Duration::from_secs(180);
const LONGEST_REASON: usize = 300;
/// So long a connection may take in the service.
const REACH: Duration = Duration::from_secs(10);
/// What the program says and nobody has read yet. Then it waits.
const MOST_WORDS: usize = 64;
/// At most this often the service hears something new. A server that comes and goes does not keep it busy.
const CALM: Duration = Duration::from_millis(50);
const CALM_OFFERS: Duration = Duration::from_millis(500);
/// Everything that a driver writes counts, whoever said it.
const MOST_LINES: u32 = 200;
const MINUTE: Duration = Duration::from_secs(60);
/// The port that a `FortiGate` has as `saml-redirect-port` when nobody changed it.
const BROWSER_PORT: u16 = 8020;

/// Why a password that is kept is asked for.
const UNSURE: &str =
    "the server refused the last password, or did not answer to it. It is not sent again by itself";
const REFUSED_CODE: &str = "the server refused the code";
const REFUSED_CODES: &str =
    "the server refused two codes. It wants the password again, which may be the wrong one";
const LOCKED: &str = "the server refused the code, and then the password that it took before. It may have locked this user for a while";
const BROWSER_ONLY: &str = "this server only lets a browser sign in. Add it again with: tunnelrow add fortigate <name> --server <server> --browser --replace";

type Log = Arc<dyn Fn(&str) + Send + Sync>;

/// A program that means harm can say anything without an end, and the log is a file.
fn bounded(log: Log) -> Log {
    let lines = Mutex::new((Instant::now(), 0_u32));
    Arc::new(move |text| {
        let mut lines = lines.lock().unwrap_or_else(PoisonError::into_inner);
        if lines.0.elapsed() > MINUTE {
            *lines = (Instant::now(), 0);
        }
        lines.1 = lines.1.saturating_add(1);
        if lines.1 <= MOST_LINES {
            log(text);
        }
    })
}

/// The connection that is open now, and whether there may be another one.
type Shared = Arc<Mutex<(Option<TcpStream>, bool)>>;

/// Speaks the SSL VPN of a `FortiGate` with the program at this place.
pub struct OpenConnect {
    program: PathBuf,
    log: Log,
}

impl OpenConnect {
    /// `log` gets lines without secrets, names and addresses.
    pub fn new(program: PathBuf, log: impl Fn(&str) + Send + Sync + 'static) -> Self {
        Self {
            program,
            log: Arc::new(log),
        }
    }
}

enum Event {
    Answer(Answer),
    Renew,
    Stop,
    Heard(u64, Heard),
}

struct Connection {
    events: Sender<Event>,
    /// The connection to a server that nobody outside may see.
    hidden: Option<Shared>,
    packets: Arc<Mutex<Option<Arc<UnixDatagram>>>>,
}

impl Running for Connection {
    fn packet(&mut self, packet: &[u8]) {
        let packets = self.packets.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(packets) = packets.as_ref() {
            process::give(packets, packet);
        }
    }

    fn answer(&mut self, answer: Answer) {
        let _ = self.events.send(Event::Answer(answer));
    }

    fn renew(&mut self) {
        let _ = self.events.send(Event::Renew);
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        if let Some(hidden) = &self.hidden {
            let mut hidden = hidden.lock().unwrap_or_else(PoisonError::into_inner);
            hidden.1 = true;
            if let Some(stream) = hidden.0.take() {
                let _ = socket::abort(&stream);
            }
        }
        let _ = self.events.send(Event::Stop);
    }
}

impl Driver for OpenConnect {
    fn start(&self, start: Start) -> Result<Box<dyn Running>, String> {
        let Kind::FortiGate(settings) = start.profile.kind else {
            return Err("this is another kind of VPN".to_owned());
        };
        let texts = match start.secrets {
            Some(Secrets::Texts(texts)) => texts,
            _ => BTreeMap::new(),
        };
        let known = &start.known;
        let handed = [&known.sent, &known.refused]
            .iter()
            .any(|texts| texts.contains(&Purpose::Password));
        let server = *start.servers.first().ok_or("its server is not known")?;
        let (events, heard) = channel();
        let packets = Arc::new(Mutex::new(None));
        let hidden: Option<Shared> = start.hidden.then(Arc::default);
        let work = Work {
            program: self.program.clone(),
            log: bounded(Arc::clone(&self.log)),
            settings,
            texts,
            trusted: start.profile.trusted,
            server,
            segment: start
                .mtu
                .saturating_sub(if server.is_ipv6() { 72 } else { 52 }),
            hidden: hidden.clone(),
            outside: start.outside,
            news: start.news,
            events: events.clone(),
            packets: Arc::clone(&packets),
            turn: 0,
            handed,
            refused_codes: 0,
            why_code: None,
            why: None,
        };
        thread::Builder::new()
            .name("fortigate".to_owned())
            .spawn(move || work.run(&heard))
            .map_err(|error| error.to_string())?;
        Ok(Box::new(Connection {
            events,
            hidden,
            packets,
        }))
    }
}

struct Work {
    program: PathBuf,
    log: Log,
    settings: FortiGate,
    texts: BTreeMap<Purpose, SecretText>,
    trusted: Vec<Fingerprint>,
    server: SocketAddr,
    /// The bytes that one packet to the server holds, without the headers of IP and TCP.
    segment: u16,
    hidden: Option<Shared>,
    outside: Arc<dyn Outside>,
    news: Teller,
    events: Sender<Event>,
    packets: Arc<Mutex<Option<Arc<UnixDatagram>>>>,
    /// Counts the starts of the program, so that nothing of an old one is taken for the new one.
    turn: u64,
    /// A password went out, and no answer said that it was right. See [`Work::kept`].
    handed: bool,
    /// How many codes the server refused in a row since somebody gave the password, or since the start.
    refused_codes: u32,
    /// Why the code is asked for again.
    why_code: Option<String>,
    /// Why the password is asked for.
    why: Option<String>,
}

/// How one run of the program ended.
enum End {
    /// The service let go, or everything is said.
    Over,
    /// Again at once. The program asks for what is missing.
    Again,
    /// Whether to trust this certificate is up to the user.
    Asked(Fingerprint),
    /// The server is silent, and nothing secret was sent.
    Silent,
    Failed(String),
}

#[expect(
    clippy::struct_excessive_bools,
    reason = "each is one thing that the program said"
)]
struct Run {
    /// What the program waits for.
    waits: Option<Purpose>,
    code: bool,
    /// A code went out.
    coded: bool,
    browser: bool,
    phone: bool,
    sent: bool,
    connected: bool,
    /// Since when it connects again.
    again: Option<Instant>,
    lost: bool,
    ready: bool,
    /// When the program last said something.
    heard: Instant,
    /// Since when it signs in, without the time that the user took.
    began: Instant,
    /// The last connection that it got, and when. Closing it here wakes the program when the server does not go on.
    given: Option<(TcpStream, Instant)>,
    told: Option<Instant>,
    turns: Turns,
    offered: Offered,
    said: BTreeMap<&'static str, String>,
}

impl Run {
    fn new(browser: bool) -> Self {
        Self {
            turns: Turns::new(browser),
            waits: None,
            code: false,
            coded: false,
            browser: false,
            phone: false,
            sent: false,
            connected: false,
            again: None,
            lost: false,
            ready: false,
            heard: Instant::now(),
            began: Instant::now(),
            given: None,
            told: None,
            offered: Offered::default(),
            said: BTreeMap::new(),
        }
    }

    fn detail(&self, word: &str) -> String {
        self.said.get(word).cloned().unwrap_or_default()
    }
}

/// Text of a server, short enough and without anything that changes what is around it.
fn plain(text: &str) -> String {
    shown(&text.chars().take(LONGEST_REASON).collect::<String>())
}

/// Some servers want a second code after a right one, for a new PIN. Only their words tell that from a refusal.
fn sounds_refused(text: &str) -> bool {
    let text = text.to_lowercase();
    ["try again", "invalid", "incorrect", "wrong", "failed"]
        .iter()
        .any(|word| text.contains(word))
}

fn with(reason: &str, detail: &str) -> String {
    if detail.is_empty() {
        reason.to_owned()
    } else {
        format!("{reason} ({})", plain(detail))
    }
}

fn realm(text: &str) -> String {
    use std::fmt::Write;
    text.bytes().fold(String::new(), |mut path, byte| {
        if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
            path.push(char::from(byte));
        } else {
            let _ = write!(path, "%{byte:02X}");
        }
        path
    })
}

impl Work {
    fn run(mut self, heard: &Receiver<Event>) {
        let (mut pause, mut failures) = (FIRST_PAUSE, 0);
        if self.locked() && !self.texts.contains_key(&Purpose::Passphrase) && !self.unlock(heard) {
            return;
        }
        loop {
            self.turn += 1;
            let end = match self.start() {
                Ok((process, unread)) => self.listen(&process, &unread, heard),
                Err(error) => {
                    self.end(&format!("its program could not be started: {error}"));
                    return;
                }
            };
            *self.packets.lock().unwrap_or_else(PoisonError::into_inner) = None;
            let why = match end {
                End::Over => return,
                End::Again => {
                    (pause, failures) = (FIRST_PAUSE, 0);
                    continue;
                }
                End::Asked(fingerprint) => {
                    if !self.trusts(heard) {
                        return;
                    }
                    self.trusted.push(fingerprint);
                    (pause, failures) = (FIRST_PAUSE, 0);
                    continue;
                }
                End::Silent => "the server does not answer".to_owned(),
                End::Failed(reason) => {
                    failures += 1;
                    if failures == MOST_FAILURES {
                        self.end(&with("the server cannot be spoken to", &reason));
                        return;
                    }
                    with("the server cannot be spoken to", &reason)
                }
            };
            if !self.news.tell(News::Lost { reason: Some(why) }) || !Self::rest(pause, heard) {
                return;
            }
            pause = (pause * 2).min(LONGEST_PAUSE);
        }
    }

    /// Waits before the next try, or until there is another network. False when nobody wants it any more.
    fn rest(pause: Duration, heard: &Receiver<Event>) -> bool {
        let until = Instant::now() + pause;
        loop {
            match heard.recv_timeout(until.saturating_duration_since(Instant::now())) {
                Ok(Event::Stop) | Err(RecvTimeoutError::Disconnected) => return false,
                Ok(Event::Renew) | Err(RecvTimeoutError::Timeout) => return true,
                Ok(_) => {}
            }
        }
    }

    /// True when the key of the client has a passphrase.
    fn locked(&self) -> bool {
        self.texts
            .get(&Purpose::PrivateKey)
            .is_some_and(|key| key.text().contains("ENCRYPTED"))
    }

    fn unlock(&mut self, heard: &Receiver<Event>) -> bool {
        self.news.tell(News::Ask(Question::Text {
            purpose: Purpose::Passphrase,
            user: None,
            reason: None,
        }));
        loop {
            match heard.recv() {
                Ok(Event::Answer(Answer::Text { text, .. })) => {
                    self.texts.insert(Purpose::Passphrase, text);
                    return true;
                }
                Ok(Event::Answer(Answer::Cancel {})) => {
                    self.end("signing in was cancelled");
                    return false;
                }
                Ok(Event::Stop) | Err(_) => return false,
                Ok(_) => {}
            }
        }
    }

    /// Waits for the word of the user about a certificate.
    fn trusts(&self, heard: &Receiver<Event>) -> bool {
        loop {
            match heard.recv() {
                Ok(Event::Answer(Answer::Trust {})) => return true,
                Ok(Event::Answer(Answer::Cancel {})) => {
                    self.end("the certificate of the server is not trusted");
                    return false;
                }
                Ok(Event::Stop) | Err(_) => return false,
                Ok(_) => {}
            }
        }
    }

    fn end(&self, reason: &str) {
        (self.log)(&format!("ended: {reason}"));
        self.news.tell(News::Ended {
            reason: reason.to_owned(),
        });
    }

    /// Starts the program. For every word of it one thing has to be taken from the receiver.
    fn start(&self) -> io::Result<(Process, Receiver<()>)> {
        let (events, news, turn) = (self.events.clone(), self.news.clone(), self.turn);
        let (room, unread) = sync_channel(MOST_WORDS);
        let process = Process::start(&self.program, move |heard| match heard {
            Heard::Packet(packet) => news.tell(News::Packet(packet)),
            other => room.send(()).is_ok() && events.send(Event::Heard(turn, other)).is_ok(),
        })?;
        Ok((process, unread))
    }

    /// Says what to do, once the program has given up what it does not need.
    fn introduce(&self, process: &Process) -> io::Result<()> {
        let host = match &self.settings.server {
            Endpoint::Address(address) => address.ip().to_string(),
            Endpoint::Name(name, _) => name.to_string(),
        };
        process.say("server", &host)?;
        process.say("port", &self.server.port().to_string())?;
        process.say("address", &self.server.ip().to_string())?;
        process.say("mtu", &self.segment.to_string())?;
        if let Some(text) = &self.settings.realm {
            process.say("path", &realm(text))?;
        }
        for fingerprint in &self.trusted {
            process.say("trusted", &fingerprint.to_string())?;
        }
        if self.settings.browser {
            process.say("browser", "")?;
        } else {
            process.say("user", &self.settings.user)?;
        }
        if let Some(certificate) = &self.settings.certificate {
            process.say("certificate", certificate)?;
            for (purpose, word) in [
                (Purpose::PrivateKey, "key"),
                (Purpose::Passphrase, "passphrase"),
            ] {
                if let Some(text) = self.texts.get(&purpose) {
                    process.say(word, text.text())?;
                }
            }
        }
        process.say("start", "")
    }

    /// The password that may go out without a question. There is one place that decides about it, and one that sends:
    /// a server locks accounts, so none goes out twice before an answer or before the user was asked.
    fn kept(&self) -> Option<SecretText> {
        if self.handed {
            return None;
        }
        self.texts.get(&Purpose::Password).cloned()
    }

    /// Sends a password. It is written down first, so that a new start knows of it, also after the power was gone.
    fn hand_over(&mut self, process: &Process, text: &SecretText) -> Option<End> {
        if self.outside.sending(Purpose::Password).is_err() {
            self.end("the password was not sent, because this could not be written down first");
            return Some(End::Over);
        }
        self.handed = true;
        let _ = process.say("answer", text.text());
        None
    }

    fn password(&mut self, process: &Process, run: &mut Run) -> Option<End> {
        // The one that is kept. If it is refused, it is gone from here before the next start.
        if let Some(text) = self.kept() {
            return self.hand_over(process, &text);
        }
        run.waits = Some(Purpose::Password);
        let reason = self
            .why
            .take()
            .or_else(|| self.handed.then(|| UNSURE.to_owned()));
        self.told(
            run,
            News::Ask(Question::Text {
                purpose: Purpose::Password,
                user: Some(self.settings.user.clone()),
                reason,
            }),
        )
    }

    /// Opens a connection to the server for the program, which has no network of its own.
    fn connect(&self, process: &Process, run: &mut Run) -> Option<End> {
        Self::rest_for(run, CALM);
        match self.outside.tcp(self.server, REACH) {
            Ok(stream) => {
                if let Some(hidden) = &self.hidden {
                    let mut hidden = hidden.lock().unwrap_or_else(PoisonError::into_inner);
                    let copy = stream.try_clone().ok().filter(|_| !hidden.1);
                    if copy.is_none() {
                        // It was switched off meanwhile.
                        let _ = socket::abort(&stream);
                        return Some(End::Over);
                    }
                    hidden.0 = copy;
                }
                let _ = process.hand("connection", Some(&stream));
                run.given = Some((stream, Instant::now()));
                None
            }
            Err(error) => {
                (self.log)(&format!("no way to the server: {}", error.kind()));
                if run.connected {
                    // It tries again by itself, with the session that it has.
                    let _ = process.hand("connection", None::<&TcpStream>);
                    None
                } else if run.sent {
                    self.end("the connection broke while signing in");
                    Some(End::Over)
                } else {
                    Some(End::Silent)
                }
            }
        }
    }

    /// Where the user signs in. Built here, because the program could name any place.
    fn sign_in_at(&self) -> String {
        let place = self.settings.server.to_string();
        let place = place.strip_suffix(":443").unwrap_or(&place);
        format!("https://{place}/remote/saml/start?redirect=1")
    }

    /// Everybody on this machine can reach this place, so the program only keeps it open while the question stands.
    fn open_for_browser(process: &Process) {
        let _ = match TcpListener::bind((Ipv4Addr::LOCALHOST, BROWSER_PORT))
            .and_then(|listener| listener.set_nonblocking(true).map(|()| listener))
        {
            Ok(listener) => process.hand("listener", Some(&listener)),
            Err(error) => process.say("listener", &error.kind().to_string()),
        };
    }

    /// Looks whether the server is silent for too long. A connection by itself would wait for minutes.
    fn look(&self, run: &mut Run) -> Option<End> {
        if run.waits.is_some() || run.code || run.browser {
            run.heard = Instant::now();
            run.began = Instant::now();
        } else if run.connected {
            let slow = |(_, since): &mut (TcpStream, Instant)| since.elapsed() > SILENCE;
            if let Some((stream, _)) = run.given.take_if(slow)
                && run.again.is_some()
            {
                (self.log)("the server does not go on");
                let _ = stream.shutdown(Shutdown::Both);
            }
            if !run.lost && run.again.is_some_and(|since| since.elapsed() > GAP) {
                run.lost = true;
                return self.told(
                    run,
                    News::Lost {
                        reason: Some("the server does not answer".to_owned()),
                    },
                );
            }
        } else if run.began.elapsed() > LONGEST_SIGN_IN && !run.sent {
            (self.log)("the server answers and does not come to an end");
            return Some(End::Silent);
        } else if !run.sent && run.heard.elapsed() > SILENCE {
            (self.log)("the server does not answer");
            return Some(End::Silent);
        } else if run.began.elapsed() > LONGEST_SIGN_IN {
            self.end("the server did not answer while signing in");
            return Some(End::Over);
        }
        None
    }

    fn listen(&mut self, process: &Process, unread: &Receiver<()>, heard: &Receiver<Event>) -> End {
        let mut run = Run::new(self.settings.browser);
        loop {
            let event = match heard.recv_timeout(LOOK) {
                Ok(event) => event,
                Err(RecvTimeoutError::Timeout) => match self.look(&mut run) {
                    Some(end) => return end,
                    None => continue,
                },
                Err(RecvTimeoutError::Disconnected) => return End::Over,
            };
            if matches!(&event, Event::Heard(turn, _) if *turn == self.turn) {
                run.heard = Instant::now();
                let _ = unread.try_recv();
            }
            let end = match event {
                Event::Stop => Some(End::Over),
                Event::Renew if run.connected => {
                    let _ = process.say("renew", "");
                    None
                }
                // Nothing secret went over the old connection yet, so it can begin again.
                Event::Renew if !run.sent && run.waits.is_none() && !run.browser => {
                    Some(End::Again)
                }
                Event::Answer(answer) => self.answered(process, &mut run, answer),
                Event::Heard(turn, _) if turn != self.turn => None,
                Event::Renew | Event::Heard(_, Heard::Packet(_)) => None,
                Event::Heard(_, Heard::Word(word, value)) => {
                    self.word(process, &mut run, &word, value)
                }
                Event::Heard(_, Heard::Silence) => {
                    Some(self.explain(&run, "failed", "its program stopped"))
                }
            };
            if let Some(end) = end {
                return end;
            }
        }
    }

    fn told(&self, run: &mut Run, news: News) -> Option<End> {
        let calm = if matches!(news, News::Offer(_)) {
            CALM_OFFERS
        } else {
            CALM
        };
        Self::rest_for(run, calm);
        (!self.news.tell(news)).then_some(End::Over)
    }

    fn rest_for(run: &mut Run, calm: Duration) {
        if let Some(since) = run.told {
            thread::sleep(calm.saturating_sub(since.elapsed()));
        }
        run.told = Some(Instant::now());
    }

    fn answered(&mut self, process: &Process, run: &mut Run, answer: Answer) -> Option<End> {
        match answer {
            Answer::Text { text, .. } if run.waits.is_some() => {
                run.waits = None;
                self.refused_codes = 0;
                self.texts.insert(Purpose::Password, text.clone());
                self.hand_over(process, &text)
            }
            Answer::Text { text, .. } if run.code => {
                run.code = false;
                run.coded = true;
                // To the server that means a code without anything in it.
                let phone = run.phone && text.text().eq_ignore_ascii_case("phone");
                let _ = process.say("answer", if phone { "" } else { text.text() });
                None
            }
            Answer::Cancel {} => {
                self.end("signing in was cancelled");
                Some(End::Over)
            }
            _ => None,
        }
    }

    fn strange(&self) -> End {
        self.end("its program said something that it has no reason to say. It was stopped");
        End::Over
    }

    fn up(&self, process: &Process, run: &mut Run) -> Option<End> {
        run.connected = true;
        run.again = None;
        run.lost = false;
        *self.packets.lock().unwrap_or_else(PoisonError::into_inner) =
            Some(Arc::clone(&process.packets));
        let offered = std::mem::take(&mut run.offered);
        if offered.left_out > 0 {
            (self.log)(&format!(
                "{} settings of the server are not used",
                offered.left_out
            ));
        }
        let mut offer = offered.clone().finish();
        // Those of the user first, so that no server takes their place.
        let named = std::mem::take(&mut offer.domains);
        offer.domains.clone_from(&self.settings.domains);
        for domain in named {
            if !offer.domains.contains(&domain) {
                offer.domains.push(domain);
            }
        }
        offer.domains.truncate(MOST_ADDRESSES);
        if offer.domains.is_empty() && !offer.dns.is_empty() {
            (self.log)(
                "the server names DNS servers and no domain. Its names are only found with --domain",
            );
        }
        run.offered = offered;
        self.told(run, News::Offer(offer))
    }

    fn word(&mut self, process: &Process, run: &mut Run, word: &str, value: String) -> Option<End> {
        if !run.turns.take(word) {
            return Some(self.strange());
        }
        match word {
            "ready" => {
                run.ready = true;
                if !process.is_closed() {
                    self.end("its program is not in its cage");
                    return Some(End::Over);
                }
                if self.introduce(process).is_err() {
                    return Some(End::Failed("its program does not listen".to_owned()));
                }
            }
            "connect" => return self.connect(process, run),
            "listen" => Self::open_for_browser(process),
            "log" => match tells::line(&value) {
                Some(line) => (self.log)(&line),
                None if run.ready => return Some(self.strange()),
                None => {}
            },
            "phone" => run.phone = value == "yes",
            "sent" => {
                run.sent = true;
                if std::mem::take(&mut run.browser) {
                    return self.told(run, News::Connecting);
                }
            }
            "signed-in" => {
                (self.log)("signed in");
                self.took_password();
                if self.hidden.is_none()
                    && let Ok(socket) = self.outside.later(self.server)
                {
                    process.sign_out_with(socket, self.server);
                }
            }
            "offer" => run.offered = Offered::default(),
            "password" => return self.password(process, run),
            "code" => {
                run.code = true;
                // It goes on with the next step, so this was the answer to the password.
                self.took_password();
                let mut text = plain(&value);
                let is_refusal = run.coded && sounds_refused(&text);
                let reason = self
                    .why_code
                    .take()
                    .or_else(|| is_refusal.then(|| REFUSED_CODE.to_owned()));
                if run.phone {
                    text.push_str(" (or write phone to approve it there)");
                }
                return self.told(
                    run,
                    News::Ask(Question::Code {
                        text: text.trim().to_owned(),
                        reason,
                    }),
                );
            }
            "browser" => {
                run.browser = true;
                return self.told(
                    run,
                    News::Ask(Question::Browser {
                        address: self.sign_in_at(),
                    }),
                );
            }
            "up" => return self.up(process, run),
            "again" => {
                run.again.get_or_insert_with(Instant::now);
                return self.told(run, News::Connecting);
            }
            "subject" | "issuer" | "until" | "why" | "detail" => {
                let known = ["subject", "issuer", "until", "why", "detail"];
                if let Some(word) = known.into_iter().find(|known| *known == word) {
                    run.said.insert(word, value);
                }
            }
            "ended" => {
                let detail = run.detail("detail");
                // Before it is ready it has seen nothing yet, and says why it does not start.
                let detail = if run.ready && value != "certificate" {
                    tells::detail(&detail)
                } else {
                    &detail
                };
                return Some(self.explain(run, &value, detail));
            }
            other => {
                run.offered.take(other, &value);
            }
        }
        None
    }

    /// What the last word of the program means for the user.
    fn explain(&mut self, run: &Run, why: &str, detail: &str) -> End {
        let reason = match why {
            "certificate" => return self.ask_about(run, detail),
            "refused" if self.settings.browser => with("the server refused the sign-in", detail),
            "refused" => {
                self.texts.remove(&Purpose::Password);
                let why = with("the server refused the password", detail);
                (self.log)(&why);
                // Other words are about the account, the group or the server. The password may be right.
                // One that it took a moment ago is not wrong either. Many lock a user for a while after wrong codes.
                let is_wrong = self.refused_codes == 0
                    && matches!(
                        detail,
                        "sslvpn_login_permission_denied" | "sslvpn_login_password_expired"
                    );
                let news = if is_wrong {
                    News::Refused(Purpose::Password)
                } else {
                    News::Doubted(Purpose::Password)
                };
                if !self.news.tell(news) {
                    return End::Over;
                }
                match detail {
                    "sslvpn_login_password_expired" => "the password has expired".to_owned(),
                    "" | "sslvpn_login_permission_denied" => {
                        self.why = Some(if self.refused_codes == 0 {
                            why
                        } else {
                            LOCKED.to_owned()
                        });
                        return End::Again;
                    }
                    other => with("the server refused to let this user in", other),
                }
            }
            "code-refused" => return self.refused_code(detail),
            "device-check" => "the server wants its own program to check this device first. tunnelrow does not do such a check, and does not claim to have passed one".to_owned(),
            "browser-only" => BROWSER_ONLY.to_owned(),
            "port" => {
                "port 8020 of this machine, where the browser comes back, is not free".to_owned()
            }
            "elsewhere" => "the server sends to another server".to_owned(),
            "expired" => "the session has ended. Switch it on to sign in again".to_owned(),
            "closed" => with("the server ended the connection", detail),
            "no-tunnel" => "the server took the sign-in and refuses the tunnel. It may only allow the web, or its own program".to_owned(),
            "client-certificate" => {
                if self.locked() {
                    self.news.tell(News::Refused(Purpose::Passphrase));
                }
                "the certificate of this client, its key or the passphrase cannot be used".to_owned()
            }
            "stopped" => return End::Over,
            // It never goes on without it.
            _ if !run.ready => with("its program did not get into its cage", detail),
            _ if run.connected => with("its program stopped", detail),
            "no-server" if !run.sent => return End::Silent,
            _ if !run.sent => return End::Failed(plain(detail)),
            _ => with("the connection broke while signing in", detail),
        };
        self.end(&reason);
        End::Over
    }

    fn took_password(&self) {
        if !self.settings.browser {
            self.news.tell(News::Worked(Purpose::Password));
        }
    }

    /// The server ended the sign-in because of a code, so it wants the password again before it takes another one. That
    /// goes out by itself once. Some servers ask for a code after a wrong password too, and only refuse then.
    fn refused_code(&mut self, detail: &str) -> End {
        (self.log)(&with(REFUSED_CODE, detail));
        if !matches!(detail, "" | "sslvpn_login_permission_denied") {
            self.end(&with("the server refused to let this user in", detail));
            return End::Over;
        }
        self.refused_codes += 1;
        if self.refused_codes == 1 {
            self.handed = false;
            self.why_code = Some(REFUSED_CODE.to_owned());
        } else {
            if !self.news.tell(News::Doubted(Purpose::Password)) {
                return End::Over;
            }
            self.why = Some(REFUSED_CODES.to_owned());
        }
        End::Again
    }

    fn ask_about(&mut self, run: &Run, fingerprint: &str) -> End {
        let Ok(fingerprint) = Fingerprint::try_from(fingerprint.to_owned()) else {
            return End::Failed("its certificate cannot be read".to_owned());
        };
        let mut problem = plain(&run.detail("why"));
        if !self.trusted.is_empty() {
            problem = format!("it is another one than before, {problem}");
        }
        let until = run.detail("until");
        if !until.is_empty() {
            problem = format!("{problem}, valid until {}", plain(&until));
        }
        let question = Question::Certificate {
            fingerprint: fingerprint.clone(),
            subject: plain(&run.detail("subject")),
            issuer: plain(&run.detail("issuer")),
            problem,
        };
        if self.news.tell(News::Ask(question)) {
            End::Asked(fingerprint)
        } else {
            End::Over
        }
    }
}
