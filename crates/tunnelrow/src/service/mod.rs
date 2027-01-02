//! The part that runs as root: one loop that owns the router, the store and what the system was changed into.

mod agree;
mod apart;
mod drivers;
mod exit;
mod network;
mod nodes;
mod report;

pub(crate) use apart::speak;

use crate::store::{Store, StoreError};
use crate::threads::{self, Event, Lookup, Way as Out};
use ipnet::IpNet;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};
use tunnelrow_client::places;
use tunnelrow_core::adapter::State;
use tunnelrow_core::apart::Order;
use tunnelrow_core::control::{Answer, Condition, Line, Reply, Request, Status};
use tunnelrow_core::dns;
use tunnelrow_core::engine::{DNS4, DNS6, Engine, Id, Output, Resolver};
use tunnelrow_core::kind::{News, Protocol, Purpose, Question, Running, Server};
use tunnelrow_core::plan::{Active, Table, Way, plan};
use tunnelrow_core::profile::{Endpoint, Kind, Offer, SecretText, Secrets};
use tunnelrow_core::settings::{Guard, Target};
use tunnelrow_core::text::{Domain, Name};
use tunnelrow_core::wireguard::Device as WireGuard;
use tunnelrow_system::arrange::{Arrangement, Dns, Holds, Questions};
use tunnelrow_system::device::Device;
use tunnelrow_system::journal::Journal;
use tunnelrow_system::link::Link;
use tunnelrow_system::platform::{self, System};
use tunnelrow_system::socket;

const TICK: Duration = Duration::from_millis(200);
const LOOK: Duration = Duration::from_secs(1);
/// How often somebody looks whether the guard is still there.
const CHECK: Duration = Duration::from_secs(4);
const AGAIN: Duration = Duration::from_secs(5);
/// A machine that slept longer than this has lost its place with every server.
const SLEPT: Duration = Duration::from_secs(5);
const QUEUE: usize = 4096;
const DNS_PORT: u16 = 53;
const LOOKUP_LIFE: Duration = Duration::from_secs(3);

/// What one over `IPsec` shares with others on this machine.
struct Ipsec {
    /// Where it goes, and through which other one: that is how the server tells two of ours apart.
    server: (Option<Name>, IpAddr),
    /// It may use the usual port.
    alone: bool,
    /// Another program speaks `IPsec` too, and whether that was logged.
    beside: bool,
    warned: bool,
}

/// A VPN that runs, or is on its way to.
struct Node {
    /// The VPN that it runs through.
    via: Option<Name>,
    id: Option<Id>,
    servers: Vec<Option<SocketAddr>>,
    sockets: Vec<(bool, Arc<UdpSocket>)>,
    alive: Arc<AtomicBool>,
    state: Option<State>,
    problem: Option<String>,
    /// How its server called itself.
    proved: Option<String>,
    /// Only for a kind over `IPsec`.
    ipsec: Option<Ipsec>,
    looked: Option<Instant>,
    since: Option<Instant>,
    /// Questions inside the VPN before it: the ticket, and which server they are about.
    tickets: BTreeMap<u16, (usize, u16)>,
    /// For a kind with a driver: what runs, and which start of all it was.
    running: Option<Box<dyn Running>>,
    /// For an adapter in a process of its own, and its connection when that is over TCP.
    apart: Option<apart::Apart>,
    stream: Option<apart::Stream>,
    turn: u64,
    /// Its driver looks for a server by name.
    asking: bool,
    /// Servers that the driver asked for.
    opened: BTreeSet<Server>,
    /// An offer that came too soon after the last one, and until when that is too soon.
    waiting: Option<Offer>,
    calm: Instant,
    asked: Option<(u64, Question)>,
    /// What the server handed out the last time, before anything was kept of what it did earlier.
    raw: Option<Offer>,
    /// What is still held although the server gave it up.
    opens: agree::Opens,
    /// What the user has to agree to, all of it, and what they did not agree to.
    change: Option<(u64, agree::Change)>,
    declined: Option<agree::Change>,
    /// Texts of the user that did not work yet, and whether they are kept once they do.
    given: BTreeMap<Purpose, (SecretText, bool)>,
    /// Those that worked, for as long as it is switched on.
    session: BTreeMap<Purpose, SecretText>,
    /// Only the user starts it again.
    ended: bool,
}

impl Node {
    /// Stops the driver and forgets everything that belonged to its start.
    fn new(via: Option<Name>, ended: Option<String>) -> Self {
        Self {
            via,
            id: None,
            servers: Vec::new(),
            sockets: Vec::new(),
            alive: Arc::new(AtomicBool::new(true)),
            state: None,
            ended: ended.is_some(),
            problem: ended,
            proved: None,
            ipsec: None,
            looked: None,
            since: None,
            tickets: BTreeMap::new(),
            running: None,
            apart: None,
            stream: None,
            asking: false,
            turn: 0,
            opened: BTreeSet::new(),
            waiting: None,
            calm: Instant::now(),
            asked: None,
            raw: None,
            opens: agree::Opens::default(),
            change: None,
            declined: None,
            given: BTreeMap::new(),
            session: BTreeMap::new(),
        }
    }

    /// Forgets an offer that waits when something is said after it that makes it old.
    fn overtake(&mut self, news: &News) {
        if matches!(news, News::Refused(_) | News::Doubted(_) | News::Ask(_)) {
            self.waiting = None;
        }
    }

    fn let_go(&mut self) {
        self.alive.store(false, Ordering::Relaxed);
        self.running = None;
        self.apart = None;
        self.stream = None;
        self.asking = false;
        self.opened.clear();
        self.waiting = None;
        self.asked = None;
        self.proved = None;
        self.given.clear();
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::Relaxed);
    }
}

#[expect(
    clippy::struct_excessive_bools,
    reason = "each says one thing about the whole that is shown"
)]
pub(crate) struct Service {
    store: Store,
    engine: Engine,
    nodes: BTreeMap<Name, Node>,
    /// Those that are off already and still say goodbye.
    leaving: Vec<apart::Leaving>,
    /// The service ends, and changes nothing any more except at its very end.
    stopping: bool,
    device: Option<Device>,
    reader: Option<JoinHandle<()>>,
    system: Option<System>,
    applied: Option<(Arrangement, Link)>,
    /// The size of packets the last time that a VPN ran.
    mtu: Option<u16>,
    link: Link,
    problem: Option<String>,
    failed: Option<Instant>,
    dns_outside: bool,
    /// VPNs that are on and name DNS servers which are not asked.
    unasked: Vec<Name>,
    /// Domains that servers want and that the user has to agree to, and those that nobody gets.
    wanted: BTreeMap<Name, Vec<Domain>>,
    /// What servers want of a VPN for everything, and do not have.
    claimed: BTreeMap<Name, Vec<IpNet>>,
    refused: BTreeMap<Name, Vec<Domain>>,
    guarded: bool,
    /// The guard was there when this service came. Only of interest while the store cannot be read.
    held: bool,
    /// Another program took the guard away since it was switched on.
    disturbed: Option<Instant>,
    checked: Instant,
    events: SyncSender<Event>,
    index: u32,
    /// Counts the starts of drivers and the questions.
    turn: u64,
    /// Who waits for the exit address of a VPN.
    exits: BTreeMap<u16, exit::Waiting>,
    looked: Instant,
    /// When somebody last looked for other programs that speak `IPsec`.
    neighbours: Instant,
    /// When it last found one.
    neighbour: Option<Instant>,
    clock: (Instant, SystemTime),
}

/// True when a VPN does not work, and will not by itself in a moment.
fn down(state: State) -> bool {
    matches!(state, State::Lost | State::Asks | State::Ended)
}

fn wireguard_index(count: &mut u32) -> u32 {
    // Room for the servers of one VPN, inside the 24 bits that the protocol leaves.
    *count = (*count + 256) & 0x00ff_ffff;
    *count
}

impl Service {
    fn new(store: Store, events: SyncSender<Event>) -> Self {
        Self {
            store,
            engine: Engine::default(),
            nodes: BTreeMap::new(),
            leaving: Vec::new(),
            stopping: false,
            device: None,
            reader: None,
            system: None,
            applied: None,
            mtu: None,
            link: platform::link(None),
            problem: None,
            failed: None,
            dns_outside: false,
            unasked: Vec::new(),
            wanted: BTreeMap::new(),
            claimed: BTreeMap::new(),
            refused: BTreeMap::new(),
            guarded: false,
            held: false,
            disturbed: None,
            checked: Instant::now(),
            events,
            index: 0,
            turn: 0,
            exits: BTreeMap::new(),
            looked: Instant::now(),
            neighbours: Instant::now(),
            neighbour: None,
            clock: (Instant::now(), SystemTime::now()),
        }
    }

    fn send(&mut self, output: Vec<Output>) {
        for output in output {
            match output {
                Output::Near(packet) => {
                    if let Some(device) = &self.device {
                        // A full queue drops packets, as every network does.
                        let _ = device.send(&packet);
                    }
                }
                Output::Far { tunnel, to, data } => {
                    let node = self.nodes.values().find(|node| node.id == Some(tunnel));
                    let stream = node.and_then(|node| node.stream.as_ref());
                    if let Some(stream) = stream.filter(|stream| stream.serves(to)) {
                        stream.send(to, data);
                        continue;
                    }
                    let socket = node
                        .and_then(|node| node.sockets.iter().find(|(six, _)| *six == to.is_ipv6()));
                    if let Some((_, socket)) = socket {
                        let _ = socket.send_to(&data, to);
                    }
                }
                Output::Hand { tunnel, data } => {
                    let node = self.nodes.values_mut().find(|node| node.id == Some(tunnel));
                    if let Some(running) = node.and_then(|node| node.running.as_mut()) {
                        running.packet(&data);
                    }
                }
                Output::Order { tunnel, order } => {
                    let node = self.nodes.values().find(|node| node.id == Some(tunnel));
                    if let Some(apart) = node.and_then(|node| node.apart.as_ref()) {
                        apart.order(order);
                    }
                }
                Output::Tell { tunnel, news } => self.told_by(tunnel, news),
                Output::Answer { ticket, data } if self.exits.contains_key(&ticket) => {
                    self.found_exit(ticket, &data);
                }
                Output::Answer { ticket, data } => self.answered(ticket, &data),
            }
        }
    }

    fn tick(&mut self) {
        let now = Instant::now();
        let mut output = Vec::new();
        self.engine.tick(now, &mut output);
        self.send(output);
        if now.duration_since(self.looked) < LOOK {
            return;
        }
        self.looked = now;
        self.look_after();
        self.take_waiting();
        self.forget_exits(now);
        let wall = SystemTime::now();
        let passed = wall.duration_since(self.clock.1).unwrap_or_default();
        if passed > now.duration_since(self.clock.0) + SLEPT {
            self.engine.renew();
            self.renew();
        }
        self.clock = (now, wall);
        self.look();
        if now.duration_since(self.neighbours) > AGAIN {
            self.look_beside();
        }
        if self
            .failed
            .is_some_and(|failed| now.duration_since(failed) > AGAIN)
        {
            let before = self.problem.clone();
            if let Err(problem) = self.arrange()
                && before.as_ref() != Some(&problem)
            {
                self.log(&problem);
            }
        }
        // A server can move to another address, so its name is asked again while it does not answer.
        let silent: Vec<Name> = self
            .nodes
            .iter()
            .filter(|(_, node)| !node.ended && node.running.is_none())
            .filter(|(_, node)| node.id.is_none() || node.state == Some(State::Lost))
            .filter(|(_, node)| {
                node.looked
                    .is_none_or(|looked| now.duration_since(looked) > AGAIN * 4)
                    || node.id.is_none()
            })
            .map(|(name, _)| name.clone())
            .collect();
        for name in silent {
            self.look_up(&name);
        }
        if self.nodes.values().any(|node| node.id.is_none()) {
            self.start_all();
        }
    }

    /// Looks at the state of every VPN, and makes the system fit when one works no longer or again.
    fn look(&mut self) {
        let now = Instant::now();
        let mut changed = false;
        for (name, node) in &mut self.nodes {
            let state = node
                .id
                .and_then(|id| self.engine.health(id, now))
                .map(|health| health.state);
            if state != node.state {
                let up = |state| state == Some(State::Up);
                changed |= state.is_some_and(down) != node.state.is_some_and(down)
                    || up(state) != up(node.state);
                if let Some(state) = state {
                    threads::log(&format!(
                        "{name}: {}",
                        match state {
                            State::Connecting => "connecting",
                            State::Up => "on",
                            State::Lost => "no answer from the server",
                            State::Asks => "waits for an answer",
                            State::Ended => "ended",
                        }
                    ));
                }
                if state == Some(State::Up) {
                    node.since.get_or_insert(now);
                } else if state.is_none() {
                    node.since = None;
                }
                node.state = state;
            }
        }
        if changed {
            self.report(Self::arrange);
        }
    }

    fn report(&mut self, act: impl FnOnce(&mut Self) -> Result<(), String>) {
        if let Err(problem) = act(self) {
            self.log(&problem);
        }
    }

    #[expect(clippy::unused_self, reason = "called where a method reads best")]
    fn log(&self, text: &str) {
        threads::log(text);
    }

    fn switch(&mut self, on: Vec<Name>) -> Result<(), String> {
        Self::wanted(&self.store, &on)?;
        let before = self.store.on().to_vec();
        self.store.switch(on).map_err(|error| error.to_string())?;
        if let Err(problem) = self.refresh() {
            // All or nothing: the system could not be arranged, so it goes back to what it was.
            if let Err(error) = self.store.switch(before) {
                self.log(&error.to_string());
            }
            self.report(Self::refresh);
            return Err(problem);
        }
        Ok(())
    }

    /// Also gives back what is still changed although nothing was on: another program can put our own text back.
    fn all_off(&mut self) -> Result<(), String> {
        self.applied = None;
        self.switch(Vec::new())?;
        if self.system.is_none() && !keeps_guard(&self.store) {
            platform::recover(Journal::open(places::journal()), false)
                .map_err(|error| error.to_string())?;
        }
        Ok(())
    }

    fn handle(&mut self, request: Request) -> Reply {
        let failed = |error: StoreError| error.to_string();
        let result = match request {
            Request::Status {} => return Reply::Status(Box::new(self.status())),
            Request::Settings {} => {
                return Reply::Settings {
                    settings: self.store.settings().clone(),
                    version: self.store.changes,
                };
            }
            Request::Which { address } => return self.which(address),
            Request::Exit { name } => Err(format!("{name} is asked in another way")),
            Request::Add {
                profile,
                secrets,
                replace,
            } => self.store.add(*profile, secrets, replace).map_err(failed),
            Request::Form { name } => match self.store.form(&name) {
                Ok((profile, kept)) => {
                    let profile = Box::new(profile);
                    return Reply::Form { profile, kept };
                }
                Err(error) => Err(failed(error)),
            },
            Request::Change { profile } => self.store.change(*profile).map_err(failed),
            Request::Remove { name } => self.store.remove(&name).map_err(failed),
            Request::Answer {
                name,
                number,
                answer,
            } => self.answer(&name, number, answer),
            Request::On { names } => {
                for name in &names {
                    for hop in self.store.hops(name).unwrap_or_default() {
                        // Whoever switches it on wants the texts to be used that are kept.
                        if self.nodes.get(&hop).is_none_or(|node| node.ended) {
                            self.learn(&hop, |known| known.refused.clear());
                        }
                        if let Err(reason) = self.revive(&hop) {
                            return Reply::Refused { reason };
                        }
                    }
                }
                let mut on = self.store.on().to_vec();
                on.extend(
                    names
                        .into_iter()
                        .filter(|name| !self.store.on().contains(name)),
                );
                on.dedup();
                self.switch(on)
            }
            Request::Off { names } => {
                match names.iter().find(|name| self.store.hops(name).is_none()) {
                    Some(name) => Err(failed(StoreError::Unknown(name.clone()))),
                    None => self.switch(
                        self.store
                            .on()
                            .iter()
                            .filter(|name| !names.contains(name))
                            .cloned()
                            .collect(),
                    ),
                }
            }
            Request::AllOff {} if self.store.why_closed().is_some() => {
                self.store.begin_anew().map_err(failed).and_then(|()| {
                    self.held = false;
                    self.refresh()
                })
            }
            Request::AllOff {} => self.all_off(),
            Request::Arrange { version, .. } if version != self.store.changes => Err(
                "the settings were changed by somebody else in the meantime. Try again".to_owned(),
            ),
            Request::Arrange { settings, .. } => {
                let before = self.store.settings().clone();
                self.store.arrange(settings).map_err(failed).and_then(|()| {
                    self.refresh().inspect_err(|_| {
                        if let Err(error) = self.store.arrange(before) {
                            threads::log(&error.to_string());
                        }
                        self.report(Self::refresh);
                    })
                })
            }
        };
        match result {
            Ok(()) => Reply::Done {},
            Err(reason) => Reply::Refused { reason },
        }
    }

    fn take(&mut self, event: Event, stop: &mut bool) {
        let now = Instant::now();
        let mut output = Vec::new();
        match event {
            Event::Near(packet) => self.engine.near(packet, now, &mut output),
            Event::Far(far) => {
                if let Some(leaving) = self.leaving.iter().find(|one| one.id == far.tunnel) {
                    let (from, data) = (far.from, far.data);
                    return leaving.apart.order(Order::Far { from, data });
                }
                let node = self.nodes.iter();
                let mut node = node.filter(|(_, node)| node.id == Some(far.tunnel));
                let name = node.next().map(|(name, _)| name.clone());
                self.careful(name, |service| {
                    let mut output = Vec::new();
                    service
                        .engine
                        .far(far.tunnel, far.from, &far.data, now, &mut output);
                    service.send(output);
                });
            }
            Event::Asked { request, reply } => {
                match *request {
                    Request::Exit { name } => self.ask_exit(&name, reply, &mut output),
                    request => {
                        let answer = self.handle(request);
                        // Whoever asked may be gone.
                        let _ = reply.send(answer);
                    }
                }
            }
            Event::Moved => self.moved(),
            Event::Found { vpn, peer, found } => self.found(&vpn, peer, found),
            Event::News { turn, news } => {
                self.careful(self.turned(turn), |service| service.told(turn, news));
            }
            Event::Did { turn, reply, place } => {
                self.careful(self.turned(turn), |service| service.did(turn, reply));
                drop(place);
            }
            Event::Came {
                turn, from, data, ..
            } => self.careful(self.turned(turn), |service| {
                let mut output = Vec::new();
                if let Some((id, _)) = service.apart(turn) {
                    service.engine.far(id, from, &data, now, &mut output);
                }
                service.send(output);
            }),
            Event::Broken { turn, connection } => {
                let mut nodes = self.nodes.values().filter(|node| node.turn == turn);
                let is_now = nodes
                    .next()
                    .and_then(|node| node.stream.as_ref())
                    .is_some_and(|stream| stream.is_now(connection));
                if let Some((_, apart)) = self.apart(turn).filter(|_| is_now) {
                    apart.order(Order::Broken);
                }
            }
            Event::Open {
                turn,
                server,
                reply,
            } => self.open(turn, server, &reply),
            Event::Sending {
                turn,
                purpose,
                reply,
            } => self.sending(turn, purpose, &reply),
            Event::Stop => *stop = true,
        }
        self.send(output);
    }

    /// The last net below everything that comes from one VPN: a mistake of ours in it ends that VPN and not the others.
    /// Its traffic stays stopped, as after every end.
    fn careful(&mut self, name: Option<Name>, act: impl FnOnce(&mut Self)) {
        let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| act(self)));
        if let (Err(_), Some(name)) = (done, name) {
            self.end(&name, "what its server or its process said led to an error");
        }
    }

    /// Gives those that say goodbye the time for it, when nothing else is left to do.
    fn farewell(&mut self, events: &Receiver<Event>) {
        self.stopping = true;
        while !self.leaving.is_empty() {
            if let Ok(event @ (Event::Far(_) | Event::Did { .. })) = events.recv_timeout(TICK) {
                self.take(event, &mut false);
            }
            self.gone(apart::Leaving::is_late);
        }
    }

    fn work(&mut self, events: &Receiver<Event>) {
        let mut stop = false;
        let mut ticked = Instant::now();
        while !stop {
            let idle = self.nodes.is_empty()
                && self.leaving.is_empty()
                && self.failed.is_none()
                && !self.guarded;
            let wait = if idle {
                Duration::from_secs(3600)
            } else {
                TICK
            };
            match events.recv_timeout(wait.saturating_sub(ticked.elapsed().min(wait))) {
                Ok(event) => self.take(event, &mut stop),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => stop = true,
            }
            if ticked.elapsed() >= wait {
                ticked = Instant::now();
                self.gone(apart::Leaving::is_late);
                self.tick();
            }
        }
    }
}

/// True when the firewall has to stay until the VPNs are back.
fn keeps_guard(store: &Store) -> bool {
    let settings = store.settings();
    let always = |guard: Option<Guard>| guard == Some(Guard::Always);
    !store.on().is_empty()
        || settings
            .guards
            .values()
            .any(|guard| *guard == Guard::Always)
        || always(settings.otherwise.guard)
        || settings
            .rules
            .iter()
            .any(|rule| always(rule.guard) || rule.to == Target::Block)
}

/// Makes the place for the files, also when something else is there. That is kept.
fn make_room(state: &std::path::Path) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    if std::fs::symlink_metadata(state).is_ok_and(|found| !found.is_dir()) {
        let aside = (1..1000)
            .map(|number| state.with_extension(format!("old-{number}")))
            .find(|path| std::fs::symlink_metadata(path).is_err())
            .ok_or(io::ErrorKind::AlreadyExists)?;
        std::fs::rename(state, aside)?;
    }
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(state)?;
    std::fs::set_permissions(state, std::fs::Permissions::from_mode(0o700))
}

/// Runs until it is told to stop. Leaves the system as it was found.
pub(crate) fn run(owner: u32) -> anyhow::Result<()> {
    let state = places::state();
    let tell = |error: &dyn std::fmt::Display| threads::log(&error.to_string());
    #[cfg(target_os = "macos")]
    nix::unistd::setegid(nix::unistd::Gid::from_raw(
        tunnelrow_system::firewall::GROUP,
    ))?;
    // A disk that is full or broken is no reason to be without a guard, so nothing here ends the service.
    if let Err(error) = make_room(&state) {
        tell(&format!("{}: {error}", state.display()));
    }
    let _lock = threads::only_one(&state.join("lock"))?;
    let journal = Journal::open(places::journal());
    // The journal can be gone as well, so the firewall itself is asked too.
    let mut held = journal.changes.firewall || platform::has_guard() || places::held().exists();
    // Without the store nobody knows what may leave. Then the guard stays, and says why.
    let mut store = Store::found(state.clone(), held).unwrap_or_else(|error| {
        tell(&error);
        held |= !journal.known;
        Store::closed(state, error.to_string())
    });
    if store.why_closed().is_none()
        && let Err(error) = store.begin()
    {
        tell(&error);
    }
    let guard = if store.why_closed().is_some() {
        held
    } else {
        keeps_guard(&store)
    };
    if let Err(error) = platform::recover(journal, guard) {
        tell(&error);
    }
    if let Ok(program) = std::env::current_exe() {
        tunnelrow_system::cage::sweep_all(&program);
    }
    let missing = System::missing();
    anyhow::ensure!(
        missing.is_empty(),
        "these tools of the system are not there: {}",
        missing.join(", ")
    );
    let (sender, events) = sync_channel(QUEUE);
    let mut service = Service::new(store, sender.clone());
    service.held = held;
    service.guarded = guard;
    threads::listen_control(&places::run(), owner, &sender)?;
    threads::watch_network(&sender);
    threads::watch_signals(&sender)?;
    threads::log("started");
    service.report(Service::refresh);
    threads::tell_ready();
    service.work(&events);
    for name in service.nodes.keys().cloned().collect::<Vec<_>>() {
        service.close(&name);
    }
    service.nodes.clear();
    service.farewell(&events);
    // The machine shuts down, or a new version takes over. Nothing of a VPN that is on may leave in between.
    let guard = if service.store.why_closed().is_some() {
        service.held
    } else {
        keeps_guard(&service.store)
    };
    let left = service.leave(guard);
    let _ = std::fs::remove_file(places::socket());
    threads::log("stopped");
    left.map_err(|problem| anyhow::Error::new(io::Error::other(problem)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_overtakes_an_offer_that_waits() {
        let question = Question::Code {
            text: String::new(),
        };
        for (news, stays) in [
            (News::Refused(Purpose::Password), false),
            (News::Doubted(Purpose::Password), false),
            (News::Ask(question), false),
            (News::Mutual, true),
        ] {
            let mut node = Node::new(None, None);
            node.waiting = Some(Offer::default());
            node.overtake(&news);
            assert_eq!(node.waiting.is_some(), stays, "{news:?}");
        }
    }
}
