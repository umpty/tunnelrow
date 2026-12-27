//! The same protocol over TCP, where each message has its length in front. The connection belongs to the system, so
//! this one runs in threads of its own.

use crate::session::{Session, Start};
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::thread;
use std::time::{Duration, Instant};
use tunnelrow_core::adapter::{Action, Adapter, State};
use tunnelrow_core::kind::{self, Answer, Driver, News, Outside, Running, Teller};
use tunnelrow_core::profile::{Kind, Secrets};

const TICK: Duration = Duration::from_millis(200);
const PATIENCE: Duration = Duration::from_secs(10);
const MOST_PACKETS: usize = 512;

pub struct Tcp;

enum Order {
    Packet(Vec<u8>),
    Answer(Answer),
    Renew,
    /// A message of the server, and over which connection.
    Came(u64, Vec<u8>),
    Closed(u64),
    Stop,
}

struct Handle {
    orders: Sender<Order>,
    waiting: Arc<AtomicUsize>,
}

impl Driver for Tcp {
    fn start(&self, start: kind::Start) -> Result<Box<dyn Running>, String> {
        let (Kind::OpenVpn(profile), Some(Secrets::Texts(texts))) =
            (&start.profile.kind, &start.secrets)
        else {
            return Err("its keys are gone. Import it again".to_owned());
        };
        let session = Session::new(Start {
            profile,
            texts,
            servers: start.servers.clone(),
        })?;
        let (orders, heard) = channel();
        let waiting = Arc::new(AtomicUsize::new(0));
        let line = Line {
            session,
            outside: start.outside,
            news: start.news,
            orders: orders.clone(),
            stream: None,
            turn: 0,
            last: State::Connecting,
        };
        let count = Arc::clone(&waiting);
        thread::Builder::new()
            .name("openvpn".to_owned())
            .spawn(move || line.run(&heard, &count))
            .map_err(|error| error.to_string())?;
        Ok(Box::new(Handle { orders, waiting }))
    }
}

impl Running for Handle {
    fn packet(&mut self, packet: &[u8]) {
        if self.waiting.fetch_add(1, Ordering::Relaxed) >= MOST_PACKETS {
            self.waiting.fetch_sub(1, Ordering::Relaxed);
            return;
        }
        let _ = self.orders.send(Order::Packet(packet.to_vec()));
    }

    fn answer(&mut self, answer: Answer) {
        let _ = self.orders.send(Order::Answer(answer));
    }

    fn renew(&mut self) {
        let _ = self.orders.send(Order::Renew);
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        let _ = self.orders.send(Order::Stop);
    }
}

struct Line {
    session: Session,
    outside: Arc<dyn Outside>,
    news: Teller,
    orders: Sender<Order>,
    stream: Option<(SocketAddr, TcpStream)>,
    turn: u64,
    last: State,
}

impl Line {
    fn run(mut self, heard: &Receiver<Order>, waiting: &AtomicUsize) {
        let mut ticked = Instant::now();
        loop {
            let mut actions = Vec::new();
            let order = heard.recv_timeout(TICK.saturating_sub(ticked.elapsed()));
            let now = Instant::now();
            match order {
                Ok(Order::Packet(packet)) => {
                    waiting.fetch_sub(1, Ordering::Relaxed);
                    let nobody = std::net::Ipv4Addr::UNSPECIFIED.into();
                    self.session.outbound(&packet, nobody, now, &mut actions);
                }
                Ok(Order::Answer(answer)) => self.session.answer(answer, now, &mut actions),
                Ok(Order::Renew) => {
                    self.hang_up();
                    self.session.renew();
                }
                Ok(Order::Came(turn, data)) if turn == self.turn => {
                    if let Some((server, _)) = self.stream {
                        self.session.inbound(&data, server, now, &mut actions);
                    }
                }
                Ok(Order::Closed(turn)) if turn == self.turn && self.stream.is_some() => {
                    self.hang_up();
                    self.session.broken(now, &mut actions);
                }
                Ok(Order::Came(..) | Order::Closed(_)) | Err(RecvTimeoutError::Timeout) => {}
                Ok(Order::Stop) | Err(RecvTimeoutError::Disconnected) => {
                    self.session.close(now, &mut actions);
                    self.act(actions);
                    return self.hang_up();
                }
            }
            if ticked.elapsed() >= TICK {
                ticked = Instant::now();
                self.session.tick(ticked, &mut actions);
            }
            if !self.act(actions) {
                return self.hang_up();
            }
            let state = self.session.health(Instant::now()).state;
            if state != self.last {
                self.last = state;
                let news = match (state, self.session.offer()) {
                    (State::Lost, _) => News::Lost,
                    (State::Up, Some(offer)) => News::Offer(offer.clone()),
                    _ => continue,
                };
                self.news.tell(news);
            }
        }
    }

    fn hang_up(&mut self) {
        self.turn += 1;
        if let Some((_, stream)) = self.stream.take() {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }

    /// False when it is over.
    fn act(&mut self, actions: Vec<Action>) -> bool {
        let mut left: std::collections::VecDeque<Action> = actions.into();
        while let Some(action) = left.pop_front() {
            let going = match action {
                Action::Send { to, data } => {
                    if self.send(to, &data).is_none() {
                        self.hang_up();
                        let mut more = Vec::new();
                        self.session.broken(Instant::now(), &mut more);
                        // What was meant for this connection is of no use for the next one.
                        left.retain(|action| !matches!(action, Action::Send { .. }));
                        left.extend(more);
                    }
                    true
                }
                Action::Receive(packet) => self.news.tell(News::Packet(packet)),
                Action::Tell(news) => {
                    let is_over = matches!(news, News::Ended { .. });
                    self.news.tell(news) && !is_over
                }
                Action::Hand(_) => true,
            };
            if !going {
                return false;
            }
        }
        true
    }

    fn send(&mut self, to: SocketAddr, data: &[u8]) -> Option<()> {
        let length = u16::try_from(data.len()).ok()?;
        if self.stream.as_ref().is_none_or(|(server, _)| *server != to) {
            self.hang_up();
            let stream = self.outside.tcp(to, PATIENCE).ok()?;
            stream.set_write_timeout(Some(PATIENCE)).ok()?;
            let (reader, orders, turn) = (stream.try_clone().ok()?, self.orders.clone(), self.turn);
            thread::Builder::new()
                .name("openvpn-in".to_owned())
                .spawn(move || listen(reader, turn, &orders))
                .ok()?;
            self.stream = Some((to, stream));
        }
        let (_, stream) = self.stream.as_mut()?;
        stream
            .write_all(&[&length.to_be_bytes(), data].concat())
            .ok()
    }
}

fn listen(mut stream: TcpStream, turn: u64, orders: &Sender<Order>) {
    let mut head = [0; 2];
    while stream.read_exact(&mut head).is_ok() {
        let mut data = vec![0; usize::from(u16::from_be_bytes(head))];
        if stream.read_exact(&mut data).is_err() || orders.send(Order::Came(turn, data)).is_err() {
            break;
        }
    }
    let _ = orders.send(Order::Closed(turn));
}
