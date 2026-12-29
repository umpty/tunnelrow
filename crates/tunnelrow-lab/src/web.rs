//! A web server at every address of the small internet. It says who asked, or sends a large file.

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{Socket, SocketBuffer};
use smoltcp::time::Instant as Moment;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address, Ipv6Address};
use std::collections::{HashMap, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Instant;

const PORT: u16 = 80;
const CONNECTIONS: usize = 16;
const BUFFER: usize = 1 << 19;
const SIZE: usize = 1500;

#[derive(Default)]
struct Line {
    incoming: VecDeque<Vec<u8>>,
    outgoing: Vec<Vec<u8>>,
}

struct Incoming(Vec<u8>);
struct Outgoing<'a>(&'a mut Vec<Vec<u8>>);

impl RxToken for Incoming {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, take: F) -> R {
        take(&self.0)
    }
}

impl TxToken for Outgoing<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, length: usize, fill: F) -> R {
        let mut packet = vec![0; length];
        let result = fill(&mut packet);
        self.0.push(packet);
        result
    }
}

impl Device for Line {
    type RxToken<'a> = Incoming;
    type TxToken<'a> = Outgoing<'a>;

    fn receive(&mut self, _: Moment) -> Option<(Incoming, Outgoing<'_>)> {
        self.incoming
            .pop_front()
            .map(|packet| (Incoming(packet), Outgoing(&mut self.outgoing)))
    }

    fn transmit(&mut self, _: Moment) -> Option<Outgoing<'_>> {
        Some(Outgoing(&mut self.outgoing))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ip;
        capabilities.max_transmission_unit = SIZE;
        capabilities
    }
}

/// A connection that somebody else answers, on this machine.
struct Passage {
    handle: SocketHandle,
    other: Option<TcpStream>,
    /// What the other side still has to take.
    waiting: Vec<u8>,
    ended: bool,
}

pub(crate) struct Web {
    passages: Vec<Passage>,
    behind: Option<(u16, SocketAddr)>,
    line: Line,
    interface: Interface,
    sockets: SocketSet<'static>,
    connections: Vec<SocketHandle>,
    /// What is left to send on each connection: the first bytes, and how many more.
    answers: HashMap<SocketHandle, (Vec<u8>, usize)>,
    started: Instant,
}

impl Default for Web {
    fn default() -> Self {
        let mut line = Line::default();
        let mut interface =
            Interface::new(Config::new(HardwareAddress::Ip), &mut line, Moment::ZERO);
        let (four, six) = (
            Ipv4Address::new(198, 51, 100, 254),
            Ipv6Address::new(0x2001, 0xdb8, 0xf, 0, 0, 0, 0, 0xfe),
        );
        interface.update_ip_addrs(|own| {
            let _ = own.push(IpCidr::new(IpAddress::Ipv4(four), 24));
            let _ = own.push(IpCidr::new(IpAddress::Ipv6(six), 64));
        });
        // With a way to everywhere that leads to itself, it takes packets for every address.
        interface.set_any_ip(true);
        let _ = interface.routes_mut().add_default_ipv4_route(four);
        let _ = interface.routes_mut().add_default_ipv6_route(six);
        let mut sockets = SocketSet::new(Vec::new());
        let buffer = || SocketBuffer::new(vec![0; BUFFER]);
        let connections = (0..CONNECTIONS)
            .map(|_| sockets.add(Socket::new(buffer(), buffer())))
            .collect();
        let answers = HashMap::new();
        Self {
            passages: Vec::new(),
            behind: None,
            line,
            interface,
            sockets,
            connections,
            answers,
            started: Instant::now(),
        }
    }
}

impl Passage {
    fn pass(&mut self, socket: &mut Socket<'_>, port: u16, to: SocketAddr) {
        if !socket.is_open() {
            (self.other, self.ended) = (None, false);
            self.waiting.clear();
            let _ = socket.listen(port);
            return;
        }
        if self.other.is_none() && socket.may_recv() && !self.ended {
            self.other = TcpStream::connect(to).ok();
            if let Some(other) = &self.other {
                let _ = other.set_nodelay(true);
                let _ = other.set_nonblocking(true);
            } else {
                socket.abort();
                return;
            }
        }
        let Some(other) = &mut self.other else {
            return;
        };
        while socket.can_recv() && self.waiting.len() < BUFFER {
            let taken = socket.recv(|bytes| {
                self.waiting.extend_from_slice(bytes);
                (bytes.len(), bytes.len())
            });
            if taken.unwrap_or(0) == 0 {
                break;
            }
        }
        while !self.waiting.is_empty() {
            match other.write(&self.waiting) {
                Ok(length) if length > 0 => drop(self.waiting.drain(..length)),
                _ => break,
            }
        }
        while !self.ended && socket.can_send() {
            let read = socket.send(|room| match other.read(room) {
                Ok(length) => (length, Ok(length)),
                Err(error) => (0, Err(error)),
            });
            match read {
                Ok(Ok(length)) if length > 0 => {}
                Ok(Err(error)) if error.kind() == ErrorKind::WouldBlock => break,
                _ => self.ended = true,
            }
        }
        if self.ended || !socket.may_recv() && self.waiting.is_empty() {
            self.ended = true;
            self.other = None;
            socket.close();
        }
    }
}

impl Web {
    /// Lets this port of every address lead to a server on this machine.
    pub(crate) fn lead(&mut self, port: u16, to: SocketAddr) {
        self.behind = Some((port, to));
        for _ in 0..CONNECTIONS {
            let buffer = || SocketBuffer::new(vec![0; BUFFER]);
            self.passages.push(Passage {
                handle: self.sockets.add(Socket::new(buffer(), buffer())),
                other: None,
                waiting: Vec::new(),
                ended: false,
            });
        }
    }

    fn pass(&mut self) {
        if let Some((port, to)) = self.behind {
            for passage in &mut self.passages {
                passage.pass(self.sockets.get_mut(passage.handle), port, to);
            }
        }
    }

    pub(crate) fn take(&mut self, packet: Vec<u8>) -> Vec<Vec<u8>> {
        self.line.incoming.push_back(packet);
        self.tick()
    }

    pub(crate) fn tick(&mut self) -> Vec<Vec<u8>> {
        let now =
            || Moment::from_micros(i64::try_from(self.started.elapsed().as_micros()).unwrap_or(0));
        let now = now();
        for handle in &self.connections {
            let socket = self.sockets.get_mut::<Socket<'_>>(*handle);
            if !socket.is_open() {
                self.answers.remove(handle);
                let _ = socket.listen(PORT);
            }
        }
        self.interface.poll(now, &mut self.line, &mut self.sockets);
        self.pass();
        for handle in &self.connections {
            Self::serve(
                *handle,
                self.sockets.get_mut::<Socket<'_>>(*handle),
                &mut self.answers,
            );
        }
        self.interface.poll(now, &mut self.line, &mut self.sockets);
        std::mem::take(&mut self.line.outgoing)
    }

    fn serve(
        handle: SocketHandle,
        socket: &mut Socket<'_>,
        answers: &mut HashMap<SocketHandle, (Vec<u8>, usize)>,
    ) {
        if socket.can_recv() && !answers.contains_key(&handle) {
            let asked =
                socket.recv(|bytes| (bytes.len(), String::from_utf8_lossy(bytes).into_owned()));
            let who = socket
                .remote_endpoint()
                .map_or_default(|end| end.addr.to_string());
            let size = asked
                .ok()
                .and_then(|text| text.split("/size/").nth(1)?.split(' ').next()?.parse().ok());
            let head = "HTTP/1.0 200 OK\r\nConnection: close\r\n\r\n";
            let (body, more) = if let Some(size) = size {
                (String::new(), size)
            } else {
                (who, 0)
            };
            answers.insert(handle, (format!("{head}{body}").into_bytes(), more));
        }
        let Some((first, more)) = answers.get_mut(&handle) else {
            return;
        };
        while socket.can_send() && !(first.is_empty() && *more == 0) {
            if first.is_empty() {
                let sent = socket.send(|room| {
                    let length = room.len().min(*more);
                    room[..length].fill(b'x');
                    (length, length)
                });
                *more -= sent.unwrap_or(*more);
            } else {
                let sent = socket.send_slice(first).unwrap_or(first.len());
                first.drain(..sent);
            }
        }
        if first.is_empty() && *more == 0 {
            socket.close();
        }
    }
}
