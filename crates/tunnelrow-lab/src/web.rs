//! A web server at every address of the small internet. It says who asked, or sends a large file.

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{Socket, SocketBuffer};
use smoltcp::time::Instant as Moment;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address, Ipv6Address};
use std::collections::{HashMap, VecDeque};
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

pub(crate) struct Web {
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
            line,
            interface,
            sockets,
            connections,
            answers,
            started: Instant::now(),
        }
    }
}

impl Web {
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
