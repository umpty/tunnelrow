//! Connects over a plain socket, sends a ping of each size inside, and says what happened. For the lab only.
//! With `fast` the clock of this side runs that much faster, so keys get old soon.
//! `probe <server> <user> [weak] [name=<name>] [ping=<address>] [seconds=<n>] [fast=<n>]`, with SECRET and PASSWORD in the environment.

use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::time::{Duration, Instant};
use tunnelrow_l2tp::{Client, Config, Output, Secret, State};

fn sum(data: &[u8]) -> u16 {
    let mut sum: u32 = data
        .chunks(2)
        .map(|two| u32::from(two[0]) << 8 | u32::from(*two.get(1).unwrap_or(&0)))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !u16::try_from(sum).unwrap_or(0)
}

fn ping(from: Ipv4Addr, to: Ipv4Addr, size: u16, number: u16) -> Vec<u8> {
    let mut packet = vec![0x45, 0];
    packet.extend(size.to_be_bytes());
    packet.extend([0, 1, 0x40, 0, 64, 1, 0, 0]);
    packet.extend(from.octets());
    packet.extend(to.octets());
    let check = sum(&packet).to_be_bytes();
    packet[10..12].copy_from_slice(&check);
    packet.extend([8, 0, 0, 0, 0, 7]);
    packet.extend(number.to_be_bytes());
    packet.resize(usize::from(size), b'x');
    let check = sum(&packet[20..]).to_be_bytes();
    packet[22..24].copy_from_slice(&check);
    packet
}

fn main() -> std::io::Result<()> {
    let words: Vec<String> = std::env::args().skip(1).collect();
    let value = |name: &str| {
        let found = words.iter().find_map(|word| word.strip_prefix(name));
        found.map(str::to_owned)
    };
    let secret = |name| Secret::new(std::env::var(name).unwrap_or_default().into_bytes());
    let server: IpAddr = words[0].parse().map_err(std::io::Error::other)?;
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.set_read_timeout(Some(Duration::from_millis(50)))?;
    let look = UdpSocket::bind("0.0.0.0:0")?;
    look.connect((server, 500))?;
    let weak = words.iter().any(|word| word == "weak");
    let mtu = 1500 - 28 - Client::overhead(weak);
    let fast: u32 = value("fast=")
        .and_then(|text| text.parse().ok())
        .unwrap_or(1);
    let start = Instant::now();
    let clock = || start + start.elapsed() * fast;
    let mut client = Client::new(
        Config {
            server,
            local: look.local_addr()?.ip(),
            secret: secret("SECRET"),
            name: value("name="),
            user: words[1].clone(),
            password: secret("PASSWORD"),
            weak,
            mtu,
        },
        clock(),
    );
    let target: Option<Ipv4Addr> = value("ping=").and_then(|text| text.parse().ok());
    let seconds = value("seconds=").and_then(|text| text.parse().ok());
    let end = Instant::now() + Duration::from_secs(seconds.unwrap_or(20));
    let mut before = None;
    let (mut asked, mut came) = (0, 0);
    let mut next = Instant::now();
    let mut buffer = vec![0; 1 << 16];
    let mut say = std::io::stdout();
    while Instant::now() < end {
        let mut out = Vec::new();
        if let Ok((length, from)) = socket.recv_from(&mut buffer) {
            client.receive(&buffer[..length], from, clock(), &mut out);
        }
        client.tick(clock(), &mut out);
        if let (State::Up(given), Some(target)) = (client.state(), target)
            && Instant::now() >= next
        {
            next = Instant::now() + Duration::from_millis(200);
            asked += 1;
            let size = [84, 576, given.mtu][usize::from(asked % 3)];
            let packet = ping(given.address, target, size, asked);
            client.send(&packet, clock(), &mut out);
        }
        for one in out {
            match one {
                Output::Send { to, data } => drop(socket.send_to(&data, to)?),
                Output::Receive(packet) if packet.get(20) == Some(&0) => came += 1,
                Output::Receive(_) => {}
            }
        }
        if before.as_ref() != Some(client.state()) {
            before = Some(client.state().clone());
            writeln!(say, "{:?} weak={}", client.state(), client.weak())?;
        }
        if matches!(client.state(), State::Refused(_)) {
            break;
        }
    }
    let mut out = Vec::new();
    client.close(clock(), &mut out);
    for one in out {
        if let Output::Send { to, data } = one {
            socket.send_to(&data, to)?;
        }
    }
    writeln!(say, "pings {asked} answers {came}")
}
