//! Connects over a plain socket, sends a ping of each size inside, and says what happened. For the lab only.
//! With `fast` the clock of this side runs that much faster once it is connected, so keys get old soon.
//! `probe <server> <user> [weak] [name=<name>] [ping=<address>] [seconds=<n>] [fast=<n>]
//! [port=<own port>] [plain] [rude] [trace]`, with SECRET and PASSWORD in the environment.

use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};
use tunnelrow_l2tp::{Client, Config, Output, Proof, Secret, State};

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

#[expect(clippy::too_many_lines, reason = "it is read from top to bottom")]
fn main() -> std::io::Result<()> {
    let words: Vec<String> = std::env::args().skip(1).collect();
    let value = |name: &str| {
        let found = words.iter().find_map(|word| word.strip_prefix(name));
        found.map(str::to_owned)
    };
    let secret = |name| Secret::new(std::env::var(name).unwrap_or_default().into_bytes());
    let server: IpAddr = words[0].parse().map_err(std::io::Error::other)?;
    let port = value("port=").unwrap_or_else(|| "0".to_owned());
    let socket = UdpSocket::bind(format!("0.0.0.0:{port}"))?;
    socket.set_read_timeout(Some(Duration::from_millis(50)))?;
    let look = UdpSocket::bind("0.0.0.0:0")?;
    look.connect((server, 500))?;
    let weak = words.iter().any(|word| word == "weak");
    let mtu = 1500 - 28 - Client::overhead(weak);
    let fast: u32 = value("fast=")
        .and_then(|text| text.parse().ok())
        .unwrap_or(1);
    let start = Instant::now();
    let stands = std::cell::Cell::new(None::<Instant>);
    let clock = || match stands.get() {
        Some(since) => since + since.elapsed() * fast,
        None => Instant::now(),
    };
    let trace = words.iter().any(|word| word == "trace");
    let note = |way: &str, other: SocketAddr, size: usize| {
        if trace {
            let after = start.elapsed().as_secs_f32();
            let _ = writeln!(
                std::io::stdout(),
                "{after:7.2} {way:3} {} {size}",
                other.port()
            );
        }
    };
    let mut client = Client::new(
        Config {
            server,
            local: look.local_addr()?.ip(),
            secret: secret("SECRET"),
            name: value("name="),
            user: words[1].clone(),
            password: secret("PASSWORD"),
            weak,
            alone: !words.iter().any(|word| word == "beside"),
            proven: false,
            proof: if words.iter().any(|word| word == "plain") {
                Proof::Any
            } else {
                Proof::Once
            },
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
            note("in", from, length);
            client.receive(&buffer[..length], from, clock(), &mut out);
        }
        client.tick(clock(), &mut out);
        if stands.get().is_none() && matches!(client.state(), State::Up(_)) {
            stands.set(Some(Instant::now()));
        }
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
                Output::Send { to, data } => {
                    note("out", to, data.len());
                    socket.send_to(&data, to)?;
                }
                Output::Receive(packet) if packet.get(20) == Some(&0) => came += 1,
                Output::Receive(_) => {}
            }
        }
        if before.as_ref() != Some(client.state()) {
            before = Some(client.state().clone());
            let after = start.elapsed().as_secs_f32();
            writeln!(
                say,
                "{:?} weak={} {} after {after:.1} s",
                client.state(),
                client.weak(),
                client.ciphers().unwrap_or_default()
            )?;
        }
        if matches!(client.state(), State::Refused(_)) {
            break;
        }
    }
    if words.iter().any(|word| word == "rude") {
        return writeln!(say, "gone without a word");
    }
    let mut out = Vec::new();
    client.close(clock(), &mut out);
    let mut gone = false;
    let end = Instant::now() + Duration::from_secs(3);
    while Instant::now() < end {
        for one in out.drain(..) {
            if let Output::Send { to, data } = one {
                note("out", to, data.len());
                socket.send_to(&data, to)?;
            }
        }
        if gone {
            break;
        }
        if let Ok((length, from)) = socket.recv_from(&mut buffer) {
            note("in", from, length);
            client.receive(&buffer[..length], from, clock(), &mut out);
        }
        gone = client.leave(clock(), &mut out);
    }
    writeln!(say, "pings {asked} answers {came}")
}
