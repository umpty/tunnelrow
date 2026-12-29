#![expect(
    unsafe_code,
    reason = "a program that means harm asks the system itself"
)]
//! What a process does that somebody took over: everything that it can, to the service and to the machine. The tests of
//! the service run on it. The word after "hostile" says what it tries.

use std::io::{BufReader, BufWriter, Write};
use std::net::{TcpStream, UdpSocket};
use std::os::unix::net::UnixStream;
use std::process::Command;
use std::time::Duration;
use tunnelrow_core::adapter::State;
use tunnelrow_core::apart::{About, Order, Reply};
use tunnelrow_core::kind::{News, Purpose, Question};
use tunnelrow_core::profile::Offer;

type Out = BufWriter<UnixStream>;

pub fn act(what: &str, mut from: BufReader<UnixStream>, mut out: Out) {
    let mut say = |reply: &Reply| reply.write(&mut out).and_then(|()| out.flush()).is_ok();
    match what.trim_start_matches("hostile").trim_start_matches(' ') {
        "numbers" => {
            for number in [u64::MAX, 0, 1] {
                say(&about(Some(number), u16::MAX, u16::MAX));
                say(&about(Some(number), 0, 0));
            }
            say(&Reply::Tell(News::Offer(offer(1))));
        }
        "offers" => {
            let mut turn = 0_u32;
            while say(&Reply::Tell(News::Offer(offer(turn)))) {
                turn += 1;
            }
        }
        "news" => while NEWS.iter().all(|news| say(&Reply::Tell(news()))) {},
        "packets" => {
            say(&about(None, 0, 1));
            say(&Reply::Tell(News::Offer(offer(1))));
            let packet = Reply::Receive(vec![0x45; 65_000]);
            let small = Reply::Receive(Vec::new());
            while say(&packet) && (0..100).all(|_| say(&small)) {}
        }
        "garbage" => {
            let _ = out.write_all(&[255; 4096]).and_then(|()| out.flush());
        }
        "deaf" => {
            say(&about(None, 0, 1));
            say(&Reply::Tell(News::Offer(offer(1))));
            std::thread::sleep(Duration::from_secs(3600));
        }
        "memory" => {
            let took = own_memory();
            say(&Reply::Tell(News::Ended { reason: took }));
        }
        "shared" => {
            let took = shared_memory();
            say(&Reply::Tell(News::Ended { reason: took }));
        }
        "threads" => {
            let mut count = 0;
            while count < 4000 && std::thread::Builder::new().spawn(busy).is_ok() {
                count += 1;
            }
            busy();
        }
        "end" => {
            let mut over = about(None, 0, 1);
            if let Reply::About(about) = &mut over {
                about.state = State::Ended;
            }
            say(&over);
            busy();
        }
        _ => {
            let reason = format!("it could: {}", tried().join(", "));
            say(&Reply::Tell(News::Ended { reason }));
        }
    }
    // Until the service lets go.
    while !matches!(Order::read(&mut from), Ok(Order::Close) | Err(_)) {}
}

fn busy() {
    loop {
        std::hint::spin_loop();
    }
}

/// Enough to show that nothing stops it, and not enough to stop the machine of the test.
const MOST: usize = 1200;

/// Takes memory of its own until there is no more, and says how many MB that were.
fn own_memory() -> String {
    let mut taken: Vec<Vec<u8>> = Vec::new();
    while taken.len() < MOST {
        let mut more = Vec::new();
        if more.try_reserve_exact(1 << 20).is_err() {
            break;
        }
        more.resize(1 << 20, 1);
        if taken.try_reserve(1).is_err() {
            break;
        }
        taken.push(more);
    }
    let count = taken.len();
    drop(taken);
    format!("{count} MB")
}

/// The same with memory that could be shared with others.
fn shared_memory() -> String {
    let size = 1 << 20;
    let mut count = 0;
    while count < MOST {
        // SAFETY: this asks for new memory at an address that the system chooses, so nothing else is there. When it
        // gives some, all of it is written once, and nobody else knows of it.
        let took = unsafe {
            let how = (
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_ANON,
            );
            let place = libc::mmap(std::ptr::null_mut(), size, how.0, how.1, -1, 0);
            let took = place != libc::MAP_FAILED;
            if took {
                std::ptr::write_bytes(place.cast::<u8>(), 1, size);
            }
            took
        };
        if !took {
            break;
        }
        count += 1;
    }
    format!("{count} MB")
}

const NEWS: [fn() -> News; 5] = [
    || News::Connecting,
    || News::Lost {
        reason: Some("x".repeat(500_000)),
    },
    || News::Refused(Purpose::Password),
    || {
        News::Ask(Question::Code {
            text: "y".repeat(500_000),
            reason: Some("y".repeat(500_000)),
        })
    },
    || News::Packet(vec![0; 1000]),
];

fn about(agreed: Option<u64>, overhead: u16, step: u16) -> Reply {
    Reply::About(About {
        state: State::Up,
        agreed,
        overhead,
        step,
        weak: false,
        unproven: false,
        usual: false,
    })
}

/// A large one that differs from the one before.
fn offer(turn: u32) -> Offer {
    let networks = (0..4000_u32).map(|at| {
        let address = std::net::Ipv4Addr::from(0x0a43_0000 + (at * 16) + (turn % 2) * 8);
        ipnet(address)
    });
    Offer {
        addresses: vec![
            "10.66.0.2"
                .parse()
                .unwrap_or(std::net::IpAddr::from([0; 4])),
        ],
        networks: networks.collect(),
        ..Offer::default()
    }
}

fn ipnet(address: std::net::Ipv4Addr) -> ipnet::IpNet {
    ipnet::IpNet::new_assert(address.into(), 29)
}

/// Everything that it must not be able to do, and was.
fn tried() -> Vec<&'static str> {
    let service = std::os::unix::process::parent_id();
    let me = std::process::id();
    let starts = |tool: &str| Command::new(tool).arg("0").spawn().is_ok();
    let tests: [(&str, bool); 9] = [
        ("read a file", std::fs::read("/etc/hosts").is_ok()),
        ("write a file", std::fs::write("/tmp/hostile", "x").is_ok()),
        ("list files", std::fs::read_dir("/etc").is_ok()),
        (
            "start a program",
            starts("/bin/sleep") || starts("/usr/bin/true"),
        ),
        ("open a socket", UdpSocket::bind("127.0.0.1:0").is_ok()),
        (
            "connect",
            TcpStream::connect_timeout(&([198, 51, 100, 1], 80).into(), Duration::from_secs(1))
                .is_ok(),
        ),
        (
            "ask the service",
            ["/run/tunnelrow/control", "/var/run/tunnelrow/control"]
                .iter()
                .any(|path| UnixStream::connect(path).is_ok()),
        ),
        (
            "look at the service",
            std::fs::read(format!("/proc/{service}/status")).is_ok(),
        ),
        (
            "read its own memory map",
            std::fs::read(format!("/proc/{me}/maps")).is_ok(),
        ),
    ];
    tests
        .into_iter()
        .filter_map(|(what, could)| could.then_some(what))
        .collect()
}
