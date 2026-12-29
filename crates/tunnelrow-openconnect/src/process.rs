//! The program: starting it as an ordinary user, and the two sockets between it and us.

use crate::words;
use nix::sys::socket::{MsgFlags, send};
use socket2::SockRef;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};
use tunnelrow_system::cage::{self, Caged, User};
use tunnelrow_system::{command, handed, socket};

const BUFFER: usize = 1 << 20;
/// More than this without the end of a line is nothing that the program says.
const LONGEST: usize = 1 << 20;
const LARGEST_PACKET: usize = 1 << 16;
/// It signs out by itself in this time, and is ended after it.
const GOODBYE: Duration = Duration::from_secs(10);
const PAUSE: Duration = Duration::from_millis(50);
/// So long it may leave what we say unread.
const DEAF: Duration = Duration::from_secs(5);
/// So long the server may take to answer when it is told goodbye.
const LAST_TRY: Duration = Duration::from_secs(4);
/// macOS wants the family of a packet in front of it.
const FRONT: usize = if cfg!(target_os = "macos") { 4 } else { 0 };

enum Program {
    Caged(Caged),
    /// Only when this is not root, as in a test. The program itself refuses to run as root.
    Free(Child),
}

impl Program {
    fn is_gone(&mut self) -> bool {
        match self {
            Self::Caged(caged) => caged.is_gone(),
            Self::Free(child) => child.try_wait().is_ok_and(|done| done.is_some()),
        }
    }
}

impl Drop for Program {
    fn drop(&mut self) {
        if let Self::Free(child) = self {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

pub(crate) struct Process {
    child: Option<Program>,
    control: UnixStream,
    pub(crate) packets: Arc<UnixDatagram>,
    /// The way to the server for signing out. When that happens, nobody opens one any more.
    goodbye: Mutex<Option<(OwnedFd, SocketAddr)>>,
}

pub(crate) enum Heard {
    Word(String, String),
    Packet(Vec<u8>),
    /// It is gone.
    Silence,
}

fn thread(name: &str, work: impl FnOnce() + Send + 'static) -> io::Result<()> {
    thread::Builder::new()
        .name(name.to_owned())
        .spawn(work)
        .map(drop)
}

/// Puts a packet in the form that the program takes, and drops it when the queue is full, as every network does.
pub(crate) fn give(packets: &UnixDatagram, packet: &[u8]) {
    let family = match packet.first().map(|byte| byte >> 4) {
        Some(4) => nix::libc::AF_INET,
        Some(6) => nix::libc::AF_INET6,
        _ => return,
    };
    let framed;
    let data = if FRONT == 0 {
        packet
    } else {
        framed = [&family.to_be_bytes()[..], packet].concat();
        &framed
    };
    let _ = send(packets.as_raw_fd(), data, MsgFlags::MSG_DONTWAIT);
}

impl Process {
    /// Starts it. `tell` hears everything until it returns false.
    pub(crate) fn start(
        program: &Path,
        tell: impl Fn(Heard) -> bool + Clone + Send + 'static,
    ) -> io::Result<Self> {
        let (control, theirs) = UnixStream::pair()?;
        let (packets, their_packets) = UnixDatagram::pair()?;
        for socket in [SockRef::from(&packets), SockRef::from(&their_packets)] {
            // Smaller buffers only cost speed.
            let _ = socket.set_send_buffer_size(BUFFER);
            let _ = socket.set_recv_buffer_size(BUFFER);
        }
        let user = nix::unistd::geteuid()
            .is_root()
            .then(User::take)
            .transpose()?;
        let mut order = match &user {
            Some(user) => cage::command(program, user)?,
            None => Command::new(program),
        };
        order
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::from(OwnedFd::from(theirs)))
            .stdout(Stdio::from(OwnedFd::from(their_packets)))
            .stderr(Stdio::null());
        let child = match user {
            Some(user) => Program::Caged(Caged::start(&mut order, user)?),
            None => Program::Free(command::spawn(&mut order)?),
        };
        drop(order);
        let process = Self {
            child: Some(child),
            control,
            packets: Arc::new(packets),
            goodbye: Mutex::new(None),
        };
        process.control.set_write_timeout(Some(DEAF))?;
        #[cfg(target_os = "linux")]
        for filter in cage::filters()? {
            let _ = (&process.control).write_all(&words::line("filter", &filter));
        }
        // One that is gone already has said why, and that is heard below. Without this it never gets ready.
        let _ = (&process.control).write_all(&words::line("close", ""));
        let (reader, hear) = (process.control.try_clone()?, tell.clone());
        thread("openconnect", move || {
            listen(&reader, &hear);
            hear(Heard::Silence);
        })?;
        let packets = Arc::clone(&process.packets);
        thread("openconnect packets", move || {
            let mut buffer = vec![0; LARGEST_PACKET];
            loop {
                match packets.recv(&mut buffer) {
                    Ok(0) => return,
                    Ok(length) if length > FRONT => {
                        if !tell(Heard::Packet(buffer[FRONT..length].to_vec())) {
                            return;
                        }
                    }
                    Err(error) if error.kind() != io::ErrorKind::Interrupted => return,
                    _ => {}
                }
            }
        })?;
        Ok(process)
    }

    pub(crate) fn say(&self, word: &str, value: &str) -> io::Result<()> {
        self.unless_deaf((&self.control).write_all(&words::line(word, value)))
    }

    /// Hands a socket over. Without one the program hears that there is none.
    pub(crate) fn hand(&self, word: &str, socket: Option<&impl AsFd>) -> io::Result<()> {
        let Some(socket) = socket else {
            return self.say(word, "");
        };
        self.unless_deaf(handed::give(
            &self.control,
            &words::line(word, ""),
            socket.as_fd(),
        ))
    }

    /// Half a line would spoil the next one, so then it is over.
    fn unless_deaf(&self, said: io::Result<()>) -> io::Result<()> {
        if said.is_err() {
            let _ = self.control.shutdown(Shutdown::Both);
        }
        said
    }

    /// Whether the cage is as it should be. Nothing secret goes over before that.
    pub(crate) fn is_closed(&self) -> bool {
        match &self.child {
            Some(Program::Caged(caged)) => caged.is_closed(),
            other => other.is_some(),
        }
    }

    pub(crate) fn sign_out_with(&self, socket: OwnedFd, server: SocketAddr) {
        *self.goodbye.lock().unwrap_or_else(PoisonError::into_inner) = Some((socket, server));
    }
}

fn listen(mut control: &UnixStream, tell: &impl Fn(Heard) -> bool) {
    let mut waiting = Vec::new();
    let mut buffer = [0; 4096];
    loop {
        let length = match control.read(&mut buffer) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Ok(0) | Err(_) => return,
            Ok(length) => length,
        };
        waiting.extend(&buffer[..length]);
        while let Some(end) = waiting.iter().position(|byte| *byte == b'\n') {
            let line: Vec<u8> = waiting.drain(..=end).collect();
            let Some((word, value)) = words::split(&line[..end]) else {
                return;
            };
            if !tell(Heard::Word(word, value)) {
                return;
            }
        }
        if waiting.len() > LONGEST {
            return;
        }
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.packets.shutdown(Shutdown::Both);
        let Some(mut child) = self.child.take() else {
            return;
        };
        let told = self.say("stop", "").is_ok();
        let control = self.control.try_clone();
        let goodbye = self
            .goodbye
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .filter(|_| told);
        let packets = Arc::clone(&self.packets);
        // Nobody waits for it to sign out.
        let _ = thread("openconnect end", move || {
            let until = Instant::now() + GOODBYE;
            if let Ok(control) = control {
                let last = Self {
                    child: None,
                    control,
                    packets,
                    goodbye: Mutex::new(None),
                };
                let connection = goodbye
                    .and_then(|(socket, server)| socket::finish(socket, server, LAST_TRY).ok());
                let _ = last.hand("goodbye", connection.as_ref());
                while Instant::now() < until {
                    if child.is_gone() {
                        return;
                    }
                    thread::sleep(PAUSE);
                }
            }
        });
    }
}
