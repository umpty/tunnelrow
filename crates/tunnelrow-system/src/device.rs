#![expect(
    unsafe_code,
    reason = "the interface of the system is only reachable through system calls"
)]
//! The one interface that all traffic for VPNs goes into.

use nix::fcntl::{FcntlArg, FdFlag};
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use std::fs::File;
use std::io::{self, Read, Write};
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
#[cfg(target_os = "macos")]
use std::os::fd::FromRawFd;
use std::os::fd::{AsFd, OwnedFd};
use std::time::{Duration, Instant};

/// Bytes before each packet that say which family it is.
#[cfg(target_os = "macos")]
const HEAD: usize = 4;
#[cfg(target_os = "linux")]
const HEAD: usize = 0;
pub const LARGEST: usize = 65_535;

#[derive(Debug)]
pub struct Device {
    file: File,
    name: String,
    /// Its other end wakes the reader when this is dropped.
    _alive: OwnedFd,
}

/// The side that waits for packets. It ends when the device is dropped.
#[derive(Debug)]
pub struct Reader {
    file: File,
    ended: OwnedFd,
}

fn checked(result: libc::c_int) -> io::Result<libc::c_int> {
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

#[cfg(target_os = "macos")]
fn open() -> io::Result<(OwnedFd, String)> {
    const CONTROL: &[u8] = b"com.apple.net.utun_control";
    const NAME: libc::c_int = 2;
    // SAFETY: `socket` takes no pointers.
    let raw = checked(unsafe {
        libc::socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL)
    })?;
    // SAFETY: the descriptor was just made and nothing else has it.
    let socket = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: the structure holds only numbers, for which zero is a value.
    let mut info: libc::ctl_info = unsafe { std::mem::zeroed() };
    for (to, from) in info.ctl_name.iter_mut().zip(CONTROL) {
        *to = from.cast_signed();
    }
    // SAFETY: CTLIOCGINFO reads and writes one ctl_info, which `info` is.
    checked(unsafe { libc::ioctl(raw, libc::CTLIOCGINFO, &raw mut info) })?;
    let size = size_of::<libc::sockaddr_ctl>();
    let address = libc::sockaddr_ctl {
        sc_len: u8::try_from(size).unwrap_or(0),
        sc_family: u8::try_from(libc::AF_SYSTEM).unwrap_or(0),
        ss_sysaddr: libc::AF_SYS_CONTROL.cast_unsigned().try_into().unwrap_or(0),
        sc_id: info.ctl_id,
        sc_unit: 0,
        sc_reserved: [0; 5],
    };
    let length = libc::socklen_t::try_from(size).unwrap_or(0);
    // SAFETY: the pointer is to a sockaddr_ctl of the given length, which lives until the call ends.
    checked(unsafe { libc::connect(raw, (&raw const address).cast(), length) })?;
    let mut name = [0_u8; libc::IFNAMSIZ];
    let mut length = libc::socklen_t::try_from(name.len()).unwrap_or(0);
    // SAFETY: the kernel writes at most `length` bytes into `name`.
    checked(unsafe {
        libc::getsockopt(
            raw,
            libc::SYSPROTO_CONTROL,
            NAME,
            name.as_mut_ptr().cast(),
            &raw mut length,
        )
    })?;
    let name = name
        .iter()
        .take_while(|byte| **byte != 0)
        .map(|byte| char::from(*byte))
        .collect();
    Ok((socket, name))
}

#[cfg(target_os = "linux")]
fn open() -> io::Result<(OwnedFd, String)> {
    const NAME: &[u8] = b"tunnelrow0";
    let file = File::options()
        .read(true)
        .write(true)
        .open("/dev/net/tun")?;
    // SAFETY: the structure holds only numbers, for which zero is a value.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (to, from) in request.ifr_name.iter_mut().zip(NAME) {
        *to = libc::c_char::from_ne_bytes([*from]);
    }
    request.ifr_ifru.ifru_flags =
        libc::c_short::try_from(libc::IFF_TUN | libc::IFF_NO_PI).unwrap_or(0);
    // SAFETY: TUNSETIFF reads one ifreq, which `request` is.
    checked(unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &raw mut request) })?;
    Ok((file.into(), String::from_utf8_lossy(NAME).into_owned()))
}

impl Device {
    /// Makes the interface. It goes away with both halves, also when the program is killed.
    pub fn open() -> io::Result<(Self, Reader)> {
        let _alone = crate::command::alone();
        let (descriptor, name) = open()?;
        let file: File = descriptor.into();
        let (ended, alive) = nix::unistd::pipe()?;
        for descriptor in [file.as_fd(), ended.as_fd(), alive.as_fd()] {
            nix::fcntl::fcntl(descriptor, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))?;
        }
        let reader = Reader {
            file: file.try_clone()?,
            ended,
        };
        Ok((
            Self {
                file,
                name,
                _alive: alive,
            },
            reader,
        ))
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn send(&self, packet: &[u8]) -> io::Result<()> {
        if HEAD == 0 {
            return (&self.file).write(packet).map(|_| ());
        }
        let six = packet.first().is_some_and(|first| first >> 4 == 6);
        let family = if six { libc::AF_INET6 } else { libc::AF_INET }.to_be_bytes();
        let parts = [io::IoSlice::new(&family), io::IoSlice::new(packet)];
        (&self.file).write_vectored(&parts).map(|_| ())
    }
}

/// Waits until an interface that was closed is gone. macOS takes a moment for that.
pub fn wait_until_gone(name: &str) {
    const PATIENCE: Duration = Duration::from_secs(3);
    let started = Instant::now();
    while nix::net::if_::if_nametoindex(name).is_ok() && started.elapsed() < PATIENCE {
        std::thread::sleep(Duration::from_millis(5));
    }
}

impl Reader {
    pub fn ended(&self) -> bool {
        let mut waiting = [PollFd::new(self.ended.as_fd(), PollFlags::POLLIN)];
        poll(&mut waiting, PollTimeout::ZERO).is_ok_and(|ready| ready > 0)
    }

    /// Waits for the next packet of a program. Fails when the interface is gone.
    pub fn receive(&mut self, buffer: &mut Vec<u8>) -> io::Result<()> {
        let mut waiting = [
            PollFd::new(self.file.as_fd(), PollFlags::POLLIN),
            PollFd::new(self.ended.as_fd(), PollFlags::POLLIN),
        ];
        while poll(&mut waiting, PollTimeout::NONE).or_else(again)? == 0 {}
        if waiting[1].any().unwrap_or(true) {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        buffer.resize(HEAD + LARGEST, 0);
        let length = self.file.read(buffer)?;
        if length.saturating_sub(HEAD) == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        buffer.truncate(length);
        buffer.drain(..HEAD);
        Ok(())
    }
}

fn again(error: nix::Error) -> nix::Result<i32> {
    if error == nix::Error::EINTR {
        Ok(0)
    } else {
        Err(error)
    }
}
