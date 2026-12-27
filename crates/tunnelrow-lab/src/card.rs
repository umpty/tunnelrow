#![expect(
    unsafe_code,
    reason = "raw frames are only reachable through system calls"
)]
//! The other end of a fake network card of macOS, a pair of `feth` interfaces: every frame that leaves shows up here.

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;

const SET_INTERFACE: libc::c_ulong = 0x8020_426c;
const GET_LENGTH: libc::c_ulong = 0x4004_4266;
const AT_ONCE: libc::c_ulong = 0x8004_4270;
const WHOLE_HEADERS: libc::c_ulong = 0x8004_4275;
const PROMISCUOUS: libc::c_ulong = 0x2000_4269;
const WAIT: libc::c_ulong = 0x8010_426d;
const MOST_DEVICES: usize = 100;

pub struct Card {
    file: File,
    buffer: Vec<u8>,
}

fn checked(result: libc::c_int) -> io::Result<()> {
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

impl Card {
    pub fn open(interface: &str) -> io::Result<Self> {
        let open = |at| {
            File::options()
                .read(true)
                .write(true)
                .open(format!("/dev/bpf{at}"))
                .ok()
        };
        let file = (0..MOST_DEVICES)
            .find_map(open)
            .ok_or(io::ErrorKind::ResourceBusy)?;
        let mut name = [0_u8; 32];
        name.iter_mut()
            .zip(interface.bytes())
            .for_each(|(to, from)| *to = from);
        let mut length = 0_u32;
        let yes = 1_u32;
        let wait = libc::timeval {
            tv_sec: 0,
            tv_usec: 5000,
        };
        let raw = file.as_raw_fd();
        // SAFETY: each request reads or writes exactly the type that is given here, all of which live until the end.
        unsafe {
            checked(libc::ioctl(raw, GET_LENGTH, &raw mut length))?;
            checked(libc::ioctl(raw, SET_INTERFACE, name.as_ptr()))?;
            checked(libc::ioctl(raw, AT_ONCE, &raw const yes))?;
            checked(libc::ioctl(raw, WHOLE_HEADERS, &raw const yes))?;
            checked(libc::ioctl(raw, WAIT, &raw const wait))?;
            checked(libc::ioctl(raw, PROMISCUOUS))?;
        }
        Ok(Self {
            file,
            buffer: vec![0; usize::try_from(length).unwrap_or(4096)],
        })
    }

    /// The frames that came in, after at most a few milliseconds.
    pub fn frames(&mut self) -> io::Result<Vec<Vec<u8>>> {
        let length = self.file.read(&mut self.buffer)?;
        let mut frames = Vec::new();
        let mut at = 0;
        while let Some(head) = self.buffer[..length].get(at..at + 18) {
            let size = u32::from_ne_bytes([head[8], head[9], head[10], head[11]]) as usize;
            let start = at + usize::from(u16::from_ne_bytes([head[16], head[17]]));
            let Some(frame) = self.buffer[..length].get(start..start + size) else {
                break;
            };
            frames.push(frame.to_vec());
            at = (start + size + 3) & !3;
        }
        Ok(frames)
    }

    pub fn send(&mut self, frame: &[u8]) -> io::Result<()> {
        self.file.write_all(frame)
    }
}
