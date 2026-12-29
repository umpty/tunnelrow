//! Handing a socket over to another process.

use nix::sys::socket::{ControlMessage, MsgFlags, sendmsg};
use std::io::{self, IoSlice, Write};
use std::os::fd::{AsRawFd, BorrowedFd};
use std::os::unix::net::UnixStream;

/// Writes a line to a local connection, and a socket along with it.
pub fn give(mut stream: &UnixStream, line: &[u8], socket: BorrowedFd<'_>) -> io::Result<()> {
    let numbers = [socket.as_raw_fd()];
    let sent = sendmsg::<()>(
        stream.as_raw_fd(),
        &[IoSlice::new(line)],
        &[ControlMessage::ScmRights(&numbers)],
        MsgFlags::empty(),
        None,
    )?;
    stream.write_all(&line[sent..])
}
