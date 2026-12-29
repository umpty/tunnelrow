#![expect(
    unsafe_code,
    reason = "a connection can only be taken from everybody who holds it through a system call"
)]
//! Sockets that go around our own interface, and the question who is at the other end.

use nix::unistd::Uid;
use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::time::Duration;

const BUFFER: usize = 4 << 20;

/// Whether another program on this machine speaks `IPsec`, such as the VPN of the system. They all sit on this port.
pub fn is_ipsec_taken() -> bool {
    let bound = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 500));
    bound.is_err_and(|error| error.kind() == io::ErrorKind::AddrInUse)
}

/// A socket that talks to one server over the network of this machine, whatever the routes say.
pub fn outside(server: SocketAddr, interface: &str) -> io::Result<UdpSocket> {
    let socket = datagrams(server)?;
    around(&socket, interface, server.is_ipv6())?;
    anywhere(socket, server)
}

/// The same for our own interface and nothing else.
pub fn inside(server: SocketAddr, interface: &str) -> io::Result<UdpSocket> {
    let socket = datagrams(server)?;
    within(&socket, interface, server.is_ipv6())?;
    anywhere(socket, server)
}

fn datagrams(server: SocketAddr) -> io::Result<Socket> {
    let domain = if server.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
}

fn anywhere(socket: Socket, server: SocketAddr) -> io::Result<UdpSocket> {
    // Smaller buffers only cost speed.
    let _ = socket.set_recv_buffer_size(BUFFER);
    let _ = socket.set_send_buffer_size(BUFFER);
    let any: SocketAddr = if server.is_ipv6() {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    };
    socket.bind(&any.into())?;
    Ok(socket.into())
}

fn within(socket: &Socket, interface: &str, six: bool) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let _ = six;
        socket.bind_device(Some(interface.as_bytes()))
    }
    #[cfg(target_os = "macos")]
    around(socket, interface, six)
}

#[cfg(target_os = "macos")]
fn around(socket: &Socket, interface: &str, six: bool) -> io::Result<()> {
    let index = nix::net::if_::if_nametoindex(interface)?;
    let index = std::num::NonZeroU32::new(index);
    if six {
        socket.bind_device_by_index_v6(index)
    } else {
        socket.bind_device_by_index_v4(index)
    }
}

#[cfg(target_os = "linux")]
fn around(socket: &Socket, _: &str, _: bool) -> io::Result<()> {
    socket.set_mark(crate::firewall::MARK)
}

/// A socket for one server over the network of this machine, whatever the routes say. It is not connected yet.
pub fn prepare(server: SocketAddr, interface: &str) -> io::Result<OwnedFd> {
    let socket = stream(server)?;
    around(&socket, interface, server.is_ipv6())?;
    Ok(socket.into())
}

fn stream(server: SocketAddr) -> io::Result<Socket> {
    let domain = if server.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
}

/// Connects what was prepared.
pub fn finish(socket: OwnedFd, server: SocketAddr, patience: Duration) -> io::Result<TcpStream> {
    let socket = Socket::from(socket);
    socket.connect_timeout(&server.into(), patience)?;
    socket.set_tcp_nodelay(true)?;
    Ok(socket.into())
}

/// A connection to one server over the network of this machine, whatever the routes say.
pub fn connect(server: SocketAddr, interface: &str, patience: Duration) -> io::Result<TcpStream> {
    finish(prepare(server, interface)?, server, patience)
}

/// A socket that goes into our own interface and nowhere else, also when that is gone. It is for a server that nobody
/// outside may see. It is not connected yet.
fn prepare_inward(server: SocketAddr, interface: &str) -> io::Result<OwnedFd> {
    let socket = stream(server)?;
    within(&socket, interface, server.is_ipv6())?;
    Ok(socket.into())
}

/// The same, connected.
pub fn connect_inward(
    server: SocketAddr,
    interface: &str,
    patience: Duration,
) -> io::Result<TcpStream> {
    finish(prepare_inward(server, interface)?, server, patience)
}

/// Ends a connection at once, also for whoever else holds it. After this the system sends nothing more for it, while
/// closing it would go on for as long as the other side does not answer.
pub fn abort(stream: &TcpStream) -> io::Result<()> {
    socket2::SockRef::from(stream).set_linger(Some(Duration::ZERO))?;
    let place = std::os::fd::AsRawFd::as_raw_fd(stream);
    // SAFETY: the descriptor is open for as long as `stream` lives, and only numbers go over.
    #[cfg(target_os = "macos")]
    let result = unsafe { libc::disconnectx(place, 0, 0) };
    #[cfg(target_os = "linux")]
    let result = {
        // SAFETY: the structure holds only numbers, for which zero is a value.
        let mut nowhere: libc::sockaddr = unsafe { std::mem::zeroed() };
        nowhere.sa_family = 0;
        let size = libc::socklen_t::try_from(size_of::<libc::sockaddr>()).unwrap_or(0);
        // SAFETY: the descriptor is open for as long as `stream` lives. The call reads `size` bytes of the structure.
        unsafe { libc::connect(place, &raw const nowhere, size) }
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// The user who holds the other end of a local socket.
pub fn peer(stream: &UnixStream) -> io::Result<u32> {
    #[cfg(target_os = "linux")]
    let user = Uid::from_raw(
        nix::sys::socket::getsockopt(stream, nix::sys::socket::sockopt::PeerCredentials)?.uid(),
    );
    #[cfg(not(target_os = "linux"))]
    let user: Uid = nix::unistd::getpeereid(stream)?.0;
    Ok(user.as_raw())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn an_aborted_connection_is_gone_for_everybody() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let ours = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let mut another = ours.try_clone().unwrap();
        let (mut theirs, _) = listener.accept().unwrap();
        theirs
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        another.write_all(b"x").unwrap();
        abort(&ours).unwrap();
        another.write_all(b"y").unwrap_err();
        let mut heard = Vec::new();
        let error = theirs.read_to_end(&mut heard).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    }
}
