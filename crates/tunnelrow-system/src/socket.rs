//! Sockets that go around our own interface, and the question who is at the other end.

use nix::unistd::Uid;
use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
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
    let six = server.is_ipv6();
    let socket = Socket::new(
        if six { Domain::IPV6 } else { Domain::IPV4 },
        Type::DGRAM,
        Some(Protocol::UDP),
    )?;
    around(&socket, interface, six)?;
    // Smaller buffers only cost speed.
    let _ = socket.set_recv_buffer_size(BUFFER);
    let _ = socket.set_send_buffer_size(BUFFER);
    let any: SocketAddr = if six {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    };
    socket.bind(&any.into())?;
    Ok(socket.into())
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

/// A connection to one server over the network of this machine, whatever the routes say.
pub fn connect(server: SocketAddr, interface: &str, patience: Duration) -> io::Result<TcpStream> {
    let six = server.is_ipv6();
    let socket = Socket::new(
        if six { Domain::IPV6 } else { Domain::IPV4 },
        Type::STREAM,
        Some(Protocol::TCP),
    )?;
    around(&socket, interface, six)?;
    socket.connect_timeout(&server.into(), patience)?;
    socket.set_tcp_nodelay(true)?;
    Ok(socket.into())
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
