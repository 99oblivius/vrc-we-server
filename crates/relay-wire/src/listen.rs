//! Sockets bound on every interface, for the relay's listener and the
//! client's extension listeners.

use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket};

use socket2::{Domain, Protocol, Socket, Type};

/// The pending-connection queue of a listener.
const LISTEN_BACKLOG: i32 = 1024;

/// A listening TCP socket on `addr`, in blocking mode. See [`bind`].
pub fn tcp_listener(addr: SocketAddr) -> io::Result<TcpListener> {
    let socket = bind(addr, Type::STREAM, Protocol::TCP)?;
    socket.listen(LISTEN_BACKLOG)?;
    Ok(socket.into())
}

/// A UDP socket on `addr`, in blocking mode. See [`bind`].
pub fn udp_socket(addr: SocketAddr) -> io::Result<UdpSocket> {
    Ok(bind(addr, Type::DGRAM, Protocol::UDP)?.into())
}

/// Binds `addr`. The unspecified IPv4 address is bound as one dual-stack
/// IPv6 socket, which takes IPv6 peers and IPv4 peers as mapped addresses
/// (`IpAddr::to_canonical` reads them back); a stack without IPv6 gets the
/// IPv4 socket. A bind error is returned as is. A TCP socket sets
/// `SO_REUSEADDR` on Unix, as `std::net::TcpListener::bind` does, so a
/// restart can bind while earlier connections are in TIME_WAIT.
fn bind(addr: SocketAddr, ty: Type, protocol: Protocol) -> io::Result<Socket> {
    let every_ipv4 = addr.ip() == IpAddr::from([0, 0, 0, 0]);
    let dual_stack = every_ipv4
        .then(|| dual_stack_socket(ty, protocol).ok())
        .flatten();
    let (socket, bound) = match dual_stack {
        Some(socket) => {
            let every = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), addr.port());
            (socket, every)
        }
        None => (
            Socket::new(Domain::for_address(addr), ty, Some(protocol))?,
            addr,
        ),
    };
    #[cfg(unix)]
    if ty == Type::STREAM {
        socket.set_reuse_address(true)?;
    }
    socket.bind(&bound.into())?;
    Ok(socket)
}

/// An IPv6 socket that also takes IPv4, or the error of a stack that has no
/// IPv6 or refuses dual-stack sockets.
fn dual_stack_socket(ty: Type, protocol: Protocol) -> io::Result<Socket> {
    let socket = Socket::new(Domain::IPV6, ty, Some(protocol))?;
    socket.set_only_v6(false)?;
    Ok(socket)
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};

    use super::{tcp_listener, udp_socket};

    #[test]
    fn an_every_ipv4_listener_takes_both_families() {
        let listener = tcp_listener((Ipv4Addr::UNSPECIFIED, 0).into()).unwrap();
        let port = listener.local_addr().unwrap().port();
        for peer in [
            SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            SocketAddr::from((Ipv6Addr::LOCALHOST, port)),
        ] {
            TcpStream::connect(peer).expect("the listener takes this family");
            let (_, from) = listener.accept().unwrap();
            assert_eq!(from.ip().to_canonical(), peer.ip());
        }
    }

    #[test]
    fn a_listener_rebinds_its_port_while_a_closed_connection_waits() {
        let listener = tcp_listener((Ipv4Addr::UNSPECIFIED, 0).into()).unwrap();
        let port = listener.local_addr().unwrap().port();
        let _client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        drop(accepted);
        drop(listener);
        tcp_listener((Ipv4Addr::UNSPECIFIED, port).into())
            .expect("the closed connection does not hold the port");
    }

    #[test]
    fn an_every_ipv4_udp_socket_takes_both_families() {
        let socket = udp_socket((Ipv4Addr::UNSPECIFIED, 0).into()).unwrap();
        let port = socket.local_addr().unwrap().port();
        for (local, peer) in [
            (
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            ),
            (
                SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
                SocketAddr::from((Ipv6Addr::LOCALHOST, port)),
            ),
        ] {
            UdpSocket::bind(local)
                .unwrap()
                .send_to(b"ping", peer)
                .unwrap();
            let mut buf = [0u8; 4];
            let (_, from) = socket.recv_from(&mut buf).unwrap();
            assert_eq!(from.ip().to_canonical(), peer.ip());
        }
    }
}
