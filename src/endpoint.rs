use crate::{ErrorKind, Protocol, StackAddr, StackAddrError};
use alloc::{
    string::{String, ToString},
    vec::Vec,
};
use core::net::{IpAddr, SocketAddr, SocketAddrV6};
#[cfg(feature = "std")]
use std::{io, net::ToSocketAddrs};

/// Address family requested by a DNS selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DnsFamily {
    /// Either address family.
    Any,
    /// IPv4 only.
    V4,
    /// IPv6 only.
    V6,
}

impl DnsFamily {
    /// Does this family allow the supplied address?
    pub const fn accepts(self, ip: IpAddr) -> bool {
        matches!(
            (self, ip),
            (Self::Any, _) | (Self::V4, IpAddr::V4(_)) | (Self::V6, IpAddr::V6(_))
        )
    }
}

/// The host selector of a stack. Onion identifiers are opaque to the system resolver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Host<'a> {
    /// A literal IP address. Use [`StackAddr::socket_addr`] for IPv6 scope and flow information.
    Ip(IpAddr),
    /// A DNS hostname and requested address family.
    Dns(&'a str, DnsFamily),
    /// An onion service identifier.
    Onion(&'a str),
}

/// A port-bearing L4 protocol, independent of higher-layer negotiation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Transport {
    /// Transmission Control Protocol.
    Tcp,
    /// User Datagram Protocol.
    Udp,
    /// Stream Control Transmission Protocol.
    Sctp,
    /// Datagram Congestion Control Protocol.
    Dccp,
}

impl Transport {
    /// Pair this transport with a port.
    pub const fn with_port(self, port: u16) -> Protocol {
        match self {
            Self::Tcp => Protocol::Tcp(port),
            Self::Udp => Protocol::Udp(port),
            Self::Sctp => Protocol::Sctp(port),
            Self::Dccp => Protocol::Dccp(port),
        }
    }
}

impl Protocol {
    /// Borrow the host selector carried by this component, if any.
    pub fn host(&self) -> Option<Host<'_>> {
        Some(match self {
            Self::Ip4(addr) => Host::Ip((*addr).into()),
            Self::Ip6(addr) => Host::Ip((*addr).into()),
            Self::Dns(name) => Host::Dns(name, DnsFamily::Any),
            Self::Dns4(name) => Host::Dns(name, DnsFamily::V4),
            Self::Dns6(name) => Host::Dns(name, DnsFamily::V6),
            Self::Onion(name) => Host::Onion(name),
            _ => return None,
        })
    }

    /// Return the transport and port if this is a port-bearing component.
    pub const fn transport_port(&self) -> Option<(Transport, u16)> {
        Some(match self {
            Self::Tcp(p) => (Transport::Tcp, *p),
            Self::Udp(p) => (Transport::Udp, *p),
            Self::Sctp(p) => (Transport::Sctp, *p),
            Self::Dccp(p) => (Transport::Dccp, *p),
            _ => return None,
        })
    }
}

impl StackAddr {
    /// Build a literal endpoint, preserving IPv6 scope and flow information.
    pub fn from_socket_addr(socket: SocketAddr, transport: Transport) -> Self {
        let mut segments = Vec::with_capacity(if socket.is_ipv6() { 4 } else { 2 });
        segments.push(Protocol::from(socket.ip()).into());
        if let SocketAddr::V6(addr) = socket {
            if addr.scope_id() != 0 {
                segments.push(Protocol::Scope(addr.scope_id()).into());
            }
            if addr.flowinfo() != 0 {
                segments.push(Protocol::FlowInfo(addr.flowinfo()).into());
            }
        }
        segments.push(transport.with_port(socket.port()).into());
        Self(segments)
    }

    /// The L3 host selector, independent of SNI.
    pub fn host(&self) -> Option<Host<'_>> {
        self.protocols().find_map(Protocol::host)
    }

    /// The IP literal, without performing a lookup.
    pub fn ip(&self) -> Option<IpAddr> {
        match self.host()? {
            Host::Ip(ip) => Some(ip),
            _ => None,
        }
    }

    /// DNS hostname without the family selector.
    pub fn name(&self) -> Option<&str> {
        match self.host()? {
            Host::Dns(name, _) => Some(name),
            _ => None,
        }
    }

    /// L4 transport, if specified.
    pub fn transport(&self) -> Option<Transport> {
        self.protocols()
            .find_map(Protocol::transport_port)
            .map(|(t, _)| t)
    }

    /// Explicit L4 port, including zero. No defaults are inferred.
    pub fn port(&self) -> Option<u16> {
        self.protocols()
            .find_map(Protocol::transport_port)
            .map(|(_, p)| p)
    }

    /// The IP or DNS host and explicit port.
    ///
    /// This pair omits DNS family restrictions and IPv6 socket parameters.
    /// Use [`Self::socket_addr`] to retain IPv6 scope and flow information.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::MissingPart`] if the stack lacks an IP or DNS host or a port.
    pub fn host_port(&self) -> Result<(String, u16), ErrorKind> {
        let host = match self.host() {
            Some(Host::Ip(ip)) => ip.to_string(),
            Some(Host::Dns(name, _)) => name.into(),
            _ => return Err(ErrorKind::MissingPart("IP or DNS host")),
        };
        Ok((
            host,
            self.port()
                .ok_or(ErrorKind::MissingPart("transport port"))?,
        ))
    }

    /// A concrete socket address if an IP and port are present. Never performs DNS.
    pub fn socket_addr(&self) -> Option<SocketAddr> {
        let mut socket = None;
        for protocol in self.protocols() {
            match protocol {
                Protocol::Ip4(ip) => socket = Some(SocketAddr::new((*ip).into(), 0)),
                Protocol::Ip6(ip) => socket = Some(SocketAddr::V6(SocketAddrV6::new(*ip, 0, 0, 0))),
                Protocol::Scope(id) => {
                    if let Some(SocketAddr::V6(addr)) = &mut socket {
                        addr.set_scope_id(*id);
                    }
                }
                Protocol::FlowInfo(info) => {
                    if let Some(SocketAddr::V6(addr)) = &mut socket {
                        addr.set_flowinfo(*info);
                    }
                }
                _ if protocol.host().is_some() => return None,
                _ => {
                    if let Some((_, port)) = protocol.transport_port() {
                        let mut addr = socket?;
                        addr.set_port(port);
                        return Some(addr);
                    }
                }
            }
        }
        None
    }

    /// Substitute a DNS name with a compatible IP, preserving all other segments.
    /// Performs no I/O and leaves the address intact on failure.
    ///
    /// # Errors
    ///
    /// A family mismatch points to the DNS segment. A missing DNS selector
    /// reports the index just past the end of the stack.
    ///
    /// ```
    /// use stackaddr::StackAddr;
    ///
    /// let mut addr: StackAddr = "/dns6/example.org/tcp/443".parse().unwrap();
    /// addr.resolve("2001:db8::1".parse().unwrap()).unwrap();
    /// assert_eq!(addr.to_string(), "/ip6/2001:db8::1/tcp/443");
    /// ```
    pub fn resolve(&mut self, ip: IpAddr) -> Result<(), StackAddrError> {
        for (index, segment) in self.0.iter_mut().enumerate() {
            if let Some(Host::Dns(_, family)) = segment.as_protocol().and_then(Protocol::host) {
                if !family.accepts(ip) {
                    return Err(StackAddrError::new(
                        index,
                        ErrorKind::Incompatible("DNS family mismatch"),
                    ));
                }
                *segment = Protocol::from(ip).into();
                return Ok(());
            }
        }
        Err(StackAddrError::new(
            self.len(),
            ErrorKind::MissingPart("DNS host"),
        ))
    }

    /// Resolve a literal or DNS endpoint using the blocking system resolver.
    /// Requires the `std` feature. Literal endpoints bypass the resolver.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for an incomplete or unsupported endpoint,
    /// `NotFound` for no matching addresses, or the system resolver's error.
    #[cfg(feature = "std")]
    pub fn socket_addrs(&self) -> io::Result<Vec<SocketAddr>> {
        if let Some(socket) = self.socket_addr() {
            return Ok(vec![socket]);
        }
        let Some(Host::Dns(name, family)) = self.host() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected IP or DNS endpoint with a port",
            ));
        };
        let port = self
            .port()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing transport port"))?;
        let sockets: Vec<_> = (name, port)
            .to_socket_addrs()?
            .filter(|s| family.accepts(s.ip()))
            .collect();
        if sockets.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no address in requested family",
            ));
        }
        Ok(sockets)
    }
}

#[cfg(feature = "std")]
impl ToSocketAddrs for StackAddr {
    type Iter = alloc::vec::IntoIter<SocketAddr>;

    fn to_socket_addrs(&self) -> io::Result<Self::Iter> {
        self.socket_addrs().map(Vec::into_iter)
    }
}
