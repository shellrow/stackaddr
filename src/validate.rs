use crate::{ErrorKind, Identity, Layer, Protocol, Segment, StackAddrError, Transport};

// Some system resolvers accept IPv4 numbers with one to four decimal,
// octal or hexadecimal parts, including forms rejected by IpAddr::from_str.
fn numeric_host(host: &str) -> bool {
    if !host.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        return false;
    }
    let mut parts = host.split('.');
    for part in parts.by_ref().take(4) {
        if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
            if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return false;
            }
        } else if !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    parts.next().is_none()
}

fn hostname(host: &str) -> bool {
    host.len() <= 253
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && !numeric_host(host)
}

fn dns_name(name: &str) -> bool {
    let host = name.strip_suffix('.').unwrap_or(name);
    hostname(host)
        && !host
            .rsplit('.')
            .next()
            .is_some_and(|tld| tld.eq_ignore_ascii_case("onion"))
}

impl Protocol {
    /// Check one protocol independently of its position in the stack.
    ///
    /// Hostnames use ASCII labels of 1 to 63 bytes with letters, digits and
    /// interior hyphens. The name may contain at most 253 bytes excluding
    /// an optional final dot for DNS. Numeric host aliases and onion DNS
    /// selectors are rejected.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidValue`] for an invalid protocol argument.
    pub fn validate(&self) -> Result<(), ErrorKind> {
        use Protocol::*;
        match self {
            Vlan(n) if !(1..=4094).contains(n) => Err(ErrorKind::InvalidValue("VLAN ID")),
            Dns(s) | Dns4(s) | Dns6(s) if !dns_name(s) => Err(ErrorKind::InvalidValue(self.tag())),
            Sni(s) if !hostname(s) => Err(ErrorKind::InvalidValue(self.tag())),
            Interface(s) | Onion(s) | Session(s) | Custom(s) if s.is_empty() => {
                Err(ErrorKind::InvalidValue(self.tag()))
            }
            Alpn(s) if !(1..=255).contains(&s.len()) => Err(ErrorKind::InvalidValue("ALPN length")),
            Extension { name, .. } if name.is_empty() => {
                Err(ErrorKind::InvalidValue("extension name"))
            }
            _ => Ok(()),
        }
    }
}

impl Identity {
    /// Check the identifier fields without verifying the identity.
    ///
    /// # Errors
    ///
    /// A custom identifier must have a nonempty kind and payload.
    pub fn validate(&self) -> Result<(), ErrorKind> {
        match self {
            Self::Custom { kind, id } if kind.is_empty() || id.is_empty() => {
                Err(ErrorKind::InvalidValue("custom identity"))
            }
            _ => Ok(()),
        }
    }
}

impl Segment {
    /// Validate the component independently of its position in a stack.
    ///
    /// # Errors
    ///
    /// Rejects invalid protocols, invalid identities and empty metadata keys.
    pub fn validate(&self) -> Result<(), ErrorKind> {
        match self {
            Self::Protocol(p) => p.validate(),
            Self::Identity(id) => id.validate(),
            Self::Metadata(k, _) if k.is_empty() => Err(ErrorKind::InvalidValue("metadata key")),
            _ => Ok(()),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Security {
    Tls,
    Dtls,
    Noise,
}

#[derive(Default)]
struct Presentation {
    security: Option<Security>,
    sni: bool,
    alpn: bool,
}

impl Presentation {
    fn check(
        &mut self,
        p: &Protocol,
        transport: Option<Transport>,
        quic: bool,
    ) -> Result<(), ErrorKind> {
        use ErrorKind::Incompatible;
        use Protocol::{Alpn, Dtls, Noise, Sni, Tls};

        let security = match p {
            Sni(_) | Alpn(_) if self.security == Some(Security::Noise) => {
                return Err(Incompatible("Noise cannot negotiate SNI or ALPN"));
            }
            Sni(_) => return once(&mut self.sni, "SNI"),
            Alpn(_) => {
                self.alpn = true;
                return Ok(());
            }
            Tls => Security::Tls,
            Dtls => Security::Dtls,
            Noise => Security::Noise,
            _ => return Ok(()),
        };
        if quic {
            return Err(Incompatible("QUIC already includes TLS negotiation"));
        }
        if self.security.replace(security).is_some() {
            return Err(ErrorKind::Duplicate("security protocol"));
        }
        match security {
            Security::Tls if matches!(transport, Some(Transport::Udp | Transport::Dccp)) => {
                Err(Incompatible("TLS requires a stream transport"))
            }
            Security::Dtls if transport == Some(Transport::Tcp) => {
                Err(Incompatible("DTLS requires a datagram transport"))
            }
            Security::Noise if self.sni || self.alpn => {
                Err(Incompatible("Noise cannot negotiate SNI or ALPN"))
            }
            _ => Ok(()),
        }
    }
}

#[derive(Default)]
struct Application {
    http: bool,
    http3: bool,
    service: bool,
    path: bool,
}

// Parsing and construction visit each segment once, including annotations.
#[derive(Default)]
pub(crate) struct Validator {
    layer: Option<Layer>,
    interface: bool,
    mac: bool,
    host: bool,
    ipv6: bool,
    scope: bool,
    flow: bool,
    transport: Option<Transport>,
    quic: bool,
    session: bool,
    presentation: Presentation,
    application: Application,
}

fn once(seen: &mut bool, field: &'static str) -> Result<(), ErrorKind> {
    if core::mem::replace(seen, true) {
        Err(ErrorKind::Duplicate(field))
    } else {
        Ok(())
    }
}

impl Validator {
    pub(crate) fn check_all<'a>(
        segments: impl IntoIterator<Item = &'a Segment>,
    ) -> Result<(), StackAddrError> {
        let mut validator = Self::default();
        for (index, segment) in segments.into_iter().enumerate() {
            validator
                .check(segment)
                .map_err(|kind| StackAddrError::new(index, kind))?;
        }
        Ok(())
    }

    pub(crate) fn check(&mut self, segment: &Segment) -> Result<(), ErrorKind> {
        use ErrorKind::Incompatible;
        use Protocol::{FlowInfo, Interface, Mac, Mac8, Quic, Scope, Session};

        segment.validate()?;
        let Some(current) = segment.layer() else {
            return Ok(());
        };
        if let Some(previous) = self.layer.replace(current)
            && current < previous
        {
            return Err(ErrorKind::LayerOrder { previous, current });
        }
        let Some(p) = segment.as_protocol() else {
            self.application.path = true;
            return Ok(());
        };
        if self.application.path {
            return Err(ErrorKind::Incompatible("protocol after resource path"));
        }
        if p.host().is_some() {
            once(&mut self.host, "host")?;
            self.ipv6 = matches!(p, Protocol::Ip6(_));
        }
        if let Some((transport, _)) = p.transport_port()
            && self.transport.replace(transport).is_some()
        {
            return Err(ErrorKind::Duplicate("transport"));
        }

        match p {
            Interface(_) => once(&mut self.interface, "interface"),
            Mac(_) | Mac8(_) => once(&mut self.mac, "link address"),
            Scope(_) | FlowInfo(_) if !self.ipv6 => {
                Err(Incompatible("IPv6 parameter requires a preceding ip6"))
            }
            Scope(_) => once(&mut self.scope, "IPv6 scope"),
            FlowInfo(_) => once(&mut self.flow, "IPv6 flow information"),
            Session(_) => once(&mut self.session, "session identifier"),
            Quic => {
                self.require_transport(Transport::Udp, "QUIC requires UDP")?;
                once(&mut self.quic, "QUIC")
            }
            _ if current == Layer::Presentation => {
                self.presentation.check(p, self.transport, self.quic)
            }
            _ if current == Layer::Application => self.check_application(p),
            _ => Ok(()),
        }
    }

    fn check_application(&mut self, protocol: &Protocol) -> Result<(), ErrorKind> {
        use ErrorKind::Incompatible;
        use Protocol::*;
        let security = self.presentation.security;
        let app = &mut self.application;
        match protocol {
            Extension { .. } | Custom(_) => return Ok(()),
            Http | Https | Http2 | Http3 => {
                if app.service {
                    return Err(Incompatible("HTTP must precede its application service"));
                }
                once(&mut app.http, "HTTP protocol")?;
                app.http3 = matches!(protocol, Http3);
            }
            _ => once(&mut app.service, "application service")?,
        }
        match protocol {
            Http3 | WebTransport => {
                if (self.transport.is_some() && !self.quic)
                    || security.is_some()
                    || (app.http && !app.http3)
                {
                    return Err(Incompatible("HTTP/3 and WebTransport require QUIC"));
                }
                Ok(())
            }
            Http2 => self.require_tcp_stream("HTTP/2 requires a TCP stream"),
            Https | Wss if security == Some(Security::Noise) => {
                Err(Incompatible("Noise cannot replace TLS for HTTPS or WSS"))
            }
            Http | Https | Ws | Wss | Grpc if !self.quic => {
                self.require_tcp_stream("HTTP requires TCP or QUIC")
            }
            Mqtt | Coap | Ssh | Smtp | Ftp | WebRtc if app.http => {
                Err(Incompatible("unexpected service after HTTP"))
            }
            Ssh | Smtp | Ftp => self.require_tcp_stream("service requires a TCP stream"),
            _ => Ok(()),
        }
    }

    fn require_tcp_stream(&self, reason: &'static str) -> Result<(), ErrorKind> {
        if self.quic || self.presentation.security == Some(Security::Dtls) {
            return Err(ErrorKind::Incompatible(reason));
        }
        self.require_transport(Transport::Tcp, reason)
    }

    // A fragment may omit lower layers. Reject an explicit contradiction.
    fn require_transport(
        &self,
        expected: Transport,
        reason: &'static str,
    ) -> Result<(), ErrorKind> {
        if self.transport.is_some_and(|actual| actual != expected) {
            Err(ErrorKind::Incompatible(reason))
        } else {
            Ok(())
        }
    }
}
