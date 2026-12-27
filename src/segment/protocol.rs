use crate::{
    ErrorKind, Layer, MacAddr, MacAddr8,
    codec::{Escaped, Fields},
};
use alloc::string::String;
use core::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

// Keep spelling, arity, layer and text conversion in the same registry.
// Typed values use their native Display, text values are percent-escaped.
macro_rules! protocols {
    (
        typed { $( $(#[$tdoc:meta])* $variant:ident($ty:ty) = $tag:literal, $layer:ident, $read:ident; )* }
        text { $( $(#[$sdoc:meta])* $text:ident = $word:literal, $role:ident; )* }
        markers { $( $(#[$mdoc:meta])* $marker:ident = $flag:literal, $level:ident; )* }
    ) => {
        /// A protocol marker or addressing parameter.
        ///
        /// Parsing checks individual values. Call [`Protocol::validate`] on manually
        /// constructed values or [`crate::StackAddr::new`] to check an entire stack.
        /// In a fragment the transport may be omitted. Where specified, it must
        /// agree with the higher layers described below.
        #[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
        #[non_exhaustive]
        pub enum Protocol {
            $( $(#[$tdoc])* #[doc = concat!("`/", $tag, "/<value>`")]
               $variant($ty), )*
            $( $(#[$sdoc])* #[doc = concat!("`/", $word, "/<text>`")]
               $text(String), )*
            $( $(#[$mdoc])* #[doc = concat!("`/", $flag, "`")]
               $marker, )*
            /// Named extension at any layer, encoded as `/x/<layer>/<name>/<value>`.
            Extension {
                /// Where this extension belongs in the stack.
                layer: Layer,
                /// Nonempty protocol name, independent of built-in tags.
                name: String,
                /// Opaque text, possibly empty.
                value: String,
            },
        }

        impl Protocol {
            /// The addressing layer occupied by this protocol.
            pub const fn layer(&self) -> Layer {
                match self {
                    $( Self::$variant(_) => Layer::$layer, )*
                    $( Self::$text(_) => Layer::$role, )*
                    $( Self::$marker => Layer::$level, )*
                    Self::Extension { layer, .. } => *layer,
                }
            }

            /// The wire tag without a leading slash. Extensions always use `x`.
            pub const fn tag(&self) -> &'static str {
                match self {
                    $( Self::$variant(_) => $tag, )*
                    $( Self::$text(_) => $word, )*
                    $( Self::$marker => $flag, )*
                    Self::Extension { .. } => "x",
                }
            }

            pub(crate) fn parse_fields(tag: &str, fields: &mut Fields<'_>) -> Result<Self, ErrorKind> {
                Ok(match tag {
                    $( $tag => Self::$variant(fields.$read($tag)?), )*
                    $( $word => Self::$text(fields.text($word)?), )*
                    $( $flag => Self::$marker, )*
                    "x" => Self::Extension {
                        layer: Layer::try_from(fields.number::<u8>("layer")?)?,
                        name: fields.text("extension name")?,
                        value: fields.text("extension value")?,
                    },
                    _ => return Err(ErrorKind::UnknownProtocol(tag.into())),
                })
            }
        }

        impl fmt::Display for Protocol {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("/")?;
                f.write_str(self.tag())?;
                match self {
                    $( Self::$variant(value) => write!(f, "/{value}"), )*
                    $( Self::$text(value) => write!(f, "/{}", Escaped(value)), )*
                    $( Self::$marker => Ok(()), )*
                    Self::Extension { layer, name, value } =>
                        write!(f, "/{}/{}/{}", layer.number(), Escaped(name), Escaped(value)),
                }
            }
        }
    };
}

protocols! {
    typed {
        /// EUI-48 address with six colon-separated pairs of hex digits.
        Mac(MacAddr) = "mac", Link, mac;
        /// EUI-64 address with eight colon-separated pairs of hex digits.
        Mac8(MacAddr8) = "mac8", Link, mac8;
        /// VLAN ID from 1 through 4094. Multiple tags preserve their order.
        Vlan(u16) = "vlan", Link, number;
        /// IPv4 literal.
        Ip4(Ipv4Addr) = "ip4", Network, parsed;
        /// IPv6 literal without brackets or a zone suffix.
        Ip6(Ipv6Addr) = "ip6", Network, parsed;
        /// Numeric scope ID for a preceding IPv6 literal.
        Scope(u32) = "scope", Network, number;
        /// Socket flow information for a preceding IPv6 literal.
        FlowInfo(u32) = "flowinfo", Network, number;
        /// TCP port, including zero.
        Tcp(u16) = "tcp", Transport, number;
        /// UDP port, including zero.
        Udp(u16) = "udp", Transport, number;
        /// SCTP port, including zero.
        Sctp(u16) = "sctp", Transport, number;
        /// DCCP port, including zero.
        Dccp(u16) = "dccp", Transport, number;
    }
    text {
        /// Nonempty interface name. Socket conversion does not bind it.
        Interface = "if", Link;
        /// DNS hostname for either IP family. A final dot is allowed.
        Dns = "dns", Network;
        /// DNS hostname restricted to IPv4 results.
        Dns4 = "dns4", Network;
        /// DNS hostname restricted to IPv6 results.
        Dns6 = "dns6", Network;
        /// Opaque, nonempty onion service identifier. No system lookup is available.
        Onion = "onion", Network;
        /// Nonempty application-defined session identifier.
        Session = "session", Session;
        /// ASCII server name without a trailing dot or IP literal.
        Sni = "sni", Presentation;
        /// One UTF-8 protocol identifier of 1 to 255 bytes. May repeat in preference order.
        Alpn = "alpn", Presentation;
        /// Nonempty application protocol name. Use an extension for other layers.
        Custom = "custom", Application;
    }
    markers {
        /// QUIC over UDP, including its TLS negotiation.
        Quic = "quic", Session;
        /// TLS over a stream transport.
        Tls = "tls", Presentation;
        /// Datagram TLS.
        Dtls = "dtls", Presentation;
        /// Noise handshake. Mutually exclusive with TLS, DTLS, QUIC, SNI and ALPN.
        Noise = "noise", Presentation;
        /// HTTP without an explicit version.
        Http = "http", Application;
        /// HTTP with implicit TLS.
        Https = "https", Application;
        /// HTTP/2 over TCP.
        Http2 = "http2", Application;
        /// HTTP/3 over QUIC.
        Http3 = "http3", Application;
        /// WebSocket.
        Ws = "ws", Application;
        /// WebSocket with implicit TLS.
        Wss = "wss", Application;
        /// WebTransport over HTTP/3.
        WebTransport = "wtr", Application;
        /// WebRTC.
        WebRtc = "webrtc", Application;
        /// gRPC.
        Grpc = "grpc", Application;
        /// MQTT.
        Mqtt = "mqtt", Application;
        /// Constrained Application Protocol.
        Coap = "coap", Application;
        /// SSH over TCP.
        Ssh = "ssh", Application;
        /// SMTP over TCP.
        Smtp = "smtp", Application;
        /// FTP over TCP.
        Ftp = "ftp", Application;
    }
}

impl From<IpAddr> for Protocol {
    fn from(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Self::Ip4(v4),
            IpAddr::V6(v6) => Self::Ip6(v6),
        }
    }
}
