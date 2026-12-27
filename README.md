# stackaddr

`stackaddr` represents a network endpoint as an ordered sequence of typed
segments. An address can describe every layer from a network interface to a
resource, or just part of the stack.

```rust
use stackaddr::{Layer, StackAddr, Transport};

let addr: StackAddr = "/if/eth0/ip6/2001:db8::1/udp/443/quic/alpn/h3/http3/path/status"
    .parse()
    .unwrap();

assert!(addr.layers().eq(Layer::ALL));
assert_eq!(addr.transport(), Some(Transport::Udp));
assert_eq!(addr.socket_addr().unwrap().to_string(), "[2001:db8::1]:443");
assert_eq!(addr.paths().next(), Some("status"));
```

Install with `cargo add stackaddr`. Rust 1.89 or later is required.

- `std` (default) enables blocking name resolution and `ToSocketAddrs`.
  Disable default features to use `no_std` with `alloc`.
- `serde` serializes addresses and individual segments as canonical strings
  and checks them on deserialization. It works with or without `std`.

## Building addresses

```rust
use stackaddr::{Protocol, StackAddr, StackAddrError};

fn main() -> Result<(), StackAddrError> {
    let endpoint = StackAddr::builder()
        .with_dns("example.org")
        .with_tcp(443)
        .with(Protocol::Tls)
        .build()?;

    let resource = StackAddr::builder()
        .with(Protocol::Http2)
        .with_path("a/b")
        .with_meta("region", "west")
        .build()?;

    let addr = endpoint.join(resource)?;
    assert_eq!(addr.to_string(), "/dns/example.org/tcp/443/tls/http2/path/a%2Fb/meta/region/west");
    assert_eq!(addr.to_string().parse::<StackAddr>()?, addr);
    Ok(())
}
```

Parsing, construction and composition enforce the same rules. Errors
identify the cause and the zero-based segment index. A tag and its arguments
count as one segment.

## Address syntax

Tags are case-sensitive. Layers may be skipped but must stay in order.
The empty string represents an empty stack.

| Layer | Tags and example arguments |
| --- | --- |
| L2 Link | `/if/eth0`, `/mac/02:00:00:00:00:01`, `/mac8/02:00:00:00:00:00:00:01`, `/vlan/42` |
| L3 Network | `/ip4/192.0.2.1`, `/ip6/fe80::1/scope/3/flowinfo/42`, `/dns/example.org`, `/dns4/localhost`, `/dns6/localhost`, `/onion/service` |
| L4 Transport | `/tcp/443`, `/udp/53`, `/sctp/5000`, `/dccp/9000` |
| L5 Session | `/quic`, `/session/abc` |
| L6 Presentation | `/tls`, `/dtls`, `/noise`, `/sni/example.org`, `/alpn/h2` |
| L7 Application | `/http`, `/https`, `/http2`, `/http3`, `/ws`, `/wss`, `/wtr`, `/webrtc`, `/grpc`, `/mqtt`, `/coap`, `/ssh`, `/smtp`, `/ftp`, `/custom/name`, `/path/file` |

Each stack has at most one interface, link address, host and port-bearing
transport. VLAN tags and ALPN entries can repeat. With an explicit transport,
HTTP/2 uses TCP and HTTP/3 uses UDP with QUIC. QUIC already includes TLS.
An HTTP marker may precede a service, as in `/http2/grpc` or `/http3/wtr`.

Use `/x/<layer>/<name>/<value>` for a protocol extension, such as
`/x/5/channel/blue`. Extensions follow layer ordering and leave host and
port extraction unchanged.

### Paths and annotations

Each `/path/<value>` adds one resource component. After the first path,
only paths and annotations may follow. Pass decoded strings to the builder.
Text arguments use percent-encoded UTF-8. A literal slash becomes `%2F`,
a percent sign becomes `%25` and a space becomes `%20`. Decoding happens once.
The parser rejects unknown tags, malformed escapes and invalid UTF-8.

Annotations can appear anywhere. Order, case and repeated keys are preserved.

| Annotation | Value |
| --- | --- |
| `/meta/<key>/<value>` | Nonempty key and a possibly empty value |
| `/node/<id>`, `/peer/<id>` | 32 bytes in uppercase unpadded RFC 4648 base32 |
| `/identity/<kind>/<id>` | Nonempty kind and nonempty bytes in the same base32 format |
| `/uuid/<id>` | UUID displayed as 32 lowercase hex digits |

## Socket addresses

`socket_addr()` extracts an IP literal and explicit port, preserving IPv6
scope and flow information. `resolve(ip)` replaces a DNS selector with a
caller-supplied IP of the requested family. Neither performs I/O.

`socket_addrs()` and `ToSocketAddrs` use the system resolver for DNS hosts.
`dns4` and `dns6` filter the results by family. Use ASCII hostnames and
the dedicated IP or onion tags for numeric addresses and onion services.

Socket conversion only extracts the endpoint. The caller selects the
transport, binds interfaces, negotiates security and verifies identities.
For untrusted input, limit the input size before parsing and check resolved
addresses against your connection policy.

## Migrating from 0.8

- Import types from the crate root. Replace `StackAddr::empty().with_protocol(p)`
  with `StackAddr::builder().with(p).build()?`. Both `new` and `from_parts`
  now return `Result`. Edit through `into_builder()` and `segments_mut()`.
- `protocols()` returns an iterator. Use `identities().next()` for the first
  identity. Inspect `transport()`, `port()` and higher layers separately.
  `resolve(ip)` is fallible and `socket_addrs()` returns `io::Result`.
- Move ports to L4. Use `/tcp/80/ws`, `/tcp/443/wss` and `/udp/443/quic/wtr`.
  Replace bare paths like `/images/logo.png` with `/path/images/path/logo.png`.
- Replace `Bytes` with `[u8; 32]` for node and peer IDs and `Vec<u8>` for
  custom IDs. Read stored addresses with 0.8 before converting their
  segments. A path such as `/http3` now names a protocol. Convert it to
  `/path/http3` to keep the original meaning.
