use stackaddr::{DnsFamily, Host, Protocol, StackAddr, Transport};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};

#[test]
fn socket_round_trip_preserves_ipv6_parameters_and_port_zero() {
    for socket in [
        "127.0.0.1:0".parse().unwrap(),
        "[::1]:65535".parse().unwrap(),
        SocketAddr::V6(SocketAddrV6::new("fe80::1".parse().unwrap(), 53, 123, 7)),
    ] {
        for transport in [
            Transport::Tcp,
            Transport::Udp,
            Transport::Sctp,
            Transport::Dccp,
        ] {
            let stack = StackAddr::from_socket_addr(socket, transport);
            assert_eq!(stack.transport(), Some(transport));
            assert_eq!(stack.ip(), Some(socket.ip()));
            assert_eq!(stack.port(), Some(socket.port()));
            assert_eq!(stack.socket_addr(), Some(socket));
            assert_eq!(stack.to_string().parse::<StackAddr>().unwrap(), stack);
            assert_eq!(
                stack.host_port().unwrap(),
                (socket.ip().to_string(), socket.port())
            );
            #[cfg(feature = "std")]
            {
                use std::net::ToSocketAddrs;
                assert_eq!(stack.socket_addrs().unwrap(), [socket]);
                assert_eq!(
                    stack.to_socket_addrs().unwrap().collect::<Vec<_>>(),
                    [socket]
                );
            }
        }
    }
}

#[test]
fn dns_replacement_is_atomic_and_preserves_sni() {
    let v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
    for (tag, family) in [
        ("dns", DnsFamily::Any),
        ("dns4", DnsFamily::V4),
        ("dns6", DnsFamily::V6),
    ] {
        let text = format!("/vlan/1/{tag}/example.org/tcp/443/tls/sni/other.example/http");
        let original: StackAddr = text.parse().unwrap();
        assert_eq!(original.host(), Some(Host::Dns("example.org", family)));
        assert_eq!(original.name(), Some("example.org"));
        assert_eq!(original.host_port().unwrap(), ("example.org".into(), 443));
        assert_eq!(original.socket_addr(), None);
        for ip in [v4, v6] {
            let mut addr = original.clone();
            let result = addr.resolve(ip);
            if matches!(
                (family, ip),
                (DnsFamily::V4, IpAddr::V6(_)) | (DnsFamily::V6, IpAddr::V4(_))
            ) {
                assert_eq!(result.unwrap_err().index(), 1);
                assert_eq!(addr, original);
            } else {
                result.unwrap();
                assert_eq!(addr.host(), Some(Host::Ip(ip)));
                assert_eq!(addr.name(), None);
                assert_eq!(addr.socket_addr(), Some(SocketAddr::new(ip, 443)));
                assert!(
                    addr.protocols()
                        .any(|p| p == &Protocol::Sni("other.example".into()))
                );
                assert!(addr.resolve(ip).is_err());
            }
        }
    }
}

#[test]
fn fragments_and_onion_services_do_not_trigger_dns() {
    for text in [
        "",
        "/dns/example.org",
        "/sni/example.org/http",
        "/tcp/443",
        "/onion/service/tcp/80",
    ] {
        let addr: StackAddr = text.parse().unwrap();
        assert!(addr.host_port().is_err());
        assert!(addr.socket_addr().is_none());
        #[cfg(feature = "std")]
        assert_eq!(
            addr.socket_addrs().unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
    }
}

#[cfg(feature = "std")]
#[test]
fn localhost_lookup_respects_family() {
    use std::net::ToSocketAddrs;
    let all = ("localhost", 80)
        .to_socket_addrs()
        .unwrap()
        .collect::<Vec<_>>();
    assert!(!all.is_empty());
    for (tag, family) in [
        ("dns", DnsFamily::Any),
        ("dns4", DnsFamily::V4),
        ("dns6", DnsFamily::V6),
    ] {
        let addr: StackAddr = format!("/{tag}/localhost/tcp/80").parse().unwrap();
        if all.iter().any(|s| family.accepts(s.ip())) {
            let found = addr.to_socket_addrs().unwrap().collect::<Vec<_>>();
            assert!(!found.is_empty());
            assert!(
                found
                    .iter()
                    .all(|s| family.accepts(s.ip()) && s.port() == 80)
            );
        } else {
            assert_eq!(
                addr.socket_addrs().unwrap_err().kind(),
                std::io::ErrorKind::NotFound
            );
        }
    }
}

#[test]
fn scoped_endpoint_survives_annotations_extensions_and_paths() {
    let addr: StackAddr =
        "/if/eth0/ip6/fe80::1/meta/k/v/flowinfo/9/x/3/route/blue/scope/7/udp/0/quic/http3/path/udp"
            .parse()
            .unwrap();
    let socket = SocketAddr::V6(SocketAddrV6::new("fe80::1".parse().unwrap(), 0, 9, 7));
    assert_eq!(addr.socket_addr(), Some(socket));
    assert_eq!(addr.host_port().unwrap(), ("fe80::1".into(), 0));
    assert_eq!(addr.transport(), Some(Transport::Udp));
    let mut missing = addr.clone();
    let error = missing.resolve(Ipv6Addr::LOCALHOST.into()).unwrap_err();
    assert_eq!(error.index(), addr.len());
    assert_eq!(missing, addr);
}

#[test]
fn address_types_can_cross_thread_boundaries() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<StackAddr>();
    assert_send_sync::<stackaddr::StackAddrBuilder>();
    assert_send_sync::<stackaddr::StackAddrError>();
}
