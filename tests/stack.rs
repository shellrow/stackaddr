use stackaddr::{Identity, Layer, Protocol, Segment, StackAddr, Transport};

#[test]
fn all_six_layers_are_queryable() {
    let text = "/mac/02:00:00:00:00:01/vlan/42/ip6/2001:db8::1/udp/443/quic/sni/example.org/alpn/h3/http3/path/tcp";
    let addr: StackAddr = text.parse().unwrap();
    let built = StackAddr::builder()
        .with(Protocol::Mac("02:00:00:00:00:01".parse().unwrap()))
        .with(Protocol::Vlan(42))
        .with(Protocol::Ip6("2001:db8::1".parse().unwrap()))
        .with(Protocol::Udp(443))
        .with(Protocol::Quic)
        .with(Protocol::Sni("example.org".into()))
        .with(Protocol::Alpn("h3".into()))
        .with(Protocol::Http3)
        .with_path("tcp")
        .build()
        .unwrap();
    assert_eq!(addr, built);
    assert_eq!(addr.to_string(), text);
    assert_eq!(addr.layers().collect::<Vec<_>>(), Layer::ALL);
    assert_eq!(addr.at_layer(Layer::Presentation).count(), 2);
    assert_eq!(addr.at_layer(Layer::Application).count(), 2);
    assert_eq!(addr.transport(), Some(Transport::Udp));
    assert_eq!(addr.port(), Some(443));
    assert_eq!(addr.socket_addr().unwrap().to_string(), "[2001:db8::1]:443");
}

#[test]
fn annotations_are_lossless_and_do_not_reset_layer_order() {
    let addr = StackAddr::builder()
        .with(Protocol::Tcp(80))
        .with(Identity::NodeId([7; 32]))
        .with_meta("a/b", "100%")
        .with(Protocol::Http)
        .with_path("http")
        .with_path("a/b %\u{2603}")
        .with_path("")
        .with_meta("a/b", "")
        .build()
        .unwrap();
    let text = addr.to_string();
    assert!(text.ends_with(
        "/meta/a%2Fb/100%25/http/path/http/path/a%2Fb%20%25%E2%98%83/path//meta/a%2Fb/"
    ));
    assert_eq!(text.parse::<StackAddr>().unwrap(), addr);
    assert_eq!(
        addr.paths().collect::<Vec<_>>(),
        ["http", "a/b %\u{2603}", ""]
    );
    assert_eq!(
        addr.metadata().collect::<Vec<_>>(),
        [("a/b", "100%"), ("a/b", "")]
    );
    assert_eq!(addr.identities().next(), Some(&Identity::NodeId([7; 32])));
    assert_eq!(
        addr.layers().collect::<Vec<_>>(),
        [Layer::Transport, Layer::Application]
    );
}

#[test]
fn invalid_stacks_fail_at_the_offending_segment() {
    for (text, index) in [
        ("tcp/443", 0),
        ("/", 0),
        ("/ip4/::1", 0),
        ("/ip6/::1/", 1),
        ("/dns//tcp/80", 0),
        ("/tcp/+1", 0),
        ("/udp/65536", 0),
        ("/tcp", 0),
        ("/vlan/4095", 0),
        ("/dns/a..b", 0),
        ("/dns/bad%2Fname", 0),
        ("/tcp/80/htpt", 1),
        ("/http/meta/k/v/tls", 2),
        ("/path/ok/tcp/1", 1),
        ("/ip4/192.0.2.1/dns/example.org", 1),
        ("/tcp/1/udp/2", 1),
        ("/tcp/443/quic", 1),
        ("/udp/443/tls", 1),
        ("/tcp/443/http3", 1),
        ("/udp/443/quic/dtls", 2),
        ("/tls/dtls", 1),
        ("/ip4/192.0.2.1/scope/2", 1),
        ("/path/%", 0),
        ("/path/%ff", 0),
        ("/meta/k/%GG", 0),
        ("/node/MY", 0),
        ("/peer/MY", 0),
        ("/identity/key/MZ", 0),
        ("/uuid/bad", 0),
        ("/x/8/name/value", 0),
        ("/x/2//value", 0),
    ] {
        assert_eq!(
            text.parse::<StackAddr>().unwrap_err().index(),
            index,
            "{text}"
        );
    }
}

#[test]
fn construction_and_parsing_share_validation() {
    let err = StackAddr::builder()
        .with(Protocol::Tcp(443))
        .with(Protocol::Quic)
        .build()
        .unwrap_err();
    assert_eq!(err, "/tcp/443/quic".parse::<StackAddr>().unwrap_err());
    assert!(StackAddr::new(vec![Segment::Protocol(Protocol::Vlan(4095))]).is_err());
    assert!(StackAddr::builder().with_meta("", "value").build().is_err());
}

#[test]
fn checked_composition_and_editing_preserve_invariants() {
    let network: StackAddr = "/if/eth0/mac/02:00:00:00:00:01/ip4/192.0.2.1"
        .parse()
        .unwrap();
    let service: StackAddr = "/tcp/443/tls/http2/grpc".parse().unwrap();
    assert!(service.clone().join(network.clone()).is_err());
    let addr = network.join(service).unwrap();
    assert_eq!(addr.len(), 7);
    assert_eq!(addr.mac().unwrap().to_string(), "02:00:00:00:00:01");
    assert!(addr.contains(&Segment::Protocol(Protocol::Grpc)));
    assert_eq!(StackAddr::from_parts(addr.segments()).unwrap(), addr);
    assert_eq!(
        StackAddr::try_from(addr.clone().into_segments()).unwrap(),
        addr
    );
    assert_eq!(
        (&addr).into_iter().cloned().collect::<Vec<_>>(),
        addr.clone().into_iter().collect::<Vec<_>>()
    );
    let mut edit = addr.into_builder();
    edit.segments_mut().pop();
    let mut edit = edit.build().unwrap().into_builder();
    edit.segments_mut()[3] = Protocol::Udp(443).into();
    assert!(edit.build().is_err());
}

#[test]
fn valid_partial_and_complete_stacks() {
    for text in [
        "",
        "/vlan/1/vlan/2",
        "/ip4/127.0.0.1",
        "/meta/env/production",
        "/path/",
        "/session/id/tls",
        "/http3",
        "/tls/http",
        "/quic/sni/example.org/http3",
        "/tcp/443/tls/alpn/h2/alpn/http%2F1.1/http2/grpc",
        "/tcp/80/http/ws",
        "/tcp/443/wss",
        "/udp/443/quic/http3/wtr",
        "/udp/5684/dtls/coap",
        "/onion/service/tcp/443/https",
        "/sctp/5000/webrtc",
        "/tcp/22/ssh",
        "/if/eth0/mac8/01:02:03:04:05:06:07:08/ip6/fe80::1/scope/3/udp/53",
    ] {
        let addr: StackAddr = text.parse().unwrap();
        assert_eq!(addr.to_string(), text);
        assert_eq!(addr.is_empty(), text.is_empty());
        assert_eq!(addr.clone().join(StackAddr::default()).unwrap(), addr);
    }
}

#[test]
fn contradictory_components_are_rejected() {
    for text in [
        "/if/a/if/b",
        "/mac/02:00:00:00:00:01/mac8/01:02:03:04:05:06:07:08",
        "/ip6/::1/scope/2/scope/3",
        "/ip6/::1/flowinfo/2/flowinfo/3",
        "/udp/443/quic/quic",
        "/session/a/session/b",
        "/tcp/1/dtls",
        "/quic/tls",
        "/quic/http2",
        "/tls/http3",
        "/udp/443/http3",
        "/udp/80/http",
        "/sni/a/sni/b",
        "/http/http",
        "/http2/http3",
        "/http2/wtr",
        "/http/ssh",
        "/ws/wss",
        "/grpc/http2",
        "/path/file/http",
        "/http/meta/k/v/x/4/foo/bar",
    ] {
        assert!(text.parse::<StackAddr>().is_err(), "{text}");
    }
}

#[test]
fn security_and_service_conflicts_survive_annotations_and_joins() {
    for (prefix, suffix) in [
        ("/udp/22", "/ssh"),
        ("/udp/25", "/smtp"),
        ("/quic", "/ftp"),
        ("/dtls", "/smtp"),
        ("/tcp/443/noise", "/https"),
        ("/noise", "/wss"),
        ("/quic", "/noise"),
        ("/noise", "/sni/example.org"),
        ("/alpn/h2", "/noise"),
    ] {
        let start = format!("{prefix}/meta/env/test")
            .parse::<StackAddr>()
            .unwrap();
        let expected_index = start.len();
        let err = start.join(suffix.parse().unwrap()).unwrap_err();
        assert_eq!(err.index(), expected_index);
        assert!(matches!(err.kind(), stackaddr::ErrorKind::Incompatible(_)));
        let text = format!("{prefix}/meta/env/test{suffix}");
        assert_eq!(text.parse::<StackAddr>().unwrap_err(), err);
    }
}

#[test]
fn errors_preserve_the_first_cause_and_segment_index() {
    use stackaddr::ErrorKind;
    use std::error::Error;
    let invalid = "/vlan/10/tcp/443/meta/k/v/ip6/::1/path/%GG";
    let error = invalid.parse::<StackAddr>().unwrap_err();
    assert_eq!(error.index(), 3);
    assert_eq!(
        error.kind(),
        &ErrorKind::LayerOrder {
            previous: Layer::Transport,
            current: Layer::Network
        }
    );
    assert_eq!(
        error.source().unwrap().to_string(),
        error.kind().to_string()
    );
    assert_eq!(error.to_string(), "segment 3: L3 cannot follow L4");
    for (text, expected) in [
        ("/ip4/127.0.0.1/tcp", ErrorKind::MissingPart("tcp")),
        ("/http/path/%00%FF", ErrorKind::InvalidEscape),
        ("/tcp/80/tcp/443", ErrorKind::Duplicate("transport")),
        ("/http/", ErrorKind::InvalidSyntax),
    ] {
        let error = text.parse::<StackAddr>().unwrap_err();
        assert_eq!((error.index(), error.kind()), (1, &expected));
    }
}
