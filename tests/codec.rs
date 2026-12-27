use stackaddr::{ErrorKind, Identity, Layer, Protocol, Segment, StackAddr, Uuid};

#[test]
fn protocol_table_round_trips() {
    use Layer::*;
    for (layer, entries) in [
        (
            Link,
            "/if/eth0 /mac/02:00:00:00:00:01 /mac8/02:00:00:00:00:00:00:01 /vlan/4094",
        ),
        (
            Network,
            "/ip4/192.0.2.1 /ip6/::1 /scope/3 /flowinfo/42 /dns/a /dns4/localhost /dns6/example.net. /onion/service",
        ),
        (Transport, "/tcp/0 /udp/65535 /sctp/4000 /dccp/8080"),
        (Session, "/quic /session/abc%2F123"),
        (
            Presentation,
            "/tls /dtls /noise /sni/example.net /alpn/http%2F1.1",
        ),
        (
            Application,
            "/http /https /http2 /http3 /ws /wss /wtr /webrtc /grpc /mqtt /coap /ssh /smtp /ftp /custom/v1",
        ),
    ] {
        for entry in entries.split_whitespace() {
            let protocol: Protocol = entry.parse().unwrap();
            assert_eq!(protocol.layer(), layer);
            assert_eq!(protocol.to_string(), entry);
            assert_eq!(protocol.tag(), entry.split('/').nth(1).unwrap());
            assert_eq!(entry.parse::<Segment>().unwrap(), protocol.into());
        }
    }
}

#[test]
fn extensions_belong_to_the_declared_layer() {
    let mut builder = StackAddr::builder();
    for layer in Layer::ALL {
        assert_eq!(Layer::try_from(layer.number()).unwrap(), layer);
        let p = Protocol::Extension {
            layer,
            name: "tcp".into(),
            value: "a/b".into(),
        };
        assert_eq!(p.to_string(), format!("/x/{}/tcp/a%2Fb", layer.number()));
        builder = builder.with(p);
    }
    let stack = builder.build().unwrap();
    assert_eq!(stack.layers().collect::<Vec<_>>(), Layer::ALL);
    assert_eq!(stack.to_string().parse::<StackAddr>().unwrap(), stack);
    assert_eq!(stack.port(), None);
    assert!("/x/7/name//x/2/name/".parse::<StackAddr>().is_err());
}

#[test]
fn standalone_components_consume_exactly_one_segment() {
    for input in ["", "/", "/http/tls", "/meta/key", "/tcp/10/", "/path/a/b"] {
        assert!(input.parse::<Segment>().is_err(), "{input}");
    }
    assert!("/path/https".parse::<Protocol>().is_err());
    assert!("/tls".parse::<Identity>().is_err());
    assert!("/vlan/0".parse::<Protocol>().is_err());
    assert!("/scope/1".parse::<StackAddr>().is_err());
}

#[test]
fn identity_encodings_are_strict() {
    let bytes = [255; 32];
    let text = format!("{}Q", "7".repeat(51));
    assert_eq!(
        Identity::from_base32_node(&text).unwrap(),
        Identity::NodeId(bytes)
    );
    assert_eq!(
        Identity::from_base32_peer(&text).unwrap(),
        Identity::PeerId(bytes)
    );
    assert_eq!(
        Identity::PeerId(bytes).to_base64url(),
        format!("{}8", "_".repeat(42))
    );
    for input in [
        "",
        "A",
        "MY",
        &format!("{}R", "7".repeat(51)),
        &format!("{text}="),
    ] {
        assert!(Identity::from_base32_node(input).is_err());
        assert!(Identity::from_base32_peer(input).is_err());
    }
    for input in ["", "MZ", "MY=", "my", "A", "!", "M0"] {
        assert!(Identity::from_base32_custom("key", input).is_err());
    }
    let id = Identity::from_base32_custom("key/type", "MY").unwrap();
    assert_eq!(id.id_bytes(), b"f");
    assert_eq!(id.to_string(), "/identity/key%2Ftype/MY");
    let uuid = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").unwrap();
    assert_eq!(Identity::Uuid(uuid).id_bytes(), uuid.as_bytes());
    for id in [
        id,
        Identity::PeerId(bytes),
        Identity::NodeId(bytes),
        Identity::Uuid(uuid),
    ] {
        assert_eq!(id.to_string().parse::<Identity>().unwrap(), id);
        let stack = id.to_string().parse::<StackAddr>().unwrap();
        assert_eq!(stack.identities().next(), Some(&id));
    }
}

#[test]
fn canonical_display_is_idempotent() {
    for (raw, expected) in [
        ("", ""),
        ("/ip6/0:0::1/tcp/00080", "/ip6/::1/tcp/80"),
        ("/mac/FF:00:AB:CD:EF:01", "/mac/ff:00:ab:cd:ef:01"),
        ("/meta/key/%7e%2f%252F", "/meta/key/~%2F%252F"),
        ("/path/a+b c", "/path/a%2Bb%20c"),
        (
            "/uuid/550e8400-e29b-41d4-a716-446655440000",
            "/uuid/550e8400e29b41d4a716446655440000",
        ),
    ] {
        let addr: StackAddr = raw.parse().unwrap();
        assert_eq!(addr.to_string(), expected);
        assert_eq!(expected.parse::<StackAddr>().unwrap(), addr);
    }
}

#[test]
fn escaped_text_round_trips_across_character_boundaries() {
    for value in
        (0..=255)
            .filter_map(char::from_u32)
            .chain(['\u{800}', '\u{ffff}', '\u{10000}', char::MAX])
    {
        let text = format!("a{value}/tcp/%2F");
        let addr = StackAddr::builder()
            .with(Protocol::Session(text.clone()))
            .with_meta(&text, &text)
            .with_path(&text)
            .build()
            .unwrap();
        let wire = addr.to_string();
        assert!(wire.is_ascii());
        assert_eq!(wire.parse::<StackAddr>().unwrap(), addr);
    }
}

#[test]
fn malformed_values_are_rejected() {
    for input in [
        "/mac/0:1:2:3:4:5",
        "/mac/00:00:00:00:00:0G",
        "/mac8/00:00:00:00:00:00",
        "/tcp/-1",
        "/tcp/ 80",
        "/vlan/0",
        "/scope/4294967296",
        "/dns/-label",
        "/dns/label-",
        "/dns/127.0.0.1",
        "/sni/::1",
        "/sni/.",
        "/if/",
        "/session/",
        "/alpn/",
        "/custom/",
        "/meta//value",
        "/identity//MY",
        "/path/%1",
        "/path/%C3%28",
        "/x/1/name/value",
        "/x/256/name/value",
        "/x/2/name",
        "/onion/",
    ] {
        assert!(input.parse::<Segment>().is_err(), "{input}");
    }
    assert!(
        format!("/dns/{}", "a".repeat(64))
            .parse::<Protocol>()
            .is_err()
    );
    let host = [
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61),
    ]
    .join(".");
    assert!(Protocol::Dns(format!("{host}.")).validate().is_ok());
    assert!(Protocol::Dns(format!("{host}d")).validate().is_err());
    assert!(Protocol::Alpn("a".repeat(255)).validate().is_ok());
    assert!(Protocol::Alpn("a".repeat(256)).validate().is_err());
    assert!(
        matches!("/typo".parse::<StackAddr>().unwrap_err().kind(), ErrorKind::UnknownProtocol(t) if t == "typo")
    );
}

#[test]
fn dns_selectors_exclude_special_names_and_numeric_hosts() {
    for tag in ["dns", "dns4", "dns6"] {
        for name in [
            "onion",
            "sub.OnIoN.",
            "site%2Eonion",
            "x.%6fnion",
            "127.1",
            "0177.0.0.1",
            "2130706433",
            "0X7f.0.0.1",
            "0x7f000001.",
            "%31%32%37.1",
        ] {
            let input = format!("/{tag}/{name}/tcp/80");
            let error = input.parse::<StackAddr>().unwrap_err();
            assert_eq!(error.index(), 0);
            assert_eq!(error.kind(), &ErrorKind::InvalidValue(tag));
        }
    }
    for name in [
        "localhost",
        "notonion",
        "onion.example.",
        "0x7f.example",
        "123.example.org",
    ] {
        assert!(StackAddr::builder().with_dns(name).build().is_ok());
    }
    assert!(
        StackAddr::builder()
            .with_dns("service.onion")
            .build()
            .is_err()
    );
}

#[test]
fn sni_has_no_root_dot_or_numeric_alias() {
    for name in ["example.org.", "127.1", "0x7f000001"] {
        assert!(Protocol::Sni(name.into()).validate().is_err());
    }
    assert!(
        "/dns/example.org./tcp/443/tls/sni/example.org"
            .parse::<StackAddr>()
            .is_ok()
    );
}
