#![cfg(feature = "serde")]

use stackaddr::{Identity, Protocol, Segment, StackAddr};

#[test]
fn canonical_strings_for_addresses_and_components() {
    let address: StackAddr = "/ip6/0:0::1/tcp/00080/http/path/a%2fb/meta/k/"
        .parse()
        .unwrap();
    let json = serde_json::to_string(&address).unwrap();
    assert_eq!(json, r#""/ip6/::1/tcp/80/http/path/a%2Fb/meta/k/""#);
    assert_eq!(serde_json::from_str::<StackAddr>(&json).unwrap(), address);
    for segment in &address {
        let json = serde_json::to_string(segment).unwrap();
        assert_eq!(&serde_json::from_str::<Segment>(&json).unwrap(), segment);
    }
    let p = Protocol::Alpn("http/1.1".into());
    assert_eq!(serde_json::to_string(&p).unwrap(), r#""/alpn/http%2F1.1""#);
    assert_eq!(
        serde_json::from_str::<Protocol>(r#""/alpn/http%2F1.1""#).unwrap(),
        p
    );
    let id = Identity::PeerId([23; 32]);
    let encoded = serde_json::to_string(&id).unwrap();
    assert_eq!(serde_json::from_str::<Identity>(&encoded).unwrap(), id);
}

#[test]
fn serde_cannot_bypass_validation() {
    for invalid in [
        r#""/tcp/443/quic""#,
        r#""/ip6/::1/tcp/65536""#,
        r#"{"segments":[]}"#,
    ] {
        assert!(serde_json::from_str::<StackAddr>(invalid).is_err());
    }
    assert!(serde_json::from_str::<Protocol>(r#""/vlan/4095""#).is_err());
    assert!(serde_json::from_str::<Identity>(r#""/node/MY""#).is_err());
    assert!(serde_json::to_string(&Protocol::Vlan(0)).is_err());
    assert!(
        serde_json::to_string(&Identity::Custom {
            kind: "id".into(),
            id: vec![]
        })
        .is_err()
    );
    assert!(serde_json::to_string(&Segment::Metadata("".into(), "v".into())).is_err());
}

#[test]
fn special_names_cannot_enter_through_serde() {
    for input in [
        r#""/dns/example.ONION./tcp/80""#,
        r#""/dns4/127.1""#,
        r#""/sni/example.org.""#,
    ] {
        assert!(serde_json::from_str::<StackAddr>(input).is_err());
    }
    assert!(serde_json::to_string(&Protocol::Dns("site.onion".into())).is_err());
}
