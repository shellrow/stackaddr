//! Build and inspect a complete L2 through L7 address.

use stackaddr::{Identity, Protocol, StackAddr};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let addr = StackAddr::builder()
        .with(Protocol::Mac("02:00:00:00:00:01".parse()?))
        .with(Protocol::Vlan(20))
        .with_ip([192, 0, 2, 10])
        .with_udp(443)
        .with(Protocol::Quic)
        .with(Protocol::Sni("example.org".into()))
        .with(Protocol::Alpn("h3".into()))
        .with(Protocol::Http3)
        .with_path("images")
        .with_path("logo 1.png")
        .with(Identity::NodeId([42; 32]))
        .with_meta("env", "test")
        .build()?;

    println!("{addr}");
    for layer in addr.layers() {
        print!("{layer} ");
        for segment in addr.at_layer(layer) {
            print!("{segment}");
        }
        println!();
    }
    assert_eq!(addr.to_string().parse::<StackAddr>()?, addr);
    Ok(())
}
