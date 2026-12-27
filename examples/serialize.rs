//! Store a validated stack as a JSON string.

use stackaddr::StackAddr;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let addr: StackAddr = "/dns/example.org/tcp/443/tls/http2/grpc/path/a%2Fb".parse()?;
    let json = serde_json::to_string(&addr)?;
    println!("{json}");
    assert_eq!(serde_json::from_str::<StackAddr>(&json)?, addr);
    Ok(())
}
