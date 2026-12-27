//! Run with `cargo run --example parse -- /ip4/127.0.0.1/tcp/443/tls/http`.

use stackaddr::StackAddr;
use std::{env, process::ExitCode};

fn main() -> ExitCode {
    let Some(text) = env::args_os().nth(1) else {
        eprintln!("Usage: cargo run --example parse -- <address>");
        return ExitCode::FAILURE;
    };
    let Some(text) = text.to_str() else {
        eprintln!("The address must be valid UTF-8.");
        return ExitCode::FAILURE;
    };
    match text.parse::<StackAddr>() {
        Ok(addr) => {
            println!("{addr}");
            if let Some(socket) = addr.socket_addr() {
                println!("Socket address: {socket}");
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("Invalid address at {error}");
            ExitCode::FAILURE
        }
    }
}
