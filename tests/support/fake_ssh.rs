//! Stands in for ssh in the tests: forwards ports on this machine, which plays both machines and the server between them.
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::thread;

fn pump(mut from: TcpStream, mut to: TcpStream) {
    let mut buf = [0u8; 16384];
    while let Ok(n) = from.read(&mut buf) {
        if n == 0 || to.write_all(&buf[..n]).is_err() {
            break;
        }
    }
    let _ = to.shutdown(Shutdown::Both);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    // The program must ask for these on its own; a real server would be at risk without them.
    for need in ["StrictHostKeyChecking=yes", "BatchMode=yes", "ExitOnForwardFailure=yes"] {
        assert!(args.iter().any(|a| a == need), "missing {need}");
    }
    let at = args.iter().position(|a| a == "-R" || a == "-L").expect("no forwarding asked for");
    let spec: Vec<&str> = args[at + 1].split(':').collect();
    let (listen, target) = (format!("{}:{}", spec[0], spec[1]), format!("{}:{}", spec[2], spec[3]));
    let Ok(l) = TcpListener::bind(&listen) else {
        eprintln!("Error: remote port forwarding failed for listen port {}", spec[1]);
        std::process::exit(255);
    };
    let ready = if args[at] == "-R" { "remote forward success for: listen" } else { "Entering interactive session." };
    eprintln!("debug1: {ready}");
    for c in l.incoming().flatten() {
        let Ok(t) = TcpStream::connect(&target) else { continue };
        let (c2, t2) = (c.try_clone().unwrap(), t.try_clone().unwrap());
        thread::spawn(move || pump(c, t));
        thread::spawn(move || pump(t2, c2));
    }
}
