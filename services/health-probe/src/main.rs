//! One local GET, no resolver, proxy, redirects, response body or async runtime.
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::process::ExitCode;
use std::time::{Duration, Instant};

fn healthy(headers: &[u8]) -> bool {
    let line = headers.split(|&b| b == b'\n').next().unwrap_or_default();
    matches!(line, [b'H', b'T', b'T', b'P', b'/', b'1', b'.', b'0' | b'1', b' ',
        b'2', b'0'..=b'9', b'0'..=b'9', b' ' | b'\r', ..])
}

fn probe(port: u16, path: &str) -> io::Result<bool> {
    let end = Instant::now() + Duration::from_secs(2);
    let remaining = || end.checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero()).ok_or(io::ErrorKind::TimedOut);
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let mut socket = TcpStream::connect_timeout(&addr, remaining()?)?;
    socket.set_write_timeout(Some(remaining()?))?;
    write!(socket, "GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")?;
    let mut data = [0u8; 16384];
    let mut used: usize = 0;
    while used < data.len() {
        socket.set_read_timeout(Some(remaining()?))?;
        let n = socket.read(&mut data[used..])?;
        if n == 0 {
            return Ok(false);
        }
        let start = used.saturating_sub(3);
        used += n;
        if data[start..used].windows(4).any(|s| s == b"\r\n\r\n") {
            return Ok(healthy(&data[..used]));
        }
    }
    Ok(false)
}

fn main() -> ExitCode {
    let (port, path) = match std::env::args().nth(1).as_deref() {
        Some("service") => (8080, "/healthz"),
        Some("worker" | "hub-ready") => (8080, "/health/ready"),
        Some("collector") => (4318, "/healthz"),
        Some("router") => (8000, "/health/ready"),
        _ => return ExitCode::FAILURE,
    };
    if probe(port, path).unwrap_or(false) {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
