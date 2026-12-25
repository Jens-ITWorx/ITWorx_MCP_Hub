//! Hub's private INSTREAM endpoint. Only clamd may issue a clean verdict.
use std::{
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    os::unix::net::UnixStream,
    process::{Child, Command},
    sync::{Arc, Mutex, atomic::{AtomicUsize, Ordering}},
    thread,
    time::{Duration, Instant},
};

const SOCKET: &str = "/tmp/clamd.sock";
const IDLE: Duration = Duration::from_secs(120);
const TIMEOUT: Duration = Duration::from_secs(55);
const MAX_BYTES: usize = 100 * 1024 * 1024;
const MAX_CONNECTIONS: usize = 12;

struct Engine {
    child: Option<Child>,
    users: usize,
    last: Instant,
    started: Instant,
}

impl Engine {
    fn maintain(&mut self) -> io::Result<()> {
        if let Some(child) = &mut self.child {
            if child.try_wait()?.is_some() {
                eprintln!("clamd exited");
                self.child = None;
            } else if self.users == 0 && self.last.elapsed() >= IDLE {
                let _ = Command::new("/bin/kill").arg("-TERM").arg(child.id().to_string()).status();
                for _ in 0..50 {
                    if child.try_wait()?.is_some() { break; }
                    thread::sleep(Duration::from_millis(100));
                }
                if child.try_wait()?.is_none() { child.kill()?; }
                child.wait()?;
                self.child = None;
                eprintln!("clamd idle stop");
            }
        }
        Ok(())
    }
}

struct Lease(Arc<Mutex<Engine>>);
impl Lease {
    fn acquire(state: Arc<Mutex<Engine>>) -> io::Result<Self> {
        {
            let mut s = state.lock().unwrap();
            s.maintain()?;
            if s.child.is_none() {
                if s.started.elapsed() < Duration::from_secs(5) {
                    return Err(io::Error::other("startup backoff"));
                }
                s.started = Instant::now();
                s.child = Some(Command::new("/usr/sbin/clamd").arg("--foreground").spawn()?);
                eprintln!("clamd starting");
            }
            s.users += 1;
        }
        Ok(Self(state))
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        let mut s = self.0.lock().unwrap();
        s.users -= 1;
        s.last = Instant::now();
    }
}

fn remaining(end: Instant) -> io::Result<Duration> {
    end.checked_duration_since(Instant::now())
        .filter(|t| !t.is_zero()).ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))
}

fn receive(client: &mut TcpStream, mut buf: &mut [u8], end: Instant) -> io::Result<()> {
    while !buf.is_empty() {
        client.set_read_timeout(Some(remaining(end)?))?;
        let n = client.read(buf)?;
        if n == 0 { return Err(io::ErrorKind::UnexpectedEof.into()); }
        buf = &mut buf[n..];
    }
    Ok(())
}

fn signatures_ready() -> bool {
    ["main", "daily"].iter().all(|name| {
        ["cvd", "cld"].iter().any(|ext| {
            let path = format!("/var/lib/clamav/{name}.{ext}");
            std::fs::metadata(path).is_ok_and(|m| {
                m.is_file() && m.len() > 0 && (*name == "main" ||
                    m.modified().ok().and_then(|t| t.elapsed().ok())
                        .is_some_and(|age| age < Duration::from_secs(7 * 86400)))
            })
        })
    })
}

fn serve(mut client: TcpStream, state: Arc<Mutex<Engine>>) -> io::Result<()> {
    let end = Instant::now() + TIMEOUT;
    let header = Instant::now() + Duration::from_secs(3);
    let mut prefix = [0; 5];
    receive(&mut client, &mut prefix, header)?;
    client.set_write_timeout(Some(Duration::from_secs(2)))?;
    if !signatures_ready() { return Err(io::ErrorKind::NotFound.into()); }
    if &prefix == b"PING\n" {
        return client.write_all(b"PONG\n");
    }
    if &prefix != b"zINST" { return Err(io::ErrorKind::InvalidInput.into()); }
    receive(&mut client, &mut prefix, header)?;
    if &prefix != b"REAM\0" { return Err(io::ErrorKind::InvalidInput.into()); }
    let mut size = [0; 4];
    receive(&mut client, &mut size, header)?;
    if u32::from_be_bytes(size) as usize > MAX_BYTES { return Err(io::ErrorKind::InvalidInput.into()); }
    let lease = Lease::acquire(state)?;
    let mut scanner = loop {
        remaining(end)?;
        if let Ok(stream) = UnixStream::connect(SOCKET) { break stream; }
        if lease.0.lock().unwrap().child.is_none() { return Err(io::ErrorKind::NotConnected.into()); }
        thread::sleep(Duration::from_millis(100));
    };
    scanner.set_write_timeout(Some(remaining(end)?))?;
    scanner.write_all(b"zINSTREAM\0")?;
    let mut total = 0;
    let mut block = [0; 65536];
    loop {
        let mut left = u32::from_be_bytes(size) as usize;
        if left > MAX_BYTES - total { return Err(io::ErrorKind::InvalidInput.into()); }
        total += left;
        scanner.set_write_timeout(Some(remaining(end)?))?;
        scanner.write_all(&size)?;
        if left == 0 { break; }
        while left > 0 {
            let take = left.min(block.len());
            receive(&mut client, &mut block[..take], end)?;
            scanner.set_write_timeout(Some(remaining(end)?))?;
            scanner.write_all(&block[..take])?;
            left -= take;
        }
        receive(&mut client, &mut size, end)?;
    }
    let mut reply = [0; 4096];
    let mut used = 0;
    while used < reply.len() {
        scanner.set_read_timeout(Some(remaining(end)?))?;
        let n = scanner.read(&mut reply[used..])?;
        if n == 0 { break; }
        used += n;
        let msg = &reply[..used];
        if msg.contains(&0) {
            if msg == b"stream: OK\0" || (msg.starts_with(b"stream: ") && msg.ends_with(b" FOUND\0")) {
                return client.write_all(msg);
            }
            break;
        }
    }
    Err(io::ErrorKind::InvalidData.into())
}

fn main() -> io::Result<()> {
    let mut updater = Command::new("/usr/bin/freshclam")
        .args(["--daemon", "--foreground", "--stdout", "--checks=4"]).spawn()?;
    let state = Arc::new(Mutex::new(Engine {
        child: None, users: 0, last: Instant::now(),
        started: Instant::now() - Duration::from_secs(10),
    }));
    let watch = state.clone();
    thread::spawn(move || loop {
        if updater.try_wait().ok() != Some(None) || watch.lock().unwrap().maintain().is_err() {
            std::process::exit(1);
        }
        thread::sleep(Duration::from_secs(1));
    });
    let count = Arc::new(AtomicUsize::new(0));
    for connection in TcpListener::bind("0.0.0.0:3310")?.incoming() {
        let client = connection?;
        if count.load(Ordering::Relaxed) >= MAX_CONNECTIONS { continue; }
        let (active, shared) = (count.clone(), state.clone());
        active.fetch_add(1, Ordering::Relaxed);
        thread::spawn(move || {
            if serve(client, shared).is_err() { eprintln!("scan refused or unavailable"); }
            active.fetch_sub(1, Ordering::Relaxed);
        });
    }
    Ok(())
}
