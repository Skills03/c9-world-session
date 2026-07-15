//! A small optional reverse TCP relay. Direct LAN operation needs no relay;
//! unreachable hosts may run this same binary on any public machine.

use std::{
    collections::BTreeMap,
    io::{self, BufRead, BufReader, Read, Write},
    net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use rand::{RngCore, rngs::OsRng};

use crate::{Error, Result};

const MAX_LINE: usize = 512;
const MAX_CONNECTIONS: usize = 64;
const MAX_PUBLICATIONS: usize = 16;
const MAX_TUNNELS: usize = 64;
const MAX_TUNNELS_PER_PUBLISHER: usize = 16;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
const TUNNEL_IDLE_TIMEOUT: Duration = Duration::from_secs(5 * 60);
const TICK: Duration = Duration::from_millis(100);

type Tunnel = (String, TcpStream);
type Publications = Mutex<BTreeMap<String, mpsc::SyncSender<Tunnel>>>;

struct RelayState {
    publications: Publications,
    connections: Arc<AtomicUsize>,
    tunnels: Arc<AtomicUsize>,
}

impl RelayState {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            publications: Mutex::new(BTreeMap::new()),
            connections: Arc::new(AtomicUsize::new(0)),
            tunnels: Arc::new(AtomicUsize::new(0)),
        })
    }
}

struct Permit(Arc<AtomicUsize>);

impl Permit {
    fn acquire(counter: &Arc<AtomicUsize>, limit: usize) -> Option<Self> {
        counter
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                (current < limit).then_some(current + 1)
            })
            .ok()
            .map(|_| Self(Arc::clone(counter)))
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

struct PublicationGuard {
    token: String,
    state: Arc<RelayState>,
}

impl Drop for PublicationGuard {
    fn drop(&mut self) {
        if let Ok(mut active) = self.state.publications.lock() {
            active.remove(&self.token);
        }
    }
}

/// Run a public relay. Its control port must be reachable, and its dynamically
/// allocated publication ports must be allowed by the host firewall.
pub(crate) fn serve(address: &str) -> Result<()> {
    let listener = TcpListener::bind(address)?;
    let public_ip = listener.local_addr()?.ip();
    let state = RelayState::new();
    println!("RELAY READY address={}", listener.local_addr()?);
    for stream in listener.incoming() {
        let stream = stream?;
        let Some(permit) = Permit::acquire(&state.connections, MAX_CONNECTIONS) else {
            eprintln!("RELAY REJECTED connection limit reached");
            continue;
        };
        let state = Arc::clone(&state);
        thread::spawn(move || {
            let _permit = permit;
            if let Err(error) = accept(stream, public_ip, state) {
                eprintln!("RELAY REJECTED {error}");
            }
        });
    }
    Ok(())
}

/// Publish a loopback TCP service through an explicitly selected relay.
pub(crate) fn publish(port: u16, relay: &str, seconds: u64) -> Result<()> {
    if port == 0 || !(1..=86_400).contains(&seconds) {
        return Err(Error::Invalid("invalid publication port or duration"));
    }
    let token = random_hex();
    let mut control = TcpStream::connect(relay)?;
    control.set_read_timeout(Some(Duration::from_secs(1)))?;
    writeln!(control, "PUBLISH {token} {seconds}")?;
    control.flush()?;
    let mut reader = BufReader::new(control.try_clone()?);
    let ready = read_line(&mut reader)?;
    let public_port = ready
        .strip_prefix("PUBLIC ")
        .and_then(|value| value.parse::<u16>().ok())
        .filter(|value| *value != 0)
        .ok_or(Error::Invalid("relay returned an invalid public endpoint"))?;
    let public_host = relay_host(relay)?;
    println!(
        "PUBLISHED global=tcp://{public_host}:{public_port} target=127.0.0.1:{port} expires_in={seconds}s relay={relay}"
    );
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let mut warned = false;
    let active_tunnels = Arc::new(AtomicUsize::new(0));
    while Instant::now() < deadline {
        if !warned
            && seconds > 300
            && deadline.saturating_duration_since(Instant::now()).as_secs() <= 300
        {
            println!("WARNING publication disconnects in 5 minutes");
            warned = true;
        }
        match read_line(&mut reader) {
            Ok(line) if line == "STOP" => break,
            Ok(line) => {
                let nonce = line
                    .strip_prefix("OPEN ")
                    .filter(|value| valid_hex(value))
                    .ok_or(Error::Invalid("relay sent an invalid tunnel request"))?;
                let permit = Permit::acquire(&active_tunnels, MAX_TUNNELS_PER_PUBLISHER)
                    .ok_or(Error::Invalid("publisher tunnel limit reached"))?;
                let local = TcpStream::connect(("127.0.0.1", port))?;
                let mut tunnel = TcpStream::connect(relay)?;
                writeln!(tunnel, "TUNNEL {token} {nonce}")?;
                tunnel.flush()?;
                thread::spawn(move || {
                    let _permit = permit;
                    let _ = copy_both(local, tunnel);
                });
            }
            Err(Error::External(message)) if timeout_message(&message) => continue,
            Err(error) => return Err(error),
        }
    }
    let drain_deadline = Instant::now() + DRAIN_TIMEOUT;
    while active_tunnels.load(Ordering::Acquire) != 0 && Instant::now() < drain_deadline {
        thread::sleep(TICK);
    }
    println!("STOPPED publication expired");
    Ok(())
}

fn accept(stream: TcpStream, public_ip: IpAddr, state: Arc<RelayState>) -> Result<()> {
    stream.set_read_timeout(Some(CONNECT_TIMEOUT))?;
    let line = read_line(&mut BufReader::new(stream.try_clone()?))?;
    let fields = line.split_whitespace().collect::<Vec<_>>();
    match fields.as_slice() {
        ["PUBLISH", token, seconds] if valid_hex(token) => {
            let seconds = seconds
                .parse::<u64>()
                .ok()
                .filter(|seconds| (1..=86_400).contains(seconds))
                .ok_or(Error::Invalid("invalid relay publication duration"))?;
            publication(stream, public_ip, token.to_string(), seconds, state)
        }
        ["TUNNEL", token, nonce] if valid_hex(token) && valid_hex(nonce) => {
            let sender = state
                .publications
                .lock()
                .map_err(|_| Error::Invalid("relay publication lock is poisoned"))?
                .get(*token)
                .cloned()
                .ok_or(Error::Invalid("unknown or expired publication"))?;
            sender
                .try_send(((*nonce).to_owned(), stream))
                .map_err(|error| match error {
                    mpsc::TrySendError::Full(_) => {
                        Error::Invalid("publication tunnel queue is full")
                    }
                    mpsc::TrySendError::Disconnected(_) => {
                        Error::Invalid("publication is no longer accepting tunnels")
                    }
                })
        }
        _ => Err(Error::Invalid("invalid relay request")),
    }
}

fn publication(
    mut control: TcpStream,
    public_ip: IpAddr,
    token: String,
    seconds: u64,
    state: Arc<RelayState>,
) -> Result<()> {
    let bind_ip = if public_ip.is_unspecified() {
        public_ip
    } else if public_ip.is_loopback() {
        IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
    } else {
        public_ip
    };
    let listener = TcpListener::bind(SocketAddr::new(bind_ip, 0))?;
    listener.set_nonblocking(true)?;
    let public_port = listener.local_addr()?.port();
    let (sender, receiver) = mpsc::sync_channel(MAX_TUNNELS);
    {
        let mut active = state
            .publications
            .lock()
            .map_err(|_| Error::Invalid("relay publication lock is poisoned"))?;
        if active.len() >= MAX_PUBLICATIONS {
            return Err(Error::Invalid("relay publication limit reached"));
        }
        if active.insert(token.clone(), sender).is_some() {
            return Err(Error::Invalid("duplicate relay publication token"));
        }
    }
    let _publication = PublicationGuard {
        token: token.clone(),
        state: Arc::clone(&state),
    };
    writeln!(control, "PUBLIC {public_port}")?;
    control.flush()?;
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let result = (|| {
        while Instant::now() < deadline {
            let public = match listener.accept() {
                Ok((stream, _)) => stream,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(TICK);
                    continue;
                }
                Err(error) => return Err(error.into()),
            };
            let Some(permit) = Permit::acquire(&state.tunnels, MAX_TUNNELS) else {
                drop(public);
                continue;
            };
            public.set_nonblocking(false)?;
            let nonce = random_hex();
            writeln!(control, "OPEN {nonce}")?;
            control.flush()?;
            let tunnel = loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Ok(());
                }
                let wait = remaining.min(CONNECT_TIMEOUT);
                match receiver.recv_timeout(wait) {
                    Ok((received, stream)) if received == nonce => break stream,
                    Ok(_) => continue,
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        return Err(Error::Invalid(
                            "publisher did not open the requested tunnel",
                        ));
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        return Err(Error::Invalid("publisher disconnected"));
                    }
                }
            };
            thread::spawn(move || {
                let _permit = permit;
                let _ = copy_both(public, tunnel);
            });
        }
        Ok(())
    })();
    let _ = writeln!(control, "STOP");
    result
}

fn copy_both(left: TcpStream, right: TcpStream) -> io::Result<()> {
    left.set_nonblocking(false)?;
    right.set_nonblocking(false)?;
    left.set_read_timeout(Some(TUNNEL_IDLE_TIMEOUT))?;
    left.set_write_timeout(Some(TUNNEL_IDLE_TIMEOUT))?;
    right.set_read_timeout(Some(TUNNEL_IDLE_TIMEOUT))?;
    right.set_write_timeout(Some(TUNNEL_IDLE_TIMEOUT))?;
    let mut left_read = left.try_clone()?;
    let mut right_write = right.try_clone()?;
    let close_left = left.try_clone()?;
    let close_right = right.try_clone()?;
    let upload = thread::spawn(move || {
        let result = io::copy(&mut left_read, &mut right_write);
        if result.is_ok() {
            let _ = right_write.shutdown(Shutdown::Write);
        } else {
            let _ = close_left.shutdown(Shutdown::Both);
            let _ = close_right.shutdown(Shutdown::Both);
        }
        result
    });
    let mut right_read = right;
    let mut left_write = left;
    let download = io::copy(&mut right_read, &mut left_write);
    if download.is_ok() {
        let _ = left_write.shutdown(Shutdown::Write);
    } else {
        let _ = left_write.shutdown(Shutdown::Both);
        let _ = right_read.shutdown(Shutdown::Both);
    }
    let upload = upload
        .join()
        .map_err(|_| io::Error::other("relay worker panicked"))?;
    match (upload, download) {
        (Ok(_), _) | (_, Ok(_)) => Ok(()),
        (Err(error), Err(_)) => Err(error),
    }
}

fn read_line(reader: &mut impl BufRead) -> Result<String> {
    let mut bytes = Vec::new();
    reader
        .take((MAX_LINE + 1) as u64)
        .read_until(b'\n', &mut bytes)?;
    if bytes.is_empty() {
        return Err(Error::Invalid("relay connection closed"));
    }
    if bytes.len() > MAX_LINE || !bytes.ends_with(b"\n") {
        return Err(Error::Invalid("relay request line is too long"));
    }
    bytes.pop();
    if bytes.last() == Some(&b'\r') {
        bytes.pop();
    }
    String::from_utf8(bytes).map_err(|_| Error::Invalid("relay request is not UTF-8"))
}

fn relay_host(address: &str) -> Result<String> {
    address
        .to_socket_addrs()?
        .next()
        .map(|address| address.ip().to_string())
        .ok_or(Error::Invalid("relay address does not resolve"))
}

fn random_hex() -> String {
    let mut bytes = [0_u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex(&bytes)
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(DIGITS[usize::from(byte >> 4)] as char);
        output.push(DIGITS[usize::from(byte & 15)] as char);
    }
    output
}

fn valid_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn timeout_message(message: &str) -> bool {
    let message = message.to_ascii_lowercase();
    message.contains("timed out")
        || message.contains("timeout")
        || message.contains("temporarily unavailable")
        || message.contains("did not properly respond")
        || message.contains("os error 10060")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_tokens_are_bounded_and_unpredictable_shape() {
        let first = random_hex();
        let second = random_hex();
        assert!(valid_hex(&first));
        assert!(valid_hex(&second));
        assert_ne!(first, second);
        assert!(!valid_hex("abc"));
    }

    #[test]
    fn permits_are_bounded_and_released() {
        let counter = Arc::new(AtomicUsize::new(0));
        let permit = Permit::acquire(&counter, 1).unwrap();
        assert!(Permit::acquire(&counter, 1).is_none());
        drop(permit);
        assert!(Permit::acquire(&counter, 1).is_some());
    }

    #[test]
    fn tunnel_shutdown_preserves_the_response() {
        const MESSAGE: &[u8] = b"request and response";

        let (mut client, public) = pair();
        let (relay_tunnel, publisher_tunnel) = pair();
        let (publisher_local, mut service) = pair();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        let service = thread::spawn(move || {
            let mut request = [0; MESSAGE.len()];
            service.read_exact(&mut request).unwrap();
            service.write_all(&request).unwrap();
        });
        let relay = thread::spawn(move || copy_both(public, relay_tunnel));
        let publisher = thread::spawn(move || copy_both(publisher_local, publisher_tunnel));

        client.write_all(MESSAGE).unwrap();
        let mut response = [0; MESSAGE.len()];
        client.read_exact(&mut response).unwrap();
        assert_eq!(&response, MESSAGE);
        drop(client);

        service.join().unwrap();
        relay.join().unwrap().unwrap();
        publisher.join().unwrap().unwrap();
    }

    fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        (client, server)
    }
}
