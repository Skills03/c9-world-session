//! Local owner control for a foreground host. The private control token lives
//! under the owner's profile; it is not a remote authority mechanism.

use std::{
    collections::BTreeSet,
    fs::{self, OpenOptions},
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use rand::{RngCore, rngs::OsRng};

use crate::{Error, Result};

const FILE: &str = "host.control";
const MAX_LINE: u64 = 512;

pub(crate) struct HostControl {
    deadline: Arc<AtomicU64>,
    pending: Arc<Mutex<BTreeSet<String>>>,
    allowed: Arc<Mutex<BTreeSet<String>>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    path: PathBuf,
    wake: String,
}

impl HostControl {
    pub fn start(root: impl AsRef<Path>) -> Result<Self> {
        let root = root.as_ref();
        fs::create_dir_all(root)?;
        let path = root.join(FILE);
        if path.exists() && ping(&path).unwrap_or(false) {
            return Err(Error::Invalid("this profile already has a running host"));
        }
        let _ = fs::remove_file(&path);
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let wake = listener.local_addr()?.to_string();
        let token = random_hex();
        write_private(&path, format!("1\n{wake}\n{token}\n").as_bytes())?;
        let deadline = Arc::new(AtomicU64::new(0));
        let pending = Arc::new(Mutex::new(BTreeSet::new()));
        let allowed = Arc::new(Mutex::new(BTreeSet::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let worker_deadline = Arc::clone(&deadline);
        let worker_pending = Arc::clone(&pending);
        let worker_allowed = Arc::clone(&allowed);
        let worker_stop = Arc::clone(&stop);
        let worker_token = token.clone();
        let worker = thread::spawn(move || {
            while !worker_stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = serve(
                            stream,
                            &worker_token,
                            &worker_deadline,
                            &worker_pending,
                            &worker_allowed,
                        );
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(50));
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Self {
            deadline,
            pending,
            allowed,
            stop,
            thread: Some(worker),
            path,
            wake,
        })
    }

    pub fn deadline(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.deadline)
    }

    pub fn request_access(&self, principal: &str) -> Result<bool> {
        Ok(self
            .pending
            .lock()
            .map_err(|_| Error::Invalid("host approval state is unavailable"))?
            .insert(principal.to_owned()))
    }

    pub fn allow(&self, principal: &str) -> Result<()> {
        self.allowed
            .lock()
            .map_err(|_| Error::Invalid("host approval state is unavailable"))?
            .insert(principal.to_owned());
        Ok(())
    }

    pub fn is_allowed(&self, principal: &str) -> Result<bool> {
        Ok(self
            .allowed
            .lock()
            .map_err(|_| Error::Invalid("host approval state is unavailable"))?
            .contains(principal))
    }
}

impl Drop for HostControl {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(&self.wake);
        if let Some(worker) = self.thread.take() {
            let _ = worker.join();
        }
        let _ = fs::remove_file(&self.path);
    }
}

pub(crate) fn request_down(root: impl AsRef<Path>, seconds: u64) -> Result<u64> {
    if seconds > 86_400 {
        return Err(Error::Invalid(
            "host shutdown delay must be at most 24 hours",
        ));
    }
    let (address, token) = read_control(&root.as_ref().join(FILE))?;
    let mut stream = TcpStream::connect(address)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    writeln!(stream, "DOWN {token} {seconds}")?;
    stream.flush()?;
    let response = line(&mut stream)?;
    response
        .strip_prefix("DRAINING ")
        .and_then(|value| value.parse().ok())
        .ok_or(Error::Invalid(
            "host returned an invalid shutdown acknowledgement",
        ))
}

pub(crate) fn approve(root: impl AsRef<Path>, prefix: &str) -> Result<String> {
    let prefix = prefix.strip_prefix("principal:").unwrap_or(prefix);
    if !(8..=64).contains(&prefix.len()) || !prefix.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(Error::Invalid(
            "approval needs at least 8 hexadecimal host-ID digits",
        ));
    }
    let (address, token) = read_control(&root.as_ref().join(FILE))?;
    let mut stream = TcpStream::connect(address)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    writeln!(stream, "APPROVE {token} {}", prefix.to_ascii_lowercase())?;
    stream.flush()?;
    let response = line(&mut stream)?;
    if let Some(principal) = response.strip_prefix("APPROVED ") {
        Ok(principal.to_owned())
    } else {
        Err(Error::External(response))
    }
}

fn ping(path: &Path) -> Result<bool> {
    let (address, token) = read_control(path)?;
    let mut stream = match TcpStream::connect_timeout(
        &address.parse().map_err(Error::external)?,
        Duration::from_millis(250),
    ) {
        Ok(stream) => stream,
        Err(_) => return Ok(false),
    };
    writeln!(stream, "PING {token}")?;
    stream.flush()?;
    Ok(line(&mut stream).as_deref() == Ok("PONG"))
}

fn serve(
    mut stream: TcpStream,
    token: &str,
    deadline: &AtomicU64,
    pending: &Mutex<BTreeSet<String>>,
    allowed: &Mutex<BTreeSet<String>>,
) -> Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let request = line(&mut stream)?;
    let fields = request.split_whitespace().collect::<Vec<_>>();
    match fields.as_slice() {
        ["PING", supplied] if *supplied == token => writeln!(stream, "PONG")?,
        ["DOWN", supplied, seconds] if *supplied == token => {
            let seconds = seconds
                .parse::<u64>()
                .ok()
                .filter(|value| *value <= 86_400)
                .ok_or(Error::Invalid("invalid host shutdown delay"))?;
            let at = unix_seconds()?
                .checked_add(seconds)
                .ok_or(Error::Invalid("host shutdown deadline overflow"))?;
            deadline.store(at, Ordering::Release);
            writeln!(stream, "DRAINING {at}")?;
        }
        ["APPROVE", supplied, prefix] if *supplied == token => {
            let mut pending = pending
                .lock()
                .map_err(|_| Error::Invalid("host approval state is unavailable"))?;
            let matches = pending
                .iter()
                .filter(|principal| {
                    principal
                        .strip_prefix("principal:")
                        .is_some_and(|id| id.starts_with(*prefix))
                })
                .cloned()
                .collect::<Vec<_>>();
            match matches.as_slice() {
                [principal] => {
                    pending.remove(principal);
                    allowed
                        .lock()
                        .map_err(|_| Error::Invalid("host approval state is unavailable"))?
                        .insert(principal.clone());
                    writeln!(stream, "APPROVED {principal}")?;
                }
                [] => writeln!(stream, "ERROR no pending device matches that ID")?,
                _ => writeln!(stream, "ERROR device ID prefix is ambiguous")?,
            }
        }
        _ => return Err(Error::Invalid("invalid host control request")),
    }
    stream.flush()?;
    Ok(())
}

fn read_control(path: &Path) -> Result<(String, String)> {
    let contents =
        fs::read_to_string(path).map_err(|_| Error::Invalid("no running host for this profile"))?;
    let mut lines = contents.lines();
    if lines.next() != Some("1") {
        return Err(Error::Invalid("unsupported host control file"));
    }
    let address = lines
        .next()
        .filter(|line| !line.is_empty())
        .ok_or(Error::Invalid("invalid host control file"))?;
    let token = lines
        .next()
        .filter(|line| valid_hex(line))
        .ok_or(Error::Invalid("invalid host control file"))?;
    if lines.next().is_some() {
        return Err(Error::Invalid("invalid host control file"));
    }
    Ok((address.to_owned(), token.to_owned()))
}

fn line(stream: &mut TcpStream) -> Result<String> {
    let mut bytes = Vec::new();
    BufReader::new(stream)
        .take(MAX_LINE)
        .read_until(b'\n', &mut bytes)?;
    if bytes.is_empty() || !bytes.ends_with(b"\n") || bytes.len() as u64 == MAX_LINE {
        return Err(Error::Invalid("invalid host control response"));
    }
    bytes.pop();
    String::from_utf8(bytes).map_err(|_| Error::Invalid("host control response is not UTF-8"))
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn random_hex() -> String {
    let mut bytes = [0_u8; 32];
    OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn valid_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub(crate) fn unix_seconds() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(Error::external)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owner_can_schedule_a_local_host_shutdown() {
        let root = std::env::temp_dir().join(format!("c9-host-control-{}", random_hex()));
        let control = HostControl::start(&root).unwrap();
        let before = unix_seconds().unwrap();
        let at = request_down(&root, 300).unwrap();
        assert!((before + 300..=before + 301).contains(&at));
        assert_eq!(control.deadline.load(Ordering::Acquire), at);
        drop(control);
        assert!(!root.join(FILE).exists());
        fs::remove_dir_all(root).unwrap();
    }
}
