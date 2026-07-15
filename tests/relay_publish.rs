use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

const MESSAGE: &[u8] = b"exact C9 relay round trip\0\xff";

#[test]
fn relay_publishes_one_loopback_service_and_expires_it() {
    let executable = env!("CARGO_BIN_EXE_c9-world-session");
    let mut relay = ChildGuard::spawn(
        Command::new(executable)
            .args(["relay", "127.0.0.1:0"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    );
    let mut relay_output = BufReader::new(relay.child.stdout.take().unwrap());
    let mut ready = String::new();
    relay_output.read_line(&mut ready).unwrap();
    assert!(ready.starts_with("RELAY READY "), "relay failed: {ready:?}");
    let relay_address = field(&ready, "address=").unwrap().to_owned();

    let target = TcpListener::bind("127.0.0.1:0").unwrap();
    let target_port = target.local_addr().unwrap().port().to_string();
    let echo = EchoGuard::start(target);
    let mut publication = ChildGuard::spawn(
        Command::new(executable)
            .args([
                "publish",
                &target_port,
                "--relay",
                &relay_address,
                "--for",
                "5s",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    );
    let mut publication_output = BufReader::new(publication.child.stdout.take().unwrap());
    let mut published = String::new();
    publication_output.read_line(&mut published).unwrap();
    assert!(
        published.starts_with("PUBLISHED "),
        "publisher failed: {published:?}"
    );
    let endpoint = field(&published, "global=tcp://")
        .unwrap()
        .parse::<SocketAddr>()
        .unwrap();

    let mut client = TcpStream::connect_timeout(&endpoint, Duration::from_secs(2)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    client
        .set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    client.write_all(MESSAGE).unwrap();
    let mut response = vec![0_u8; MESSAGE.len()];
    client.read_exact(&mut response).unwrap();
    assert_eq!(response, MESSAGE);
    drop(client);
    assert_eq!(echo.finish().unwrap(), MESSAGE);

    let status = publication
        .wait_timeout(Duration::from_secs(8))
        .expect("publication did not expire");
    let stderr = publication.stderr();
    assert!(status.success(), "publication failed: {stderr}");
    assert!(
        TcpStream::connect_timeout(&endpoint, Duration::from_millis(300)).is_err(),
        "relay endpoint still accepted connections after expiration"
    );

    relay.stop();
}

fn field<'a>(line: &'a str, prefix: &str) -> Option<&'a str> {
    line.split_whitespace()
        .find_map(|field| field.strip_prefix(prefix))
}

struct ChildGuard {
    child: Child,
}

impl ChildGuard {
    fn spawn(command: &mut Command) -> Self {
        Self {
            child: command.spawn().unwrap(),
        }
    }

    fn wait_timeout(&mut self, timeout: Duration) -> Option<std::process::ExitStatus> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return Some(status);
            }
            if Instant::now() >= deadline {
                return None;
            }
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn stderr(&mut self) -> String {
        let mut stderr = String::new();
        if let Some(pipe) = &mut self.child.stderr {
            pipe.read_to_string(&mut stderr).unwrap();
        }
        stderr
    }

    fn stop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

struct EchoGuard {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<io::Result<Vec<u8>>>>,
}

impl EchoGuard {
    fn start(listener: TcpListener) -> Self {
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let worker = thread::spawn(move || {
            loop {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream.set_read_timeout(Some(Duration::from_secs(2)))?;
                        stream.set_write_timeout(Some(Duration::from_secs(2)))?;
                        let mut received = vec![0_u8; MESSAGE.len()];
                        stream.read_exact(&mut received)?;
                        stream.write_all(&received)?;
                        return Ok(received);
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        if worker_stop.load(Ordering::Acquire) {
                            return Err(io::Error::other("echo server stopped"));
                        }
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(error) => return Err(error),
                }
            }
        });
        Self {
            address,
            stop,
            worker: Some(worker),
        }
    }

    fn finish(mut self) -> io::Result<Vec<u8>> {
        self.worker
            .take()
            .unwrap()
            .join()
            .map_err(|_| io::Error::other("echo server panicked"))?
    }
}

impl Drop for EchoGuard {
    fn drop(&mut self) {
        if let Some(worker) = self.worker.take() {
            self.stop.store(true, Ordering::Release);
            let _ = TcpStream::connect(self.address);
            let _ = worker.join();
        }
    }
}
