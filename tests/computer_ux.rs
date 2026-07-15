use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::{
        Arc, Mutex,
        mpsc::{self, Receiver, Sender},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[test]
fn two_devices_feel_like_one_persistent_computer() {
    let executable = env!("CARGO_BIN_EXE_c9-world-session");
    let temporary = TemporaryRoot::new();
    let owner = temporary.path().join("owner");
    let member = temporary.path().join("member");
    let observer = temporary.path().join("observer");

    let mut host_command = c9(executable, &owner, &["host", "127.0.0.1:0", "UX computer"]);
    host_command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut host = ManagedChild::spawn(host_command);
    let ready = host.wait_line(Duration::from_secs(5), |line| line.starts_with("READY "));
    host.wait_line(Duration::from_secs(5), |line| line.starts_with("PAIR "));
    let short = field(&ready, "host_id=").expect("READY omitted short host ID");
    let full = field(&ready, "peer=").expect("READY omitted host PrincipalID");
    let address = field(&ready, "address=").expect("READY omitted listen address");
    let prefix = short
        .strip_prefix("principal:")
        .expect("short host ID had the wrong kind");
    assert_eq!(prefix.len(), 12);
    assert!(prefix.bytes().all(|byte| byte.is_ascii_hexdigit()));

    let online = eventually(
        Duration::from_secs(6),
        || c9(executable, &observer, &["online"]).output().unwrap(),
        |output| {
            output.status.success()
                && String::from_utf8_lossy(&output.stdout).contains(&format!("- {short} address="))
        },
    );
    let online = String::from_utf8(online.stdout).unwrap();
    assert!(online.starts_with("ONLINE hosts="));
    assert!(online.contains(&format!("- {short} address=")));

    let mut join_command = c9(executable, &member, &["join", prefix, "--no-shell"]);
    join_command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut join = ManagedChild::spawn(join_command);
    let request = host.wait_line(Duration::from_secs(10), |line| {
        line.starts_with("JOIN REQUEST ") || line.starts_with("ACCESS REQUEST ")
    });
    let member_short = field(&request, "device=").expect("join request omitted device ID");
    let member_prefix = member_short
        .strip_prefix("principal:")
        .expect("join request device had the wrong ID kind");
    assert_eq!(member_prefix.len(), 12);
    assert!(join.is_running(), "join exited before owner approval");
    let approved = succeeds(c9(executable, &owner, &["host", "approve", member_prefix]));
    assert!(approved.contains(&format!("APPROVED device=principal:{member_prefix}")));
    let joined = join.wait_line(Duration::from_secs(15), |line| {
        line.starts_with("JOINED peer=")
    });
    assert!(joined.contains(&format!("via={full}")));
    assert!(join.wait(Duration::from_secs(5)).success());
    drop(join);

    let source = temporary.path().join("local-project");
    fs::create_dir_all(source.join("nested")).unwrap();
    let deep = [0_u8, 1, 2, 3, 13, 10, 128, 254, 255];
    fs::write(source.join("nested/exact.bin"), deep).unwrap();
    let source_text = source.to_str().unwrap();
    let transferred = succeeds(c9(
        executable,
        &member,
        &["transfer", source_text, "shared"],
    ));
    assert!(transferred.contains("TRANSFERRED "));
    assert!(transferred.contains("destination=shared"));
    assert!(transferred.contains("files=1"));
    assert!(transferred.contains("persistent=true"));
    let workspace = owner.join("workspace/shared");
    assert_eq!(fs::read(workspace.join("nested/exact.bin")).unwrap(), deep);

    #[cfg(windows)]
    let write_file =
        "[System.IO.File]::WriteAllText('shell.txt','from-shell'); Write-Output OS_COMMAND_OK";
    #[cfg(unix)]
    let write_file = "printf 'from-shell' > shell.txt && printf 'OS_COMMAND_OK\\n'";

    let first_shell = shell(
        executable,
        &member,
        &format!("cd shared/nested\n{write_file}\nexit\n"),
    );
    assert!(first_shell.status.success());
    let first_stdout = String::from_utf8(first_shell.stdout).unwrap();
    let first_stderr = String::from_utf8(first_shell.stderr).unwrap();
    assert!(first_stdout.contains("C9 REMOTE SHELL"));
    assert!(first_stdout.contains("OS_COMMAND_OK"));
    assert!(
        first_stdout
            .replace('\\', "/")
            .contains("c9:shared/nested$"),
        "cwd did not persist between shell commands:\n{first_stdout}"
    );
    assert!(!first_stderr.contains("ERROR"), "{first_stderr}");
    assert_eq!(
        fs::read(workspace.join("nested/shell.txt")).unwrap(),
        b"from-shell"
    );
    assert!(first_stdout.ends_with("DETACHED\n"));

    let down = succeeds(c9(executable, &owner, &["host", "down", "--now"]));
    assert!(down.contains("HOST shutdown requested now"));
    host.wait_line(Duration::from_secs(5), |line| {
        line.starts_with("HOST DOWN ")
    });
    assert!(host.wait(Duration::from_secs(5)).success());
    assert!(!owner.join("host.control").exists());
    let address: SocketAddr = address.parse().unwrap();
    assert!(TcpStream::connect_timeout(&address, Duration::from_millis(250)).is_err());
    drop(host);
}

fn c9(executable: &str, root: &Path, arguments: &[&str]) -> Command {
    let mut command = Command::new(executable);
    command
        .arg("--root")
        .arg(root)
        .args(arguments)
        .env_remove("C9_ADVERTISE")
        .env_remove("C9_HOME")
        .env_remove("C9_RELAY");
    command
}

fn succeeds(mut command: Command) -> String {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "command failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    String::from_utf8(output.stdout).unwrap()
}

fn shell(executable: &str, root: &Path, input: &str) -> Output {
    let mut command = c9(executable, root, &["shell"]);
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn eventually(
    timeout: Duration,
    mut command: impl FnMut() -> Output,
    accepted: impl Fn(&Output) -> bool,
) -> Output {
    let deadline = Instant::now() + timeout;
    let mut last = command();
    while !accepted(&last) && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(100));
        last = command();
    }
    last
}

fn field<'a>(line: &'a str, prefix: &str) -> Option<&'a str> {
    line.split_whitespace()
        .find_map(|field| field.strip_prefix(prefix))
}

struct ManagedChild {
    child: Child,
    lines: Receiver<String>,
    stdout: Arc<Mutex<String>>,
    stderr: Arc<Mutex<String>>,
    readers: Vec<thread::JoinHandle<()>>,
}

impl ManagedChild {
    fn spawn(mut command: Command) -> Self {
        let mut child = command.spawn().unwrap();
        let stdout = child
            .stdout
            .take()
            .expect("managed child needs piped stdout");
        let stderr = child
            .stderr
            .take()
            .expect("managed child needs piped stderr");
        let (send, lines) = mpsc::channel();
        let stdout_log = Arc::new(Mutex::new(String::new()));
        let stderr_log = Arc::new(Mutex::new(String::new()));
        let readers = vec![
            capture(stdout, Arc::clone(&stdout_log), Some(send)),
            capture(stderr, Arc::clone(&stderr_log), None),
        ];
        Self {
            child,
            lines,
            stdout: stdout_log,
            stderr: stderr_log,
            readers,
        }
    }

    fn wait_line(&self, timeout: Duration, accepted: impl Fn(&str) -> bool) -> String {
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let line = self.lines.recv_timeout(remaining).unwrap_or_else(|_| {
                panic!(
                    "timed out waiting for child output\nstdout:\n{}\nstderr:\n{}",
                    self.log(&self.stdout),
                    self.log(&self.stderr),
                )
            });
            if accepted(&line) {
                return line;
            }
        }
    }

    fn wait(&mut self, timeout: Duration) -> std::process::ExitStatus {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "child did not exit\nstdout:\n{}\nstderr:\n{}",
                self.log(&self.stdout),
                self.log(&self.stderr),
            );
            thread::sleep(Duration::from_millis(25));
        }
    }

    fn is_running(&mut self) -> bool {
        self.child.try_wait().unwrap().is_none()
    }

    fn log(&self, log: &Mutex<String>) -> String {
        log.lock().map(|value| value.clone()).unwrap_or_default()
    }
}

impl Drop for ManagedChild {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
        for reader in self.readers.drain(..) {
            let _ = reader.join();
        }
    }
}

fn capture<R: Read + Send + 'static>(
    reader: R,
    log: Arc<Mutex<String>>,
    sender: Option<Sender<String>>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        for line in BufReader::new(reader).lines().map_while(Result::ok) {
            if let Ok(mut output) = log.lock() {
                output.push_str(&line);
                output.push('\n');
            }
            if let Some(sender) = &sender {
                let _ = sender.send(line);
            }
        }
    })
}

struct TemporaryRoot(PathBuf);

impl TemporaryRoot {
    fn new() -> Self {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("c9-computer-ux-{}-{unique}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TemporaryRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
