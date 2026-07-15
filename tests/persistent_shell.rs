use std::{
    fs,
    io::{BufRead, BufReader, Write},
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

#[test]
fn one_shell_runs_multiple_scoped_commands() {
    let executable = env!("CARGO_BIN_EXE_c9-world-session");
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "c9-world-persistent-shell-{}-{unique}",
        std::process::id()
    ));
    let alice = root.join("alice");
    let bob = root.join("bob");
    fs::create_dir_all(&root).unwrap();

    let mut server = Command::new(executable)
        .args([
            "start",
            alice.to_str().unwrap(),
            "127.0.0.1:0",
            "persistent shell test",
        ])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut server_output = BufReader::new(server.stdout.take().unwrap());
    let mut ready = String::new();
    server_output.read_line(&mut ready).unwrap();
    assert!(ready.starts_with("READY "), "server failed: {ready}");
    let address = field(&ready, "address=").unwrap();
    let mut pairing = String::new();
    server_output.read_line(&mut pairing).unwrap();
    let code = field(&pairing, "code=").unwrap();

    let mut shell = Command::new(executable)
        .args(["shell", bob.to_str().unwrap(), address, code])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    #[cfg(unix)]
    let commands =
        "pwd\nmkdir -p demo\ncd demo\nprintf 'persisted\\n' > note.txt\ncat note.txt\nexit\n";
    #[cfg(windows)]
    let commands = "pwd\nNew-Item -ItemType Directory -Force demo | Out-Null\ncd demo\nSet-Content note.txt persisted\nGet-Content note.txt\nexit\n";
    shell
        .stdin
        .take()
        .unwrap()
        .write_all(commands.as_bytes())
        .unwrap();
    let output = shell.wait_with_output().unwrap();
    let _ = server.kill();
    let _ = server.wait();
    assert!(
        output.status.success(),
        "shell failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let output = String::from_utf8(output.stdout).unwrap();
    assert!(output.contains("C9 REMOTE SHELL"));
    assert!(output.contains("host account's authority"));
    assert!(output.contains("persisted"));
    assert!(output.ends_with("DETACHED\n"));
    assert!(alice.join("workspace/demo/note.txt").is_file());

    fs::remove_dir_all(root).unwrap();
}

fn field<'a>(line: &'a str, prefix: &str) -> Option<&'a str> {
    line.split_whitespace()
        .find_map(|field| field.strip_prefix(prefix))
}
