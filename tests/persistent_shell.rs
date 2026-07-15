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
    let note = root.join("note.txt");
    let restored = root.join("restored.txt");
    fs::create_dir_all(&root).unwrap();
    fs::write(&note, b"one useful Thing\n").unwrap();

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
    let commands = format!(
        "ls\ncp {} things/\nls things\ncat note.txt\nwhy\ncp things/note.txt {}\nconnect {address}\ncpu\nstatus\ncat world\nexit\n",
        note.display(),
        restored.display()
    );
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
    assert!(output.contains("C9 SHELL"));
    assert!(output.contains("things\ncompute\nworld\nhistory"));
    assert!(output.contains("note.txt"));
    assert!(output.contains("one useful Thing"));
    assert!(output.contains("Why: Thing \"note.txt\" was stored."));
    assert_eq!(output.matches("JOINED peer=").count(), 2);
    assert!(output.matches("World: persistent shell test").count() >= 2);
    assert!(output.contains("COMPUTED lease=exclusive backend=cpu"));
    assert!(output.ends_with("DETACHED\n"));
    assert_eq!(fs::read(restored).unwrap(), b"one useful Thing\n");

    fs::remove_dir_all(root).unwrap();
}

fn field<'a>(line: &'a str, prefix: &str) -> Option<&'a str> {
    line.split_whitespace()
        .find_map(|field| field.strip_prefix(prefix))
}
