use std::{
    fs,
    io::{BufRead, BufReader},
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

#[test]
fn two_processes_join_the_same_signed_world() {
    let executable = env!("CARGO_BIN_EXE_c9-world-session");
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("c9-two-shells-{unique}"));
    let server_root = root.join("server");
    let client_root = root.join("client");
    let mut server = Command::new(executable)
        .args([
            "start",
            server_root.to_str().unwrap(),
            "127.0.0.1:0",
            "two process test",
        ])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut output = BufReader::new(server.stdout.take().unwrap());
    let mut ready = String::new();
    output.read_line(&mut ready).unwrap();
    assert!(
        ready.starts_with("READY "),
        "server did not become ready: {ready}"
    );
    let address = field(&ready, "address=").unwrap();
    let mut pairing = String::new();
    output.read_line(&mut pairing).unwrap();
    let code = field(&pairing, "code=").unwrap();

    let client = Command::new(executable)
        .args(["connect", client_root.to_str().unwrap(), address, code])
        .output()
        .unwrap();
    if !client.status.success() {
        let _ = server.kill();
    }
    assert!(
        client.status.success(),
        "client failed: {}",
        String::from_utf8_lossy(&client.stderr)
    );
    let mut joined = String::new();
    output.read_line(&mut joined).unwrap();
    server.kill().unwrap();
    server.wait().unwrap();
    let client = String::from_utf8(client.stdout).unwrap();
    assert_eq!(field(&joined, "state="), field(&client, "state="));
    fs::remove_dir_all(root).unwrap();
}

fn field<'a>(line: &'a str, prefix: &str) -> Option<&'a str> {
    line.split_whitespace()
        .find_map(|field| field.strip_prefix(prefix))
}
