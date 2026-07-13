use std::{
    io::{BufRead, BufReader, Read},
    process::{Command, Stdio},
};

#[test]
fn two_processes_join_the_same_signed_world() {
    let executable = env!("CARGO_BIN_EXE_c9-world-session");
    let mut server = Command::new(executable)
        .args(["serve-once", "127.0.0.1:0", "two process test"])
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

    let client = Command::new(executable)
        .args(["join", address])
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
    output.read_to_string(&mut joined).unwrap();
    assert!(server.wait().unwrap().success());
    let client = String::from_utf8(client.stdout).unwrap();
    assert_eq!(field(&joined, "state="), field(&client, "state="));
}

fn field<'a>(line: &'a str, prefix: &str) -> Option<&'a str> {
    line.split_whitespace()
        .find_map(|field| field.strip_prefix(prefix))
}
