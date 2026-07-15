use std::{
    fs,
    io::{BufRead, BufReader},
    process::{Child, ChildStdout, Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

#[test]
fn a_replica_survives_the_coordinator_and_returns_new_history() {
    let executable = env!("CARGO_BIN_EXE_c9-world-session");
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root =
        std::env::temp_dir().join(format!("c9-world-failover-{}-{unique}", std::process::id()));
    let alice = root.join("alice");
    let bob = root.join("bob");

    let (mut first, mut first_output, first_ready) = server(
        executable,
        &["start", path(&alice), "127.0.0.1:0", "survive failover"],
    );
    let first_address = field(&first_ready, "address=").unwrap();
    let mut pairing = String::new();
    first_output.read_line(&mut pairing).unwrap();
    let code = field(&pairing, "code=").unwrap();
    let joined = Command::new(executable)
        .args(["connect", path(&bob), first_address, code])
        .output()
        .unwrap();
    assert!(
        joined.status.success(),
        "join failed: {}",
        String::from_utf8_lossy(&joined.stderr)
    );
    first.kill().unwrap();
    first.wait().unwrap();

    let (mut second, _second_output, second_ready) =
        server(executable, &["resume", path(&bob), "127.0.0.1:0"]);
    assert_eq!(
        field(&first_ready, "session="),
        field(&second_ready, "session=")
    );
    let second_address = field(&second_ready, "address=").unwrap();
    let computed = Command::new(executable)
        .args([
            "run",
            path(&alice),
            second_address,
            "cpu",
            "32768",
            "32",
            "7",
        ])
        .output()
        .unwrap();
    assert!(
        computed.status.success(),
        "failover computation failed: {}",
        String::from_utf8_lossy(&computed.stderr)
    );
    let computed = String::from_utf8(computed.stdout).unwrap();
    assert!(computed.contains("COMPUTED lease=exclusive backend=cpu"));
    let newest = field(&computed, "state=").unwrap().to_owned();
    second.kill().unwrap();
    second.wait().unwrap();

    let (mut returned, _returned_output, returned_ready) =
        server(executable, &["resume", path(&alice), "127.0.0.1:0"]);
    assert_eq!(field(&returned_ready, "state="), Some(newest.as_str()));
    returned.kill().unwrap();
    returned.wait().unwrap();
    fs::remove_dir_all(root).unwrap();
}

fn server(executable: &str, arguments: &[&str]) -> (Child, BufReader<ChildStdout>, String) {
    let mut child = Command::new(executable)
        .args(arguments)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let mut ready = String::new();
    output.read_line(&mut ready).unwrap();
    assert!(ready.starts_with("READY "), "server failed: {ready}");
    (child, output, ready)
}

fn path(path: &std::path::Path) -> &str {
    path.to_str().unwrap()
}

fn field<'a>(line: &'a str, prefix: &str) -> Option<&'a str> {
    line.split_whitespace()
        .find_map(|field| field.strip_prefix(prefix))
}
