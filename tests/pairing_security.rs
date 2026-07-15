use std::{
    fs,
    io::{BufRead, BufReader},
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

#[test]
fn unknown_peers_need_one_time_owner_approval() {
    let executable = env!("CARGO_BIN_EXE_c9-world-session");
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("c9-pairing-{}-{unique}", std::process::id()));
    let owner = root.join("owner");
    let bob = root.join("bob");
    let eve = root.join("eve");

    let mut server = Command::new(executable)
        .args([
            "start",
            owner.to_str().unwrap(),
            "127.0.0.1:0",
            "explicit pairing",
        ])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut output = BufReader::new(server.stdout.take().unwrap());
    let mut ready = String::new();
    output.read_line(&mut ready).unwrap();
    let address = field(&ready, "address=").unwrap();
    let initial_state = field(&ready, "state=").unwrap().to_owned();
    let mut pairing = String::new();
    output.read_line(&mut pairing).unwrap();
    let code = field(&pairing, "code=").unwrap();

    let missing = command(executable, &["connect", path(&eve), address]);
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("approval required"));
    let wrong = command(
        executable,
        &[
            "connect",
            path(&eve),
            address,
            "0000-0000-0000-0000-0000-0000-0000-0000",
        ],
    );
    assert!(!wrong.status.success());

    let before = command(executable, &["status", path(&owner), "--ids"]);
    let before = String::from_utf8(before.stdout).unwrap();
    assert_eq!(field(&before, "state="), Some(initial_state.as_str()));
    assert_eq!(field(&before, "replicas="), Some("1"));

    let accepted = command(executable, &["connect", path(&bob), address, code]);
    assert!(
        accepted.status.success(),
        "valid pairing failed: {}",
        String::from_utf8_lossy(&accepted.stderr)
    );
    let replay = command(executable, &["connect", path(&eve), address, code]);
    assert!(
        !replay.status.success(),
        "one-time pairing code was replayed"
    );

    let after = command(executable, &["status", path(&owner), "--ids"]);
    let after = String::from_utf8(after.stdout).unwrap();
    assert_eq!(field(&after, "replicas="), Some("2"));

    server.kill().unwrap();
    server.wait().unwrap();
    fs::remove_dir_all(root).unwrap();
}

fn command(executable: &str, arguments: &[&str]) -> std::process::Output {
    Command::new(executable).args(arguments).output().unwrap()
}

fn path(path: &std::path::Path) -> &str {
    path.to_str().unwrap()
}

fn field<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    text.split_whitespace()
        .find_map(|field| field.strip_prefix(prefix))
}
