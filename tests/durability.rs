use std::{
    fs::{self, OpenOptions},
    io::{BufRead, BufReader, Write},
    process::{Child, ChildStdout, Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

#[test]
fn durable_world_discards_an_incomplete_tail_and_rejects_tampering() {
    let executable = env!("CARGO_BIN_EXE_c9-world-session");
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "c9-world-durability-{}-{unique}",
        std::process::id()
    ));
    let (mut created, _created_output) = server(
        executable,
        &["start", root.to_str().unwrap(), "127.0.0.1:0", "recover"],
    );
    created.kill().unwrap();
    created.wait().unwrap();

    let log = root.join("world.log");
    let complete = fs::metadata(&log).unwrap().len();
    let mut file = OpenOptions::new().append(true).open(&log).unwrap();
    file.write_all(&64_u32.to_be_bytes()).unwrap();
    file.write_all(&[1, 2, 3]).unwrap();
    file.sync_all().unwrap();
    drop(file);
    let (mut recovered, _recovered_output) = server(
        executable,
        &["resume", root.to_str().unwrap(), "127.0.0.1:0"],
    );
    recovered.kill().unwrap();
    recovered.wait().unwrap();
    assert_eq!(fs::metadata(&log).unwrap().len(), complete);

    let previous = root.join("world.log.previous");
    fs::rename(&log, &previous).unwrap();
    let (mut recovered, _recovered_output) = server(
        executable,
        &["resume", root.to_str().unwrap(), "127.0.0.1:0"],
    );
    recovered.kill().unwrap();
    recovered.wait().unwrap();
    assert!(log.exists());
    assert!(!previous.exists());

    let mut bytes = fs::read(&log).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(&log, bytes).unwrap();
    let rejected = Command::new(executable)
        .args(["resume", root.to_str().unwrap(), "127.0.0.1:0"])
        .output()
        .unwrap();
    assert!(!rejected.status.success());
    assert!(!rejected.stderr.is_empty());
    fs::remove_dir_all(root).unwrap();
}

fn server(executable: &str, arguments: &[&str]) -> (Child, BufReader<ChildStdout>) {
    let mut child = Command::new(executable)
        .args(arguments)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let mut ready = String::new();
    output.read_line(&mut ready).unwrap();
    assert!(ready.starts_with("READY "), "server failed: {ready}");
    (child, output)
}
