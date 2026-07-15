use std::{
    fs,
    io::{BufRead, BufReader},
    process::{Child, ChildStdout, Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

#[test]
fn encrypted_storage_survives_its_source_and_rejects_corruption() {
    let executable = env!("CARGO_BIN_EXE_c9-world-session");
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root =
        std::env::temp_dir().join(format!("c9-world-storage-{}-{unique}", std::process::id()));
    let alice = root.join("alice");
    let bob = root.join("bob");
    let foreign = root.join("foreign");
    let input = root.join("input.bin");
    let output = root.join("output.bin");
    let payload = (0..8_193_u32)
        .flat_map(u32::to_be_bytes)
        .collect::<Vec<_>>();
    fs::create_dir_all(&root).unwrap();
    fs::write(&input, &payload).unwrap();

    let (mut source, mut server_output, ready) = server(
        executable,
        &["start", path(&alice), "127.0.0.1:0", "share storage"],
    );
    let address = field(&ready, "address=").unwrap();
    let mut pairing = String::new();
    server_output.read_line(&mut pairing).unwrap();
    let code = field(&pairing, "code=").unwrap();
    let joined = command(executable, &["connect", path(&bob), address, code]);
    assert!(
        joined.status.success(),
        "join failed: {}",
        String::from_utf8_lossy(&joined.stderr)
    );
    let stored = command(executable, &["put", path(&bob), address, path(&input)]);
    assert!(
        stored.status.success(),
        "put failed: {}",
        String::from_utf8_lossy(&stored.stderr)
    );
    let stored = String::from_utf8(stored.stdout).unwrap();
    let content = field(&stored, "content=").unwrap();
    assert!(field(&stored, "receipt=").unwrap().starts_with("receipt:"));
    fs::remove_file(only_blob(&bob)).unwrap();

    let blob = only_blob(&alice);
    let healthy = fs::read(&blob).unwrap();
    let mut corrupt = healthy.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    fs::write(&blob, corrupt).unwrap();
    let before = command(executable, &["status", path(&bob), "--ids"]);
    let before = String::from_utf8(before.stdout).unwrap();
    let rejected = command(executable, &["fetch", path(&bob), address, content]);
    assert!(!rejected.status.success(), "corrupt source was accepted");
    let rejected = String::from_utf8(rejected.stderr).unwrap();
    assert!(rejected.contains("provider blob does not match"));
    assert!(rejected.contains(content));
    let after = command(executable, &["status", path(&bob), "--ids"]);
    let after = String::from_utf8(after.stdout).unwrap();
    assert_eq!(field(&before, "state="), field(&after, "state="));
    assert_eq!(blob_count(&bob), 0, "failed fetch poisoned local storage");
    fs::write(&blob, healthy).unwrap();

    let fetched = command(executable, &["fetch", path(&bob), address, content]);
    assert!(
        fetched.status.success(),
        "fetch failed: {}",
        String::from_utf8_lossy(&fetched.stderr)
    );
    let fetched = String::from_utf8(fetched.stdout).unwrap();
    assert!(fetched.contains("status=stored"));
    assert!(field(&fetched, "receipt=").unwrap().starts_with("receipt:"));
    let replayed = command(executable, &["fetch", path(&bob), address, content]);
    assert!(
        replayed.status.success(),
        "second fetch failed: {}",
        String::from_utf8_lossy(&replayed.stderr)
    );
    let replayed = String::from_utf8(replayed.stdout).unwrap();
    assert!(replayed.contains("status=already-present"));
    assert_eq!(blob_count(&bob), 1);

    let (mut foreign_server, _foreign_output, _) = server(
        executable,
        &["start", path(&foreign), "127.0.0.1:0", "another world"],
    );
    foreign_server.kill().unwrap();
    foreign_server.wait().unwrap();
    let foreign_blob = foreign.join(blob.strip_prefix(&alice).unwrap());
    fs::create_dir_all(foreign_blob.parent().unwrap()).unwrap();
    fs::write(foreign_blob, fs::read(&blob).unwrap()).unwrap();
    let wrong_world = command(
        executable,
        &["read", path(&foreign), content, path(&output)],
    );
    assert!(
        !wrong_world.status.success(),
        "foreign World opened ciphertext"
    );

    source.kill().unwrap();
    source.wait().unwrap();
    fs::remove_dir_all(&alice).unwrap();
    let read = command(executable, &["read", path(&bob), content, path(&output)]);
    assert!(
        read.status.success(),
        "read failed: {}",
        String::from_utf8_lossy(&read.stderr)
    );
    assert_eq!(fs::read(output).unwrap(), payload);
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

fn command(executable: &str, arguments: &[&str]) -> std::process::Output {
    Command::new(executable).args(arguments).output().unwrap()
}

fn only_blob(root: &std::path::Path) -> std::path::PathBuf {
    let shard = fs::read_dir(root.join("storage/blobs"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    fs::read_dir(shard).unwrap().next().unwrap().unwrap().path()
}

fn blob_count(root: &std::path::Path) -> usize {
    fs::read_dir(root.join("storage/blobs"))
        .unwrap()
        .map(|shard| fs::read_dir(shard.unwrap().path()).unwrap().count())
        .sum()
}

fn path(path: &std::path::Path) -> &str {
    path.to_str().unwrap()
}

fn field<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    text.split_whitespace()
        .find_map(|field| field.strip_prefix(prefix))
}
