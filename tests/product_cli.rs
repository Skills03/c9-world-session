use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    process::{Command, Stdio},
    thread,
    time::{SystemTime, UNIX_EPOCH},
};

#[test]
fn host_join_and_everyday_commands_need_no_root_or_address_arguments() {
    let executable = env!("CARGO_BIN_EXE_c9-world-session");
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::env::temp_dir().join(format!("c9-product-cli-{unique}"));
    let alice = base.join("alice");
    let bob = base.join("bob");
    fs::create_dir_all(&base).unwrap();

    let mut server = Command::new(executable)
        .args([
            "--root",
            path(&alice),
            "host",
            "127.0.0.1:0",
            "One computer",
        ])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut output = BufReader::new(server.stdout.take().unwrap());
    let mut ready = String::new();
    let mut pairing = String::new();
    output.read_line(&mut ready).unwrap();
    output.read_line(&mut pairing).unwrap();
    assert!(ready.starts_with("READY "));
    assert!(pairing.starts_with("PAIR "));
    let invitation = field(&pairing, "invite=").unwrap();

    let mut wrong = invitation.to_owned();
    let digest = "c9://".len() + wrong["c9://".len()..].find('/').unwrap() + 1;
    wrong.replace_range(
        digest..digest + 1,
        if &wrong[digest..digest + 1] == "0" {
            "1"
        } else {
            "0"
        },
    );
    let rejected = Command::new(executable)
        .args([
            "--root",
            path(&base.join("eve")),
            "join",
            &wrong,
            "--no-shell",
        ])
        .output()
        .unwrap();
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("identity does not match"));

    succeeds(
        executable,
        &["--root", path(&bob), "join", invitation, "--no-shell"],
    );
    let status = succeeds(executable, &["--root", path(&bob), "status"]);
    assert!(status.contains("World: One computer"));
    assert!(status.contains("Peer: 127.0.0.1:"));

    let image = base.join("echo.c9r");
    succeeds(executable, &["--root", path(&bob), "new", path(&image)]);
    let actor = succeeds(
        executable,
        &["--root", path(&bob), "run", path(&image), "hello"],
    );
    assert!(actor.contains("ACTOR ") && actor.contains("Text(\"hello\")"));

    let note = base.join("note.txt");
    let restored = base.join("restored.txt");
    fs::write(&note, b"sovereign data\n").unwrap();
    succeeds(executable, &["--root", path(&bob), "put", path(&note)]);
    succeeds(
        executable,
        &["--root", path(&bob), "read", "note.txt", path(&restored)],
    );
    assert_eq!(fs::read(restored).unwrap(), b"sovereign data\n");

    let access = succeeds(executable, &["--root", path(&bob), "access"]);
    assert!(access.contains("Access: 2 admitted devices"));
    assert!(access.contains("Revocation: unavailable"));
    let leave = succeeds(executable, &["--root", path(&bob), "leave"]);
    assert!(leave.contains("admitted authority remain"));
    let detached = Command::new(executable)
        .args(["--root", path(&bob), "run", path(&image), "again"])
        .output()
        .unwrap();
    assert!(!detached.status.success());
    assert!(String::from_utf8_lossy(&detached.stderr).contains("no remembered peer"));

    let _ = server.kill();
    let _ = server.wait();
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn publish_is_a_bounded_foreground_lan_proxy() {
    let executable = env!("CARGO_BIN_EXE_c9-world-session");
    let target = TcpListener::bind("127.0.0.1:0").unwrap();
    let target_port = target.local_addr().unwrap().port().to_string();
    let echo = thread::spawn(move || {
        let (mut stream, _) = target.accept().unwrap();
        let mut message = [0_u8; 4];
        stream.read_exact(&mut message).unwrap();
        stream.write_all(&message).unwrap();
    });

    let mut publication = Command::new(executable)
        .args(["publish", &target_port, "--for", "1s"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut output = BufReader::new(publication.stdout.take().unwrap());
    let mut published = String::new();
    output.read_line(&mut published).unwrap();
    let endpoint = field(&published, "lan=tcp://").unwrap();
    let exposed_port = endpoint.rsplit_once(':').unwrap().1;
    let mut client = TcpStream::connect(format!("127.0.0.1:{exposed_port}")).unwrap();
    client.write_all(b"ping").unwrap();
    let mut response = [0_u8; 4];
    client.read_exact(&mut response).unwrap();
    assert_eq!(&response, b"ping");
    assert!(publication.wait().unwrap().success());
    echo.join().unwrap();
}

fn succeeds(executable: &str, arguments: &[&str]) -> String {
    let output = Command::new(executable).args(arguments).output().unwrap();
    assert!(
        output.status.success(),
        "command failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn path(path: &std::path::Path) -> &str {
    path.to_str().unwrap()
}

fn field<'a>(line: &'a str, prefix: &str) -> Option<&'a str> {
    line.split_whitespace()
        .find_map(|field| field.strip_prefix(prefix))
}
