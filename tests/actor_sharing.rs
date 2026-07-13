use std::{
    fs,
    io::{BufRead, BufReader},
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

use c9_min::{
    canonical::Value,
    id::{Id, IdKind},
    record::Identity,
    runtime::{Instruction, PortableImage},
};

#[test]
fn a_shell_runs_a_content_addressed_portable_actor_on_its_peer() {
    let executable = env!("CARGO_BIN_EXE_c9-world-session");
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("c9-world-actor-{}-{unique}", std::process::id()));
    let server_root = root.join("server");
    let client_root = root.join("client");
    fs::create_dir_all(&root).unwrap();
    let image_path = root.join("echo.c9r");
    let author = Identity::from_seed([117; 32]).unwrap();
    let image = PortableImage::new(
        "remote-echo",
        [("main", 0)],
        [],
        None,
        vec![Instruction::Argument, Instruction::Return],
    )
    .unwrap();
    let contract = Id::derive(
        IdKind::Contract,
        "c9-world-actor-test",
        1,
        &Value::text("image"),
    )
    .unwrap();
    fs::write(
        &image_path,
        image.sign(&author, contract, []).unwrap().encode().unwrap(),
    )
    .unwrap();

    let mut server = Command::new(executable)
        .args([
            "start",
            server_root.to_str().unwrap(),
            "127.0.0.1:0",
            "run portable software",
        ])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut server_output = BufReader::new(server.stdout.take().unwrap());
    let mut ready = String::new();
    server_output.read_line(&mut ready).unwrap();
    let address = field(&ready, "address=").unwrap();
    let output = Command::new(executable)
        .args([
            "actor",
            client_root.to_str().unwrap(),
            address,
            image_path.to_str().unwrap(),
            "main",
            "hello-from-another-shell",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "remote Actor failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let output = String::from_utf8(output.stdout).unwrap();
    assert!(output.contains("ACTOR image=content:"));
    assert!(output.contains("hello-from-another-shell"));
    assert!(output.contains("receipt=receipt:"));
    server.kill().unwrap();
    server.wait().unwrap();
    fs::remove_dir_all(root).unwrap();
}

fn field<'a>(line: &'a str, prefix: &str) -> Option<&'a str> {
    line.split_whitespace()
        .find_map(|field| field.strip_prefix(prefix))
}
