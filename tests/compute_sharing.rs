use std::{
    io::{BufRead, BufReader, Read},
    process::{Command, Stdio},
};

#[test]
fn two_shells_share_real_cpu_and_gpu_with_the_same_result() {
    let cpu = run("cpu");
    let gpu = run("gpu");
    let all = run("all");
    assert_eq!(field(&cpu, "digest="), field(&gpu, "digest="));
    assert_eq!(field(&cpu, "digest="), field(&all, "digest="));
    assert!(field(&cpu, "receipt=").unwrap().starts_with("receipt:"));
    assert!(field(&gpu, "receipt=").unwrap().starts_with("receipt:"));
    assert!(field(&all, "receipt=").unwrap().starts_with("receipt:"));
    assert!(all.contains("lease=exclusive"));
}

fn run(backend: &str) -> String {
    let executable = env!("CARGO_BIN_EXE_c9-world-session");
    let mut server = Command::new(executable)
        .args(["serve-once", "127.0.0.1:0", "compute sharing test"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut server_output = BufReader::new(server.stdout.take().unwrap());
    let mut ready = String::new();
    server_output.read_line(&mut ready).unwrap();
    let address = field(&ready, "address=").expect("server did not become ready");
    let client = Command::new(executable)
        .args([backend, address, "65536", "64", "7"])
        .output()
        .unwrap();
    if !client.status.success() {
        let _ = server.kill();
    }
    assert!(
        client.status.success(),
        "{backend} client failed: {}",
        String::from_utf8_lossy(&client.stderr)
    );
    let mut completed = String::new();
    server_output.read_to_string(&mut completed).unwrap();
    assert!(server.wait().unwrap().success());
    let client = String::from_utf8(client.stdout).unwrap();
    assert_eq!(field(&completed, "receipt="), field(&client, "receipt="));
    client
}

fn field<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    text.split_whitespace()
        .find_map(|field| field.strip_prefix(prefix))
}
