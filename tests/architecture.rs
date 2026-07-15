use std::{fs, path::PathBuf};

#[test]
fn the_walkup_layer_stays_within_its_explicit_size_budget() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut production = 0_usize;
    for entry in fs::read_dir(root.join("src")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|extension| extension == "rs") {
            production += fs::read_to_string(path)
                .unwrap()
                .lines()
                .take_while(|line| line.trim() != "#[cfg(test)]")
                .filter(|line| !line.trim().is_empty())
                .count();
        }
    }
    assert!(
        production <= 10_000,
        "temporary-computer composition grew to {production} nonblank lines"
    );

    let manifest = fs::read_to_string(root.join("Cargo.toml")).unwrap();
    assert!(manifest.contains("c9-min = { path = \"../c9-min\" }"));
    assert!(manifest.contains("c9-world-elegant = { path = \"../c9-world-elegant\" }"));
    for duplicate in ["tokio", "serde", "quinn", "ring", "ed25519", "chacha20"] {
        assert!(
            !manifest.lines().any(|line| line.starts_with(duplicate)),
            "the walkup layer duplicated substrate dependency {duplicate}"
        );
    }
}
