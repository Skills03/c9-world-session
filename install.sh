#!/usr/bin/env sh
set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
parent=$(dirname -- "$repo")

if [ ! -d "$parent/c9-min" ]; then
    git clone https://github.com/Skills03/c9-min.git "$parent/c9-min"
fi
if [ ! -d "$parent/c9-world-elegant" ]; then
    git clone https://github.com/Skills03/c9-world-elegant.git "$parent/c9-world-elegant"
fi

cargo build --release --manifest-path "$repo/Cargo.toml"
cargo build --release --manifest-path "$parent/c9-min/Cargo.toml"
mkdir -p "$HOME/.cargo/bin"
source="$repo/target/release/c9-world-session"
c9_source="$parent/c9-min/target/release/c9"
suffix=""
if [ -f "$source.exe" ]; then
    source="$source.exe"
    c9_source="$c9_source.exe"
    suffix=".exe"
fi
cp "$c9_source" "$HOME/.cargo/bin/c9$suffix"
cp "$source" "$HOME/.cargo/bin/c9-world$suffix"
chmod +x "$HOME/.cargo/bin/c9$suffix" "$HOME/.cargo/bin/c9-world$suffix"
printf 'Installed %s and its c9-world backend\n' "$HOME/.cargo/bin/c9$suffix"
printf 'Run: c9 help\n'
