# C9 World Session

C9 lets explicitly contributed devices form one persistent, provider-independent computer. Peers authenticate, share a signed causal World, exchange encrypted Things, run bounded computation, and keep receipts for consequential operations.

There are two execution modes with different trust boundaries:

- Portable C9 Actors receive only explicit Handles and budgets.
- The compatibility shell runs ordinary OS commands with the contributed host account's authority. Use it only with people and code you trust.

## Install

Windows PowerShell:

```powershell
git clone https://github.com/Skills03/c9-world-session.git
cd c9-world-session
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

Linux, macOS, or Git Bash:

```sh
git clone https://github.com/Skills03/c9-world-session.git
cd c9-world-session
sh ./install.sh
```

Open a new shell, then verify:

```sh
c9 --help
```

The installer builds this repository as `c9-world` and installs the C9-Min experience CLI as `c9`. GPU execution additionally requires a working OpenCL driver.

## Join a host

On the device contributing the workspace and compute:

```sh
c9 host 0.0.0.0:9049 "Build together"
```

Keep that process running. It advertises a signed, short-lived presence on the LAN and prints its host ID.

On another device on the same LAN:

```sh
c9 online
c9 join 82ef5068d468 --no-shell
```

The 12-character value is the host ID shown by `c9 online`. Joining waits up to two minutes for the owner. The host terminal prints an approval command such as:

```sh
c9 host approve bd8af7274443
```

After approval, the member can enter the host's compatibility shell:

```sh
c9 shell
```

Omit `--no-shell` to enter it immediately after joining. A complete one-use `c9://` invite is also accepted for direct trusted pairing; host-ID joining is the approval-first human flow.

LAN discovery can be blocked by OS or network firewalls. `C9_ADVERTISE` can select an advertised address when automatic selection is wrong. Names and host IDs grant no authority by themselves.

## Persistent workspace

The compatibility shell starts in the host profile's `workspace` directory. Ordinary commands work there, and a standalone `cd` persists for that shell session:

```sh
c9 shell
c9:~$ pwd
c9:~$ mkdir project
c9:~$ cd project
c9:project$ echo hello > note.txt
c9:project$ exit
```

Files remain on the host after the member disconnects and are available after reconnecting. This is not a migrated PTY or process: a new shell starts a new command session.

To copy local files or a directory tree into the remote workspace:

```sh
c9 transfer ./project
c9 transfer ./project incoming/project
```

Transfer accepts regular files and directories only. Destinations must be relative workspace paths. Symlinks, absolute paths, and `..` are rejected. One transfer is limited to 900 entries, 4 MiB per file, and 64 MiB total.

Compatibility workspace files are ordinary files on the host, not encrypted content-addressed Things. The C9P connection is encrypted in transit, and accepted transfers and commands produce receipts, but arbitrary shell effects may be irreversible.

## Compute and Actors

Run the host's bounded built-in compute workload:

```sh
c9 run --cpu 32768 32 7
c9 run --gpu 65536 64 7
c9 run --all 32768 32 7
```

CPU and OpenCL GPU execution return content digests and receipts. These commands demonstrate contributed compute; they are not arbitrary GPU kernels, distributed training, or confidential computation.

Portable Actors use the C9-Min runtime instead of the compatibility shell:

```sh
c9 world new ./echo.c9r
c9 run ./echo.c9r "hello"
```

Actors run deterministically with explicit Handles and budgets. They do not inherit the host account authority used by compatibility commands.

## Encrypted Things

Store, list, fetch, and read immutable encrypted content through the remembered peer:

```sh
c9 put ./report.txt
c9 status
c9 fetch report.txt
c9 read report.txt ./restored-report.txt
```

Thing payloads are encrypted before content addressing. A single Thing is currently limited to 4 MiB.

## Pools

A pool is a convenient view of the already-authenticated World, not a second membership system or a scheduler.

```sh
c9 join pool 82ef5068d468 builders
c9 pool
c9 pool compute cpu 32768 32 7
c9 pool compute gpu 65536 64 7
c9 pool storage put ./model.bin
```

`pool compute` deterministically fans the built-in workload out to every currently online, non-draining pool host that offers the requested backend. It does not split one arbitrary job or load-balance it.

`pool storage put` seals one file and commits the same encrypted Thing to every currently online, non-draining pool host. It is explicit replication at command time, not a shared filesystem, quorum protocol, background repair service, or durability guarantee. The current per-file limit is 4 MiB.

The pool name is local convenience state. Membership, identity, authority, history, and receipts remain those of the underlying World.

## Publish a local server

If a service listens on the host's loopback port:

```sh
python -m http.server 8000
c9 publish 8000 --for 30m
```

Without a relay, C9 creates a foreground LAN TCP proxy and prints its LAN address. Publication stops when the command exits or its lifetime expires.

For optional global TCP reachability, run a relay on a publicly reachable machine:

```sh
c9 relay 0.0.0.0:9050
```

Then publish through it:

```sh
c9 publish 8000 --for 30m --relay relay.example.com:9050
```

The relay host and its allocated public port must be reachable through its firewall. The relay is optional and self-hostable; it forwards raw TCP and does not add TLS or application authentication. Expose only a service that provides its own security.

## Planned shutdown and leaving

The host owner can announce a drain and stop after the default five-minute warning:

```sh
c9 host down
```

Or choose the timing:

```sh
c9 host down --in 15m
c9 host down --now
```

Draining hosts stop receiving new pool compute and storage operations. This is planned local-process shutdown, not live migration: C9 cannot promise warning or recovery after a crash, power loss, or network failure.

A member detaches locally with:

```sh
c9 leave
```

`leave` forgets the remembered endpoint. It does not revoke grants, rotate keys, erase cached data, delete the persistent workspace, or recall information already disclosed. The owner may need to approve compatibility access again after a host restart.

## Inspect and explain

```sh
c9 status
c9 why
c9 access
c9 history
```

These expose local World state, authority, causal history, and receipts. Use `c9 online` separately for live LAN presence.

## Security and honest boundaries

- C9P calls are mutually authenticated and encrypted; World changes are signed and causal.
- Host-ID joining requires an explicit owner approval. Approval grants compatibility access for the current host run.
- Portable Actors are Handle-confined. Compatibility shell commands are not: they execute as the host OS account and may access resources outside the workspace.
- Compatibility commands are bounded to a five-minute execution, 16 KiB command, and 1 MiB combined output. They are command sessions, not a full interactive PTY.
- The current host serves changes serially. Concurrent divergent writers are rejected; failover and endpoint changes are manual.
- Discovery is signed LAN presence, not global peer discovery or a mandatory registry.
- Pool storage has no automatic repair, quorum, placement policy, or provider-loss recovery.
- The optional relay is availability plumbing, not a trusted coordinator and not a secure public application gateway.
- C9 does not erase data from a machine after ordinary compatibility use. Residue-free borrowed-device sessions require stronger OS isolation and secure cleanup than this prototype provides.

## Repository map

```text
src/main.rs       CLI and user journey
src/shell.rs      network orchestration, Things, Actors, and receipts
src/compat.rs     compatibility shell and persistent workspace
src/pool.rs       derived pool compute and storage
src/session.rs    signed causal World state
src/durable.rs    durable authenticated sessions and replay
src/spawn.rs      portable Actor spawning
src/compute.rs    bounded CPU and OpenCL GPU workload
src/presence.rs   signed LAN presence
src/relay.rs      optional reverse TCP relay
src/lifecycle.rs  draining and planned shutdown
```

## Verify

```sh
cargo fmt --check
cargo test
cargo clippy --all-targets --all-features -- -D warnings
```

For the original low-level command forms and a deterministic local demonstration:

```sh
c9-world --help
cargo run --release -- demo ./demo-state
```
