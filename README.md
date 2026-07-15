# C9 World

C9 World lets two devices form one persistent, capability-limited computer.
They share encrypted Things, CPU/GPU work, portable Actors, and signed causal
history without exposing either device's operating-system shell.

This is the runnable entry point for the C9 repositories.

## Install

The installer fetches the two sibling libraries when missing, builds a release
binary, and installs it as `c9-world`.

Windows PowerShell:

```powershell
git clone https://github.com/Skills03/c9-world-session.git
cd c9-world-session
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

Linux/macOS/Git Bash:

```sh
git clone https://github.com/Skills03/c9-world-session.git
cd c9-world-session
sh ./install.sh
```

Linux GPU execution also requires a working OpenCL ICD and vendor driver. CPU,
storage, and portable Actors do not require a GPU.

## Two-device journey

On the owner device:

```sh
c9-world start ./alice 0.0.0.0:9049 "Build together"
```

It prints a one-use pairing code that expires after five minutes. On the second
device, substitute the owner's reachable address and that code:

```sh
c9-world shell ./bob OWNER_IP:9049 PAIRING_CODE
```

The persistent prompt supports the whole everyday surface:

```text
c9> ls
c9> put ./notes.txt
c9> ls things
c9> cat notes.txt
c9> cpu
c9> gpu
c9> status
c9> why
c9> exit
```

`exit` detaches only. The peer root deliberately retains identity, encrypted
World state, and locally cached Things. It is not a borrowed-device wipe.

To continue after the owner process or device disappears, an admitted peer can
serve its signed replica:

```sh
c9-world resume ./bob 0.0.0.0:9050
c9-world shell ./alice BOB_IP:9050
```

## Run arbitrary portable code

Create the smallest signed Actor image and execute it on a peer:

```sh
c9-world actor-new ./bob ./echo.c9r
c9-world actor ./bob OWNER_IP:9049 ./echo.c9r main "hello"
```

The peer verifies the content-addressed image and runs it with explicit fuel,
memory, output, and Handle budgets. It receives no ambient filesystem, network,
clock, randomness, secret, device, or host access. Storage and compute commands
use the same universal spawn path with narrowly derived Handles.

## Commands

```text
start ROOT ADDRESS OBJECTIVE       create and serve a World
connect ROOT ADDRESS CODE          admit one persistent device
shell ROOT ADDRESS [CODE]          open the persistent prompt
resume ROOT ADDRESS [--pair]       serve an admitted replica
put ROOT ADDRESS FILE              encrypt and store one named Thing
fetch ROOT ADDRESS NAME_OR_ID      cache a verified encrypted Thing
read ROOT NAME_OR_ID OUTPUT        decrypt a locally cached Thing
run ROOT ADDRESS CPU|GPU|ALL ...   run bounded remote compute
actor-new ROOT OUTPUT              create a signed echo Actor
actor ROOT ADDRESS IMAGE ...       run a portable Actor remotely
status ROOT                        show human state and local availability
why ROOT                           explain the latest consequence
status ROOT --ids                  show forensic identifiers
```

## What is real

- persistent self-certifying device identities and explicit owner pairing;
- authenticated encrypted C9P calls over TCP;
- signed causal World history replicated during connection;
- encrypted content-addressed storage with provider-independent IDs;
- real multicore CPU and OpenCL GPU execution;
- general deterministic C9-Min Actors with typed attached Handles;
- Receipt-before-success for admission, storage, compute, and Actor execution;
- encrypted exact-Call replay journals copied to the successful caller;
- manual failover to an admitted replica;
- exact conflict rejection instead of hidden last-writer-wins behavior.

## Honest boundary

- Addresses are manual; there is no discovery, relay, NAT traversal, or online
  presence service.
- Serving is a serial single-writer process. Failover is manual, and concurrent
  divergent writers are rejected.
- If the sole writer commits, its reply is lost, and that device is then
  destroyed before any replica receives the successor, neither the new state
  nor replay bytes can be recovered. Quorum replication is not implemented.
- Pairing is one-use and five-minute bounded. Adding another device currently
  requires stopping the owner and running `resume ROOT ADDRESS --pair`.
- First pairing must use a trusted path or network: the bearer code is not yet
  cryptographically bound to an expected owner principal (no PAKE/QR binding).
- Membership is add-only in this version. There is no revoke, key rotation,
  `leave`, or wipe command; an admitted device retains its World key.
- "Places" means admitted members, not currently online machines. `status`
  reports Thing availability on the local device only.
- Storage accepts immutable payloads up to 4 MiB. There is no chunk manifest,
  background repair, pin policy, or automatic replica target.
- The persistent shell is a C9 namespace, not ambient SSH. Commands outside its
  typed surface are intentionally unavailable.
- Portable Actors are deterministic CPU programs. The GPU path is one bounded
  OpenCL workload, not arbitrary kernels, model training, or confidential
  compute.
- Host isolation is inherited from the current process runtime; this is not a
  bare-metal security boundary against a malicious host.
- On Unix, peer roots are mode `0700` and identity/key/state files are `0600`.
  Windows relies on the user-profile directory ACL; use a private profile root.
- The separate experience repository is a reference/prototype surface, not a
  live controller for this daemon.

## Repository map

- `c9-min`: Actor, Handle, Record, `call`, authority, store, runtime, and CLI.
- `c9-world-elegant`: pure World state and transition model.
- `c9-world-session`: this runnable multi-device composition.
- `c9-min-experience`: honest UX/DX reference and conformance surface.

## Verify

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets -- --test-threads=1
cargo run --release -- demo
```

The production composition is held below 6,800 nonblank Rust lines and adds no
second identity, authority, store, runtime, or scheduler.
