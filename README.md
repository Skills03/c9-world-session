# C9 World

C9 lets explicitly contributed devices form one persistent,
capability-limited computer. They share encrypted Things, CPU/GPU work,
portable Actors, and signed causal history without exposing either device's
operating-system shell.

This is the runnable entry point for the C9 repositories.

## Install

The installer fetches the two sibling libraries when missing, builds both
binaries, and installs C9-Min as `c9` with `c9-world` as its World backend.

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
c9 host 0.0.0.0:9049 "Build together"
```

It prints a self-contained invite bound to this host's identity and a one-use
pairing code that expires after five minutes. On the second device:

```sh
c9 join c9://OWNER_IP:9049/HOST_PRINCIPAL/PAIRING_CODE
```

`join` remembers the peer and opens the persistent capability shell:

```text
c9> ls
c9> cp ./notes.txt things/
c9> ls things
c9> cat notes.txt
c9> cpu
c9> gpu
c9> status
c9> why
c9> exit
```

Later, `c9 shell`, `c9 run`, and storage commands need no root or address.
`exit` detaches the shell only. `c9 leave` forgets the endpoint, but deliberately
retains identity, encrypted World state, locally cached Things, and already
admitted authority. It does not falsely claim revocation or secure erasure.

To continue after the owner process or device disappears, an admitted peer can
serve its signed replica:

```sh
C9_ADVERTISE=BOB_IP:9050 c9 host 0.0.0.0:9050
c9-world shell ~/.c9 BOB_IP:9050
```

The second form serves an admitted member without opening an owner pairing
window. Automatic election and failover are not claimed.

## Run arbitrary portable code

Create the smallest signed Actor image and execute it on a peer:

```sh
c9 world new ./echo.c9r
c9 run ./echo.c9r "hello"
```

The peer verifies the content-addressed image and runs it with explicit fuel,
memory, output, and Handle budgets. It receives no ambient filesystem, network,
clock, randomness, secret, device, or host access. Storage and compute commands
use the same universal spawn path with narrowly derived Handles.

## Commands

```text
host [ADDRESS] [OBJECTIVE]         create or serve this computer
join INVITE [--no-shell]           admit this device and remember the peer
shell                              reconnect and open the capability shell
run --cpu|--gpu|--all [...]        run bounded remote compute
world new OUTPUT                   create a signed portable Actor image
run IMAGE [ARGUMENT]               run that Actor on the remembered peer
publish PORT [--for 10m]           bounded foreground LAN TCP proxy
put FILE                           encrypt and store one named Thing
fetch NAME_OR_ID                   cache a verified encrypted Thing
read NAME_OR_ID OUTPUT             decrypt a locally cached Thing
status | online                    show truthful local state and availability
why | access | history             inspect consequence and authority
leave                              forget the peer without faking revocation
```

Use `--root PATH` before the command or set `C9_HOME` for isolated profiles.
The old explicit-root commands remain available as compatibility forms.

## What is real

- persistent self-certifying device identities and explicit owner pairing;
- `c9://` invites cryptographically pinned to the expected host principal;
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

- LAN addresses are inferred when possible and can be set with `C9_ADVERTISE`;
  there is no discovery, relay, NAT traversal, or online presence service.
- Serving is a serial single-writer process. Failover is manual, and concurrent
  divergent writers are rejected.
- If the sole writer commits, its reply is lost, and that device is then
  destroyed before any replica receives the successor, neither the new state
  nor replay bytes can be recovered. Quorum replication is not implemented.
- Pairing is one-use and five-minute bounded. Adding another device currently
  requires stopping the owner and running `resume ROOT ADDRESS --pair`.
- An invite binds the expected owner principal, but remains a five-minute bearer
  capability; transport it through a trusted path. There is no PAKE.
- Membership is add-only in this version. There is no revoke, key rotation,
  or wipe command; `leave` only detaches and an admitted device retains its key.
- "Places" means admitted members, not currently online machines. `status`
  reports Thing availability on the local device only.
- Storage accepts immutable payloads up to 4 MiB. There is no chunk manifest,
  background repair, pin policy, or automatic replica target.
- The persistent shell is a C9 namespace, not ambient SSH. Commands outside its
  typed surface are intentionally unavailable.
- `publish` is an unauthenticated, foreground LAN proxy with bounded lifetime.
  It is not a global URL and provides no TLS, relay, or NAT traversal.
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

The production composition is held below 7,200 nonblank Rust lines and adds no
second identity, authority, store, runtime, or scheduler.
