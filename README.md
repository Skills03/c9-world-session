# C9 World Session

The minimal executable spine of a temporary sovereign computer, composed from
the existing C9-Min and C9 World foundations.

One World is a signed causal `WorldRun` chain. Every device keeps a persistent
self-certifying identity, the shared World key sealed to that identity, and an
append-only encrypted history. The network carries typed Calls through C9-Min's
authenticated encrypted C9P `TcpLink`; raw TCP supplies only ordered bytes.
There is no authoritative coordinator database.

What works:

- owner-signed admission and persistent device identities;
- canonical encrypted World history on every participating device;
- encrypted content-addressed storage copied byte-for-byte between Places;
- recipient-bound, one-call storage Handles scoped to one operation and ContentID;
- exact-extension reconciliation with explicit conflict rejection;
- manual single-writer failover to any admitted replica;
- bounded recipient-specific CPU, GPU and portable-Actor Handles;
- real multicore CPU and OpenCL GPU execution;
- signed content-addressed Dis2 Actor execution with no ambient authority;
- Receipt-before-success, with every completed task appended to World history;
- the existing controlled journey for branch approval, provider migration,
  interaction movement and managed-root cleanup.

## Durable two-device journey

```powershell
# Device A: create and serve one World.
cargo run --release -- start .\alice 127.0.0.1:9049 "Build together"

# Device B: persistently join it.
cargo run --release -- connect .\bob 127.0.0.1:9049
cargo run --release -- status .\bob

# Kill Device A's daemon. Device B resumes the same signed World.
cargo run --release -- resume .\bob 127.0.0.1:9050

# Device A reconnects and uses B's real compute.
cargo run --release -- run .\alice 127.0.0.1:9050 cpu 262144 256 1
cargo run --release -- run .\alice 127.0.0.1:9050 gpu 262144 256 1
cargo run --release -- run .\alice 127.0.0.1:9050 all 262144 256 1
```

Share private storage through the same World connection:

```powershell
# Bob encrypts once, retains a local copy, and stores the exact ciphertext on Alice.
cargo run --release -- put .\bob 127.0.0.1:9049 .\private.bin

# Another admitted Place fetches by encrypted ContentID and retains a verified copy.
cargo run --release -- fetch .\carol 127.0.0.1:9049 content:...

# Reading is local; it still works after the source Place and its storage disappear.
cargo run --release -- read .\carol content:... .\restored.bin
```

Private bytes are sealed under the World key before addressing. The provider sees
only immutable ciphertext. Every remote write and disclosure commits a signed
Receipt before success; duplicate ciphertext is deduplicated, and corrupt or
foreign-World ciphertext is rejected before history acceptance or caching.

`run` first reconciles signed history. It then receives a five-minute,
recipient-bound, non-transferable Handle permitting exactly one `submit` Call.
`cpu` uses every server-visible logical core. `gpu` runs a real OpenCL kernel on
the selected discrete GPU. `all` splits one ordered job across both. The result
and exact Call fingerprint are signed in a Receipt and committed into encrypted
World history before success is returned.

An ordinary C9 build artifact can execute on the peer:

```powershell
# In a c9-min project:
c9 build

# Run its pure `main` entrypoint on Device B.
cargo run --release -- actor .\alice 127.0.0.1:9050 `
    C:\project\.c9\build\image.c9r main "hello"
```

The peer verifies the signed image Record and runs it in the real C9 portable
runtime with fixed fuel, memory and output budgets. The image receives zero
ambient Handles. Images declaring imports fail closed until those exact Handles
are explicitly attached.

The older ephemeral commands remain useful for tests:

```powershell
cargo run --release -- serve 127.0.0.1:9049 "Ephemeral World"
cargo run --release -- join 127.0.0.1:9049
cargo run --release -- cpu 127.0.0.1:9049 262144 256 1
```

## Verification

```powershell
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets -- --test-threads=1
cargo run --release -- demo
```

The process tests prove that two shells share one signed state, real CPU and GPU
produce the same result, a content-addressed Actor runs on its peer, and an
admitted replica continues after the original daemon is killed. The original
device then reopens at the newer state. Durable-log tests discard an incomplete
crash tail and reject authenticated-ciphertext tampering.

The same release binary has also been exercised bidirectionally between Windows
and Ubuntu/WSL: Linux joined a Windows World and used Windows CPU; after the
Windows daemon was killed, Linux resumed the replica and Windows used Linux CPU
while converging to the newer signed state.

## Exact boundary

This is the minimal decentralized-computer spine, not a finished walk-up product.

- Addresses are supplied manually. There is no LAN discovery, relay selection,
  NAT traversal or owner-approval GUI.
- First contact currently auto-admits an authenticated peer when the owner is
  serving. Bind only to a trusted network until an explicit owner approval
  ceremony is added; transport authentication alone is not user approval.
- State synchronizes when peers connect. There is no background gossip or
  automatic leader election. Concurrent writers fail as an explicit conflict;
  the implemented mode is manual single-writer failover.
- The owner alone changes membership and lifecycle. Admitted devices may commit
  ordinary operational state and Receipts.
- `identity.seed` relies on the host directory's protection. Production devices
  must bind it to an OS key store, TPM or equivalent non-exporting Secret Handle.
- Portable Actors are general deterministic CPU programs, but this surface
  currently attaches no data, network, Secret or device Handles. Consequently
  they cannot perform external effects.
- The OpenCL path is one bounded deterministic kernel, not an arbitrary shader,
  model-training, confidential-compute or multi-worker GPU scheduler.
- View replacement remains durable World metadata, not a host-mounted graphical
  application. Display and input offers are still reference commitments.
- Compatible devices erase managed borrowed roots after trusted stop/close
  evidence. Hostile hardware can retain plaintext; software cannot prove
  physical erasure or arbitrary computation.
- Provider migration is verified graceful migration, not resurrection after the
  only replica and its keys are destroyed.
- Storage transfer currently accepts one immutable payload up to 4 MiB. Large
  files and model artifacts require bounded chunks plus a signed manifest; pin
  policies and background repair remain the next storage layer.
- Storage authority is World-wide: any admitted Place that knows a ContentID
  may request its one-call Handle. Per-Thing keys and ACLs are not implemented.

These are integrations above Actor, Handle, Record and `call`; none requires a
new foundational primitive. The handwritten production layer has a
5,400-nonblank-line hard gate and deliberately adds no second identity system,
general store, runtime, scheduler or authority model.
