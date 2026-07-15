# C9 live demo

Two terminals, one World. Build the release binary first:

```bash
cd /c/Users/Rishabh/Downloads/c9-world-session
cargo build --release
mkdir -p ./hackathon/live
printf "private sovereign data\n" > ./hackathon/live/private.txt
```

## 1. Create and pair

Terminal A:

```bash
./target/release/c9-world-session.exe start ./hackathon/live/alice 127.0.0.1:9049 "Sovereign project"
```

Point to `PAIR`. It is explicit, one-use, and expires in five minutes.

Terminal B, replacing the placeholder with the printed code:

```bash
./target/release/c9-world-session.exe connect ./hackathon/live/bob 127.0.0.1:9049 PAIRING_CODE
./target/release/c9-world-session.exe shell ./hackathon/live/bob 127.0.0.1:9049
```

Say: "Two persistent identities now share one signed causal World. No account
or ambient host shell was shared."

## 2. Share storage and compute

Inside the `c9>` prompt:

```text
put ./hackathon/live/private.txt
ls things
cat private.txt
cpu
gpu
status
why
exit
```

Point to the real CPU/GPU device, result digest, Receipt, and advancing state.

Say: "Bob borrowed exact storage and compute actions. Every consequence was
receipted; Bob never received Alice's operating-system shell."

## 3. Remove the apparent coordinator

Press `Ctrl+C` in Terminal A. Then resume Bob's replica there:

```bash
./target/release/c9-world-session.exe resume ./hackathon/live/bob 127.0.0.1:9050
```

Terminal B:

```bash
./target/release/c9-world-session.exe run ./hackathon/live/alice 127.0.0.1:9050 cpu 8192 8 7
./target/release/c9-world-session.exe read ./hackathon/live/bob private.txt ./hackathon/live/restored.txt
sha256sum ./hackathon/live/private.txt ./hackathon/live/restored.txt
```

Close with: "The original server disappeared. Identity, encrypted data,
authority, computation, and causal history continued from another admitted
device. That is the working decentralized-computer spine, not decentralized
SSH and not a cloud account."

## Honest claim

This proves explicit pairing, authenticated peers, encrypted immutable storage,
bounded CPU/OpenCL GPU execution, signed Receipts, and manual
failover. It does not claim discovery, NAT traversal, hostile-host isolation,
automatic scheduling, arbitrary GPU kernels, or production revocation.
