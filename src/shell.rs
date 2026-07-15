//! One durable World shared through C9-Min's authenticated encrypted C9P link.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream, UdpSocket},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use c9_min::{
    canonical::{self, Value},
    contract::Consistency,
    grant::Grant,
    id::{Id, IdKind, domain_hash},
    identity::PairingOffer,
    mesh::{MeshNode, SocketError, TcpLink},
    protocol::{
        Call, CommitState, Distribution, Freshness, Message, PartitionState, RemoteRef,
        ResultMessage, ResultOutcome,
    },
    provider::PutStatus,
    record::{Identity, RecordBody, SignedRecord},
    runtime::{Budget, ImportSpec, Instruction, PortableImage},
    store::CallId,
};
use c9_world_elegant::{EventDraft, Operation, World, WorldService};
use rand::{RngCore, rngs::OsRng};

use crate::{
    Admission, Error, Lifecycle, Result, WorldRun,
    compat::CompatWorkspace,
    compute,
    durable::{PeerStore, ReplayState, WorldHistory},
    lifecycle::{HostControl, approve as approve_host, request_down, unix_seconds},
    pairing::{PAIRING_TTL_SECONDS, PairingWindow},
    pool::{Pool, PoolBackend, PoolPeer, save_name},
    presence::{Advertiser, Presence, discover, resolve},
    relay as reverse_relay,
    spawn::{
        SpawnCapability, SpawnHost, SpawnResult, SpawnSpec, capability_contract, image_contract_id,
    },
};

const CHANNEL: u64 = 9;
const LEASE_SECONDS: u64 = 300;
const MAX_PAIRING_FRAME: usize = 4 * 1024;
const MAX_RECEIPT_SUMMARY_BYTES: usize = 4 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const SERVER_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const RESULT_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// Create or resume this device's contribution to the World. Owners open one
/// short-lived invite; admitted members simply serve their signed replica.
pub fn host_at(root: impl AsRef<Path>, address: &str, objective: &str) -> Result<()> {
    let store = PeerStore::open(root.as_ref())?;
    let pairing = !store.initialized() || store.identity().id() == store.history()?.current().owner;
    drop(store);
    serve_at_with_pairing(root, address, Some(objective), false, pairing)
}

/// Serve a durable peer, optionally opening one owner-authorized pairing window.
pub fn serve_at_with_pairing(
    root: impl AsRef<Path>,
    address: &str,
    objective: Option<&str>,
    once: bool,
    allow_pairing: bool,
) -> Result<()> {
    let root = root.as_ref().to_path_buf();
    let mut store = PeerStore::open(&root)?;
    if !store.initialized() {
        let objective = objective.ok_or(Error::Invalid(
            "a new peer requires an objective; use start, not resume",
        ))?;
        let run = initial_world(store.identity(), objective)?;
        let mut world_key = [0_u8; 32];
        OsRng.fill_bytes(&mut world_key);
        store.initialize(world_key, WorldHistory::new(run)?)?;
    }
    let mut host = SpawnHost::open(&root, store.mesh_identity()?)?;
    let (mut pairing, pairing_code) = if allow_pairing {
        if store.identity().id() != store.history()?.current().owner {
            return Err(Error::Invalid("only the World owner may open pairing"));
        }
        let (window, code) = PairingWindow::open();
        (Some(window), Some(code))
    } else {
        (None, None)
    };
    let listener = TcpListener::bind(address)?;
    listener.set_nonblocking(true)?;
    let local = listener.local_addr()?;
    let local_endpoint = if local.ip().is_unspecified() {
        format!("127.0.0.1:{}", local.port())
    } else {
        local.to_string()
    };
    store.remember_endpoint(&local_endpoint)?;
    let advertised = advertised_address(local);
    let invitation = pairing_code
        .as_deref()
        .map(|code| invite(advertised.clone(), store.identity().id(), code));
    println!(
        "READY address={} host_id={} peer={} session={} state={} epoch={}",
        listener.local_addr()?,
        short_id(store.identity().id()),
        store.identity().id(),
        store.history()?.current().session,
        state_id(store.history()?.current())?,
        store.history()?.current().epoch,
    );
    if let (Some(code), Some(invitation)) = (pairing_code, invitation.as_deref()) {
        println!(
            "PAIR code={code} invite={invitation} one_time=true expires_in={PAIRING_TTL_SECONDS}s"
        );
        eprintln!("JOIN c9 join {invitation}");
    }
    let control = HostControl::start(&root)?;
    let drain = control.deadline();
    let presence = Presence::new(
        store.identity().id(),
        store.history()?.current().session,
        advertised,
        store.history()?.current().objective.clone(),
        compute::cpu_threads(),
        compute::gpu_available(),
        None,
    )?;
    let advertiser = Advertiser::start(store.mesh_identity()?, presence)?;
    let mut announced_drain = 0;
    loop {
        let draining_at = drain.load(Ordering::Acquire);
        let now = unix_seconds()?;
        if draining_at != 0 && now >= draining_at {
            println!("HOST DOWN planned_disconnect={draining_at}");
            break;
        }
        if draining_at != announced_drain {
            advertiser.update_draining((draining_at != 0).then_some(draining_at))?;
            announced_drain = draining_at;
            if draining_at != 0 {
                println!(
                    "WARNING host disconnect scheduled at={draining_at} remaining={}s",
                    draining_at.saturating_sub(now)
                );
            }
        }
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false)?;
                match serve_peer(
                    &mut store,
                    &mut host,
                    &mut pairing,
                    &control,
                    &drain,
                    stream,
                ) {
                    Ok(()) if once => break,
                    Ok(()) => {}
                    Err(error) if !once => eprintln!("REJECTED {error}"),
                    Err(error) => return Err(error),
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(50));
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

pub fn join_at_with_code(
    root: impl AsRef<Path>,
    address: &str,
    pairing_code: Option<&str>,
) -> Result<()> {
    join_at(root, address, pairing_code, None)
}

/// Join through a self-contained, one-use invite bound to the expected host.
/// Returns the remembered endpoint for later `c9 shell`, `run`, and storage calls.
pub fn join_at_with_invite(root: impl AsRef<Path>, invitation: &str) -> Result<String> {
    let (address, expected, code) = parse_invite(invitation)?;
    join_at(root, &address, Some(&code), Some(&expected))?;
    Ok(address)
}

/// Join by a complete invite or by an unambiguous signed LAN host ID.
pub fn join_at_with_selector(root: impl AsRef<Path>, selector: &str) -> Result<String> {
    if selector.starts_with("c9://") {
        return join_at_with_invite(root, selector);
    }
    let presence = resolve(selector)?;
    let expected = presence.principal.to_string();
    println!(
        "WAITING host={} address={} for owner approval (up to 2 minutes)",
        short_id(presence.principal),
        presence.endpoint,
    );
    let deadline = SystemTime::now() + Duration::from_secs(120);
    loop {
        match join_at(&root, &presence.endpoint, None, Some(&expected)) {
            Ok(()) => return Ok(presence.endpoint),
            Err(error)
                if error.to_string().contains("approval pending")
                    && SystemTime::now() < deadline =>
            {
                thread::sleep(Duration::from_secs(1));
            }
            Err(error) => return Err(error),
        }
    }
}

pub fn host_down_at(root: impl AsRef<Path>, seconds: u64) -> Result<()> {
    let at = request_down(root, seconds)?;
    if seconds == 0 {
        println!("HOST shutdown requested now");
    } else {
        println!("WARNING host disconnects in {seconds}s at={at}");
    }
    Ok(())
}

pub fn host_approve_at(root: impl AsRef<Path>, device_id: &str) -> Result<()> {
    let principal = approve_host(root, device_id)?;
    println!("APPROVED device={principal} scope=compatibility-shell lifetime=this-host-run");
    Ok(())
}

fn join_at(
    root: impl AsRef<Path>,
    address: &str,
    pairing_code: Option<&str>,
    expected_peer: Option<&str>,
) -> Result<()> {
    let mut store = PeerStore::open(root)?;
    let (mut mesh, mut socket, server) = connect(&store, address)?;
    if expected_peer.is_some_and(|expected| server.to_string() != expected) {
        return Err(Error::Invalid("invite host identity does not match"));
    }
    synchronize(&mut store, &mut mesh, &mut socket, server, pairing_code)?;
    store.remember_endpoint(address)?;
    let run = store.history()?.current();
    println!(
        "JOINED peer={} via={} session={} state={} epoch={}",
        store.identity().id(),
        server,
        run.session,
        state_id(run)?,
        run.epoch,
    );
    Ok(())
}

pub fn endpoint_at(root: impl AsRef<Path>) -> Result<String> {
    PeerStore::open(root)?
        .endpoint()
        .map_err(|_| Error::Invalid("no remembered peer; use `c9 join INVITE` or start `c9 host`"))
}

/// Detach this profile without pretending to revoke its admitted authority.
pub fn leave_at(root: impl AsRef<Path>) -> Result<()> {
    let store = PeerStore::open(root)?;
    store.history()?;
    store.forget_endpoint()?;
    println!("Left this connection. Identity and admitted authority remain on this device.");
    println!("Revocation and key rotation are not implemented; no false wipe was reported.");
    Ok(())
}

fn invite(address: String, peer: Id, code: &str) -> String {
    let peer = peer.to_string();
    format!(
        "c9://{address}/{}/{}",
        peer.strip_prefix("principal:").unwrap_or(&peer),
        code
    )
}

fn parse_invite(invitation: &str) -> Result<(String, String, String)> {
    let fields = invitation
        .strip_prefix("c9://")
        .ok_or(Error::Invalid("invite must begin with c9://"))?
        .split('/')
        .collect::<Vec<_>>();
    if fields.len() != 3
        || fields[0].is_empty()
        || fields[1].len() != 64
        || !fields[1].bytes().all(|byte| byte.is_ascii_hexdigit())
        || fields[2].is_empty()
    {
        return Err(Error::Invalid("malformed C9 invite"));
    }
    Ok((
        fields[0].to_owned(),
        format!("principal:{}", fields[1].to_ascii_lowercase()),
        fields[2].to_owned(),
    ))
}

fn advertised_address(bound: SocketAddr) -> String {
    if let Ok(address) = std::env::var("C9_ADVERTISE")
        && !address.is_empty()
    {
        return address;
    }
    if !bound.ip().is_unspecified() {
        return bound.to_string();
    }
    UdpSocket::bind("0.0.0.0:0")
        .and_then(|socket| {
            socket.connect("192.0.2.1:9")?;
            socket.local_addr()
        })
        .map(|address| SocketAddr::new(address.ip(), bound.port()).to_string())
        .unwrap_or_else(|_| format!("127.0.0.1:{}", bound.port()))
}

pub fn status_at(root: impl AsRef<Path>) -> Result<()> {
    let root = root.as_ref();
    let store = PeerStore::open(root)?;
    let run = store.history()?.current();
    let role = if store.identity().id() == run.owner {
        "Owner"
    } else {
        "Member"
    };
    println!("World: {}", run.objective);
    println!(
        "State: {}",
        if run.lifecycle == Lifecycle::Active {
            "Active"
        } else {
            "Left"
        }
    );
    println!("This device: {role}");
    if let Ok(endpoint) = store.endpoint() {
        println!("Peer: {endpoint}");
    }
    let things = things(&store)?;
    let local = things.values().filter(|id| store.has_blob(**id)).count();
    println!(
        "Places: {} admitted (online presence is not tracked)",
        run.replicas.len()
    );
    println!("Things: {}", things.len());
    println!("History: {} consequential actions", run.activity.len());
    println!(
        "Availability: Local; {local}/{} Things stored here",
        things.len()
    );
    let workspace = CompatWorkspace::open(root).map_err(Error::external)?;
    let workspace_files = workspace.files().map_err(Error::external)?;
    let workspace_bytes = workspace_files.iter().map(|file| file.bytes).sum::<u64>();
    println!(
        "Workspace: {} files, {workspace_bytes} bytes, persistent at {}",
        workspace_files.len(),
        workspace.root().display(),
    );
    Ok(())
}

pub fn online_at(root: impl AsRef<Path>) -> Result<()> {
    let root = root.as_ref();
    let mut online = BTreeMap::new();
    if let Ok(discovered) = discover(Duration::from_millis(900)) {
        for presence in discovered {
            online.insert(presence.principal, presence);
        }
    }
    let mut store = PeerStore::open(root)?;
    if store.initialized()
        && let Ok(address) = store.endpoint()
        && let Ok(presence) = remote_presence(&mut store, &address)
    {
        online.insert(presence.principal, presence);
    }
    println!("ONLINE hosts={}", online.len());
    let now = unix_seconds()?;
    for presence in online.values() {
        let state = presence.planned_disconnect.map_or_else(
            || "online".to_owned(),
            |at| format!("draining:{}s", at.saturating_sub(now)),
        );
        println!(
            "- {} address={} cpu={} gpu={} state={} world={:?}",
            short_id(presence.principal),
            presence.endpoint,
            presence.cpu_threads,
            if presence.gpu_available { "yes" } else { "no" },
            state,
            presence.objective,
        );
    }
    Ok(())
}

fn remote_presence(store: &mut PeerStore, address: &str) -> Result<Presence> {
    let (server, value) = remote_read(store, address, "presence", Value::Null)?;
    exact_map(
        &value,
        &[
            "version",
            "principal",
            "session",
            "objective",
            "endpoint",
            "cpu_threads",
            "gpu",
            "disconnect_at",
        ],
    )?;
    if value_field(&value, "version").and_then(Value::as_u64) != Some(1) {
        return Err(Error::Invalid("unsupported remote presence"));
    }
    let principal = Id::from_value(
        value_field(&value, "principal").ok_or(Error::Invalid("presence has no principal"))?,
        Some(IdKind::Principal),
    )
    .map_err(Error::external)?;
    if principal != server {
        return Err(Error::Invalid(
            "remote presence changed its authenticated identity",
        ));
    }
    let session = Id::from_value(
        value_field(&value, "session").ok_or(Error::Invalid("presence has no session"))?,
        Some(IdKind::Object),
    )
    .map_err(Error::external)?;
    let objective = value_field(&value, "objective")
        .and_then(Value::as_text)
        .ok_or(Error::Invalid("presence has no objective"))?;
    let cpu = value_field(&value, "cpu_threads")
        .and_then(Value::as_u64)
        .and_then(|value| usize::try_from(value).ok())
        .ok_or(Error::Invalid("presence has invalid CPU capacity"))?;
    let gpu = match value_field(&value, "gpu") {
        Some(Value::Bool(value)) => *value,
        _ => return Err(Error::Invalid("presence has invalid GPU capacity")),
    };
    let disconnect = match value_field(&value, "disconnect_at") {
        Some(Value::Null) => None,
        Some(value) => Some(
            value
                .as_u64()
                .ok_or(Error::Invalid("presence has invalid disconnect time"))?,
        ),
        None => return Err(Error::Invalid("presence has no disconnect state")),
    };
    Presence::new(principal, session, address, objective, cpu, gpu, disconnect)
}

pub fn pool_name_at(root: impl AsRef<Path>, name: &str) -> Result<()> {
    save_name(root, Some(name))?;
    println!("POOL name={name:?} membership=existing-World");
    Ok(())
}

pub fn pool_at(root: impl AsRef<Path>) -> Result<()> {
    let pool = live_pool(root.as_ref())?;
    println!(
        "POOL name={:?} session={} online={}",
        pool.name().unwrap_or("My devices"),
        pool.session(),
        pool.peers().count(),
    );
    for peer in pool.peers() {
        println!(
            "- {} address={} cpu={} gpu={} state={}",
            short_id(peer.principal()),
            peer.endpoint(),
            if peer.has_cpu() { "yes" } else { "no" },
            if peer.has_gpu() { "yes" } else { "no" },
            if peer.is_draining() {
                "draining"
            } else {
                "online"
            },
        );
    }
    Ok(())
}

pub fn pool_compute_at(
    root: impl AsRef<Path>,
    backend: &str,
    elements: u32,
    rounds: u32,
    seed: u32,
) -> Result<()> {
    let root = root.as_ref();
    let pool = live_pool(root)?;
    let backend_kind = match backend {
        "cpu" => PoolBackend::Cpu,
        "gpu" => PoolBackend::Gpu,
        _ => return Err(Error::Invalid("pool compute backend must be cpu or gpu")),
    };
    let peers = pool.fanout(backend_kind);
    if peers.is_empty() {
        return Err(Error::Invalid(
            "no online non-draining pool host offers that backend",
        ));
    }
    println!("POOL COMPUTE backend={backend} hosts={}", peers.len());
    let total = peers.len();
    for (index, peer) in peers.into_iter().enumerate() {
        println!(
            "HOST {} address={}",
            short_id(peer.principal()),
            peer.endpoint()
        );
        if let Err(error) = compute_at_peer(
            root,
            peer.endpoint(),
            Some(peer.principal()),
            backend,
            elements,
            rounds,
            seed.wrapping_add(index as u32),
        ) {
            return Err(Error::External(format!(
                "pool compute partially completed on {index}/{total} hosts; failed host={}: {error}",
                short_id(peer.principal())
            )));
        }
    }
    Ok(())
}

pub fn pool_storage_at(root: impl AsRef<Path>, input: impl AsRef<Path>) -> Result<()> {
    let root = root.as_ref();
    let pool = live_pool(root)?;
    let peers = pool.storage_peers();
    if peers.is_empty() {
        return Err(Error::Invalid(
            "no online non-draining pool host can store this Thing",
        ));
    }
    let desired = peers.len();
    let (name, plaintext) = input_name_and_bytes(input.as_ref())?;
    let mut store = PeerStore::open(root)?;
    let (id, encoded) = store.seal_blob(&plaintext)?;
    store.put_blob(id, &encoded)?;
    for (index, peer) in peers.into_iter().enumerate() {
        if let Err(error) = put_encoded_at(
            &mut store,
            peer.endpoint(),
            Some(peer.principal()),
            &name,
            id,
            &encoded,
            plaintext.len(),
        ) {
            return Err(Error::External(format!(
                "pool storage committed {index}/{desired} replicas; failed host={}: {error}",
                short_id(peer.principal())
            )));
        }
    }
    println!(
        "POOL STORAGE content={id} replicas={desired} bytes={} status=committed-on-each-online-host",
        plaintext.len()
    );
    Ok(())
}

fn live_pool(root: &Path) -> Result<Pool> {
    let mut store = PeerStore::open(root)?;
    let run = store.history()?.current().clone();
    let mut found = discover(Duration::from_millis(900)).unwrap_or_default();
    if let Ok(address) = store.endpoint()
        && let Ok(remote) = remote_presence(&mut store, &address)
        && !found
            .iter()
            .any(|presence| presence.principal == remote.principal)
    {
        found.push(remote);
    }
    let peers = found
        .into_iter()
        .filter(|presence| {
            presence.session == run.session && run.admission.devices().contains(&presence.principal)
        })
        .map(|presence| {
            PoolPeer::from_verified(
                presence.principal,
                presence.session,
                presence.endpoint,
                presence.cpu_threads != 0,
                presence.gpu_available,
                presence.planned_disconnect.is_some(),
            )
        })
        .collect::<Result<Vec<_>>>()?;
    Pool::open(root, run.session, peers)
}

pub fn access_at(root: impl AsRef<Path>) -> Result<()> {
    let store = PeerStore::open(root)?;
    let run = store.history()?.current();
    println!("Access: {} admitted devices", run.admission.devices().len());
    for device in run.admission.devices() {
        let role = if *device == run.owner {
            "owner"
        } else {
            "member"
        };
        let here = if *device == store.identity().id() {
            " (this device)"
        } else {
            ""
        };
        println!("- {} {role}{here}", short_id(*device));
    }
    println!("Revocation: unavailable; admission is add-only in this version.");
    Ok(())
}

pub fn history_at(root: impl AsRef<Path>) -> Result<()> {
    print_history(&PeerStore::open(root)?)
}

pub fn status_ids_at(root: impl AsRef<Path>) -> Result<()> {
    let store = PeerStore::open(root)?;
    let run = store.history()?.current();
    println!(
        "WORLD peer={} session={} state={} epoch={} owner={} replicas={} receipts={} objective={:?}",
        store.identity().id(),
        run.session,
        state_id(run)?,
        run.epoch,
        run.owner,
        run.replicas.len(),
        run.activity.len(),
        run.objective,
    );
    Ok(())
}

pub fn why_at(root: impl AsRef<Path>) -> Result<()> {
    let store = PeerStore::open(root)?;
    let Some(receipt) = store.history()?.current().activity.last() else {
        println!("No consequential action has occurred yet.");
        return Ok(());
    };
    let id = receipt.receipt_id().map_err(Error::external)?;
    let evidence = receipt.body().result();
    let summary = action_summary(evidence)
        .or_else(|| {
            value_field(evidence, "summary")
                .filter(|value| **value != Value::Null)
                .or_else(|| value_field(evidence, "value"))
                .and_then(|value| successful_call(value).ok())
                .and_then(action_summary)
        })
        .unwrap_or_else(|| "A portable Actor completed within its granted authority.".into());
    println!("Why: {summary}");
    println!("Authorized by: {}", short_id(receipt.body().author()));
    println!("Receipt: {}", short_id(id));
    println!("Undo: external computation cannot be undone; durable Thing changes are append-only.");
    Ok(())
}

fn action_summary(value: &Value) -> Option<String> {
    if let Some(fields) = value.as_array()
        && fields.len() == 3
        && fields[0].as_u64() == Some(1)
    {
        return action_summary(&fields[1]);
    }
    if let Some(command) = value_field(value, "command").and_then(Value::as_text) {
        let exit = value_field(value, "exit_code")
            .and_then(Value::as_u64)
            .map_or("signal".into(), |code| code.to_string());
        return Some(format!(
            "Compatibility command {command:?} completed with exit {exit}."
        ));
    }
    if let (Some(path), Some(kind)) = (
        value_field(value, "path").and_then(Value::as_text),
        value_field(value, "kind").and_then(Value::as_text),
    ) {
        return Some(format!("Workspace {kind} {path:?} was transferred."));
    }
    if let (Some(name), Some(status)) = (
        value_field(value, "name").and_then(Value::as_text),
        value_field(value, "status").and_then(Value::as_text),
    ) {
        return Some(format!("Thing {name:?} was {status}."));
    }
    if let (Some(backend), Some(device)) = (
        value_field(value, "backend").and_then(Value::as_text),
        value_field(value, "device").and_then(Value::as_text),
    ) {
        return Some(format!("A {backend} job ran on {device}."));
    }
    None
}

fn short_id(id: Id) -> String {
    let text = id.to_string();
    let (kind, digest) = text.split_once(':').unwrap_or(("id", &text));
    format!("{kind}:{}", &digest[..digest.len().min(12)])
}

pub fn shell_at_with_code(
    root: impl AsRef<Path>,
    initial_address: &str,
    pairing_code: Option<&str>,
) -> Result<()> {
    let root = root.as_ref().to_path_buf();
    join_at_with_code(&root, initial_address, pairing_code)?;
    shell_attached_at(root, initial_address)
}

/// Open the human prompt after a successful join without repeating admission.
pub fn shell_attached_at(root: impl AsRef<Path>, initial_address: &str) -> Result<()> {
    let root = root.as_ref().to_path_buf();
    let address = initial_address.to_owned();
    let mut cwd = String::new();
    println!("C9 REMOTE SHELL {address} (exit to detach, .c9 help for C9 actions)");
    println!("Compatibility commands run with the contributed host account's authority.");
    loop {
        print!("c9:{}$ ", if cwd.is_empty() { "~" } else { &cwd });
        io::stdout().flush()?;
        let mut line = String::new();
        if io::stdin().read_line(&mut line)? == 0 {
            break;
        }
        let command = line.trim_end_matches(['\r', '\n']);
        if matches!(command.trim(), "exit" | "quit") {
            break;
        }
        let result = if command.trim().is_empty() {
            Ok(())
        } else if let Some(command) = command.trim().strip_prefix(".c9") {
            shell_control(&root, &address, command)
        } else {
            exec_remote_command(&root, &address, &mut cwd, command)
        };
        if let Err(error) = result {
            eprintln!("ERROR {error}");
        }
    }
    println!("DETACHED");
    Ok(())
}

fn shell_control(root: &Path, address: &str, command: &str) -> Result<()> {
    let words = shell_words(command)?;
    let words = words.iter().map(String::as_str).collect::<Vec<_>>();
    match words.as_slice() {
        [] | ["help" | "?"] => {
            println!(
                ".c9 status | online | access | history | why\n.c9 cpu | gpu | all\n.c9 put FILE | fetch NAME | read NAME OUTPUT\n.c9 transfer FILE_OR_FOLDER [DESTINATION]"
            );
            Ok(())
        }
        ["status"] => status_at(root),
        ["online"] => online_at(root),
        ["access"] => access_at(root),
        ["history"] => history_at(root),
        ["why"] => why_at(root),
        [backend @ ("cpu" | "gpu" | "all")] => compute_at(root, address, backend, 8_192, 8, 7),
        ["put", path] => put_at(root, address, path),
        ["fetch", name] => fetch_at(root, address, name),
        ["read", name, output] => read_at(root, name, output),
        ["transfer", source] => transfer_at(root, address, source, None),
        ["transfer", source, destination] => transfer_at(root, address, source, Some(destination)),
        _ => Err(Error::Invalid("unknown .c9 action; use `.c9 help`")),
    }
}

fn exec_remote_command(root: &Path, address: &str, cwd: &mut String, command: &str) -> Result<()> {
    let mut store = PeerStore::open(root)?;
    let (value, _) = remote_effect(
        &mut store,
        address,
        "exec",
        "compat-exec",
        Value::Array(vec![
            Value::from(1_u32),
            Value::text(cwd.as_str()),
            Value::text(command),
        ]),
    )?;
    exact_map(
        &value,
        &[
            "cwd",
            "exit_code",
            "stdout",
            "stderr",
            "timed_out",
            "output_limited",
            "disconnect_at",
        ],
    )?;
    *cwd = value_field(&value, "cwd")
        .and_then(Value::as_text)
        .ok_or(Error::Invalid("remote command returned no cwd"))?
        .to_owned();
    let stdout = value_field(&value, "stdout")
        .and_then(Value::as_bytes)
        .ok_or(Error::Invalid("remote command returned invalid stdout"))?;
    let stderr = value_field(&value, "stderr")
        .and_then(Value::as_bytes)
        .ok_or(Error::Invalid("remote command returned invalid stderr"))?;
    io::stdout().write_all(stdout)?;
    io::stderr().write_all(stderr)?;
    if value_field(&value, "timed_out") == Some(&Value::Bool(true)) {
        eprintln!("c9: remote command exceeded its time limit");
    }
    if value_field(&value, "output_limited") == Some(&Value::Bool(true)) {
        eprintln!("c9: remote command output was truncated");
    }
    if let Some(at) = value_field(&value, "disconnect_at").and_then(Value::as_u64) {
        eprintln!(
            "WARNING host disconnects in {}s at={at}",
            at.saturating_sub(unix_seconds()?)
        );
    }
    Ok(())
}

pub fn put_at(root: impl AsRef<Path>, address: &str, input: impl AsRef<Path>) -> Result<()> {
    let (name, plaintext) = input_name_and_bytes(input.as_ref())?;
    let mut store = PeerStore::open(root)?;
    let (id, encoded) = store.seal_blob(&plaintext)?;
    store.put_blob(id, &encoded)?;
    put_encoded_at(
        &mut store,
        address,
        None,
        &name,
        id,
        &encoded,
        plaintext.len(),
    )?;
    Ok(())
}

fn input_name_and_bytes(input: &Path) -> Result<(String, Vec<u8>)> {
    let name = input
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty() && name.len() <= 255)
        .ok_or(Error::Invalid(
            "shared file needs a UTF-8 name of at most 255 bytes",
        ))?;
    Ok((name.to_owned(), fs::read(input)?))
}

#[allow(clippy::too_many_arguments)]
fn put_encoded_at(
    store: &mut PeerStore,
    address: &str,
    expected: Option<Id>,
    name: &str,
    id: Id,
    encoded: &[u8],
    plaintext_len: usize,
) -> Result<()> {
    let (mut mesh, mut socket, server) = connect_expected(store, address, expected)?;
    synchronize(store, &mut mesh, &mut socket, server, None)?;
    let capability = SpawnCapability::Write { content: id };
    let image = adapter_image(store, "put-content", &capability, "put")?;
    let arguments = Value::Map(vec![
        (Value::text("content"), id.value()),
        (Value::text("name"), Value::text(name)),
        (Value::text("ciphertext"), Value::Bytes(encoded.to_vec())),
    ]);
    let spawned = spawn_remote(
        store,
        &mut mesh,
        &mut socket,
        server,
        image,
        "main",
        arguments,
        Budget::new(32, 8 * 1024 * 1024, 1, 4 * 1024).external(
            (encoded.len() + 1024) as u64,
            0,
            0,
            0,
        ),
        vec![("resource".into(), capability)],
        false,
    )?;
    let result = successful_call(&spawned.value)?;
    let remote_id = Id::from_value(
        value_field(result, "content").ok_or(Error::Invalid("storage result has no ContentID"))?,
        Some(IdKind::Content),
    )
    .map_err(Error::external)?;
    let status = value_field(result, "status")
        .and_then(Value::as_text)
        .filter(|status| matches!(*status, "stored" | "already-present" | "repaired"))
        .ok_or(Error::Invalid("storage result has invalid status"))?;
    if value_field(result, "name").and_then(Value::as_text) != Some(name) {
        return Err(Error::Invalid("storage result changed its Thing name"));
    }
    if remote_id != id {
        return Err(Error::Invalid("storage result changed its ContentID"));
    }
    println!(
        "STORED name={name:?} content={id} bytes={} status={} receipt={} state={}",
        plaintext_len,
        status,
        spawned.receipt,
        state_id(store.history()?.current())?,
    );
    Ok(())
}

pub fn transfer_at(
    root: impl AsRef<Path>,
    address: &str,
    source: impl AsRef<Path>,
    destination: Option<&str>,
) -> Result<()> {
    let source = source.as_ref();
    let default = source
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(Error::Invalid("transfer source needs a UTF-8 file name"))?;
    let destination = PathBuf::from(destination.unwrap_or(default));
    if destination.is_absolute()
        || destination.as_os_str().is_empty()
        || destination
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        return Err(Error::Invalid(
            "transfer destination must stay inside the remote workspace",
        ));
    }
    let mut entries = Vec::new();
    let mut total_bytes = 0_u64;
    collect_transfer(source, &destination, &mut entries, &mut total_bytes)?;
    let mut store = PeerStore::open(root)?;
    let mut files = 0_usize;
    let mut bytes = 0_u64;
    for entry in entries {
        let (remote, kind, content) = match entry {
            TransferEntry::Directory(remote) => (remote, "directory", Value::Null),
            TransferEntry::File(remote, content) => {
                files += 1;
                bytes = bytes.saturating_add(content.len() as u64);
                (remote, "file", Value::Bytes(content))
            }
        };
        let remote = portable_path(&remote)?;
        remote_effect(
            &mut store,
            address,
            "file.put",
            "compat-file",
            Value::Array(vec![
                Value::from(1_u32),
                Value::text(remote),
                Value::text(kind),
                content,
            ]),
        )?;
    }
    println!(
        "TRANSFERRED source={} destination={} files={files} bytes={bytes} persistent=true",
        source.display(),
        destination.display(),
    );
    Ok(())
}

enum TransferEntry {
    Directory(PathBuf),
    File(PathBuf, Vec<u8>),
}

fn collect_transfer(
    local: &Path,
    remote: &Path,
    entries: &mut Vec<TransferEntry>,
    total_bytes: &mut u64,
) -> Result<()> {
    if entries.len() >= 900 {
        return Err(Error::Invalid(
            "one transfer may contain at most 900 files and directories",
        ));
    }
    let metadata = fs::symlink_metadata(local)?;
    if metadata.file_type().is_symlink() {
        return Err(Error::Invalid(
            "folder transfer does not follow symbolic links",
        ));
    }
    if metadata.is_file() {
        if metadata.len() > 4 * 1024 * 1024 {
            return Err(Error::Invalid(
                "a transferred file exceeds the 4 MiB compatibility limit",
            ));
        }
        let content = fs::read(local)?;
        if content.len() as u64 != metadata.len() || content.len() > 4 * 1024 * 1024 {
            return Err(Error::Invalid("transfer source changed while it was read"));
        }
        *total_bytes = total_bytes.saturating_add(content.len() as u64);
        if *total_bytes > 64 * 1024 * 1024 {
            return Err(Error::Invalid("one transfer may contain at most 64 MiB"));
        }
        entries.push(TransferEntry::File(remote.to_owned(), content));
        return Ok(());
    }
    if !metadata.is_dir() {
        return Err(Error::Invalid(
            "transfer supports regular files and folders",
        ));
    }
    entries.push(TransferEntry::Directory(remote.to_owned()));
    let mut children = fs::read_dir(local)?.collect::<std::result::Result<Vec<_>, _>>()?;
    children.sort_by_key(std::fs::DirEntry::file_name);
    for child in children {
        collect_transfer(
            &child.path(),
            &remote.join(child.file_name()),
            entries,
            total_bytes,
        )?;
    }
    Ok(())
}

fn portable_path(path: &Path) -> Result<String> {
    let parts = path
        .components()
        .map(|component| match component {
            std::path::Component::Normal(part) => part
                .to_str()
                .filter(|part| !part.is_empty())
                .ok_or(Error::Invalid("transfer path is not UTF-8")),
            _ => Err(Error::Invalid("transfer path is not relative")),
        })
        .collect::<Result<Vec<_>>>()?;
    (!parts.is_empty())
        .then(|| parts.join("/"))
        .ok_or(Error::Invalid("transfer path is empty"))
}

pub fn fetch_at(root: impl AsRef<Path>, address: &str, content: &str) -> Result<()> {
    let mut store = PeerStore::open(root)?;
    let (mut mesh, mut socket, server) = connect(&store, address)?;
    synchronize(&mut store, &mut mesh, &mut socket, server, None)?;
    let id = resolve_content(&store, content)?;
    let capability = SpawnCapability::Read {
        content: id,
        ciphertext: true,
    };
    let image = adapter_image(&store, "get-content", &capability, "get")?;
    let spawned = spawn_remote(
        &mut store,
        &mut mesh,
        &mut socket,
        server,
        image,
        "main",
        id.value(),
        Budget::new(32, 8 * 1024 * 1024, 1, 5 * 1024 * 1024),
        vec![("resource".into(), capability)],
        false,
    )?;
    let encoded = successful_call(&spawned.value)?
        .as_bytes()
        .ok_or(Error::Invalid("storage response omitted ciphertext"))?;
    store.verify_blob(id, encoded)?;
    let status = store.put_blob(id, encoded)?;
    println!(
        "FETCHED content={id} status={} receipt={} state={}",
        status_name(status),
        spawned.receipt,
        state_id(store.history()?.current())?,
    );
    Ok(())
}

pub fn read_at(root: impl AsRef<Path>, content: &str, output: impl AsRef<Path>) -> Result<()> {
    let store = PeerStore::open(root)?;
    let id = resolve_content(&store, content)?;
    let bytes = store.open_blob(id)?;
    fs::write(output, &bytes)?;
    println!("READ thing={content:?} content={id} bytes={}", bytes.len());
    Ok(())
}

pub fn compute_at(
    root: impl AsRef<Path>,
    address: &str,
    backend: &str,
    elements: u32,
    rounds: u32,
    seed: u32,
) -> Result<()> {
    compute_at_peer(
        root.as_ref(),
        address,
        None,
        backend,
        elements,
        rounds,
        seed,
    )
}

#[allow(clippy::too_many_arguments)]
fn compute_at_peer(
    root: &Path,
    address: &str,
    expected: Option<Id>,
    backend: &str,
    elements: u32,
    rounds: u32,
    seed: u32,
) -> Result<()> {
    crate::compute::validate(backend, elements, rounds)?;
    let mut store = PeerStore::open(root)?;
    let (mut mesh, mut socket, server) = connect_expected(&store, address, expected)?;
    synchronize(&mut store, &mut mesh, &mut socket, server, None)?;
    let capability = SpawnCapability::Compute {
        backend: backend.into(),
    };
    let image = adapter_image(&store, "compute", &capability, "submit")?;
    let arguments = Value::Map(vec![
        (Value::text("backend"), Value::text(backend)),
        (Value::text("elements"), Value::from(elements)),
        (Value::text("rounds"), Value::from(rounds)),
        (Value::text("seed"), Value::from(seed)),
    ]);
    let spawned = spawn_remote(
        &mut store,
        &mut mesh,
        &mut socket,
        server,
        image,
        "main",
        arguments,
        Budget::new(32, 1024 * 1024, 1, 16 * 1024),
        vec![("resource".into(), capability)],
        false,
    )?;
    let computed = successful_call(&spawned.value)?;
    let (device, digest, micros) =
        crate::compute::verify_result(computed, backend, elements, rounds)?;
    println!(
        "COMPUTED lease=exclusive backend={backend} device={device:?} elements={elements} rounds={rounds} duration_us={micros} digest={digest} receipt={} state={}",
        spawned.receipt,
        state_id(store.history()?.current())?,
    );
    Ok(())
}

pub fn actor_at(
    root: impl AsRef<Path>,
    address: &str,
    image: impl AsRef<Path>,
    entrypoint: &str,
    argument: &str,
) -> Result<()> {
    let record = SignedRecord::decode(&fs::read(image)?).map_err(Error::external)?;
    record.verify().map_err(Error::external)?;
    let image = record.content_id().map_err(Error::external)?;
    let mut store = PeerStore::open(root)?;
    let (mut mesh, mut socket, server) = connect(&store, address)?;
    synchronize(&mut store, &mut mesh, &mut socket, server, None)?;
    let spawned = spawn_remote(
        &mut store,
        &mut mesh,
        &mut socket,
        server,
        record,
        entrypoint,
        Value::text(argument),
        Budget::new(10_000_000, 64 * 1024 * 1024, 0, 6 * 1024 * 1024),
        Vec::new(),
        false,
    )?;
    println!(
        "ACTOR image={image} entry={entrypoint} result={:?} receipt={} state={}",
        spawned.value,
        spawned.receipt,
        state_id(store.history()?.current())?,
    );
    Ok(())
}

/// Create the smallest portable Actor image so a new user can run a real job.
pub fn actor_new_at(root: impl AsRef<Path>, output: impl AsRef<Path>) -> Result<()> {
    let store = PeerStore::open(root)?;
    let image = PortableImage::new(
        "echo",
        [("main", 0)],
        [],
        None,
        vec![Instruction::Argument, Instruction::Return],
    )
    .map_err(Error::external)?;
    let record = image
        .sign(store.identity(), image_contract_id()?, [])
        .map_err(Error::external)?;
    fs::write(output.as_ref(), record.encode().map_err(Error::external)?)?;
    println!("Created portable Actor: {}", output.as_ref().display());
    println!("Behavior: returns its argument; ambient authority: none");
    Ok(())
}

/// Deliberately expose one loopback TCP service to the local network for a
/// bounded time. This is a foreground LAN proxy, not a claim of global relay.
pub fn publish_lan_at(port: u16, seconds: u64) -> Result<()> {
    if port == 0 || seconds == 0 || seconds > 86_400 {
        return Err(Error::Invalid("publish requires PORT and --for 1s..24h"));
    }
    let listener = TcpListener::bind("0.0.0.0:0")?;
    listener.set_nonblocking(true)?;
    let bound = listener.local_addr()?;
    println!(
        "PUBLISHED lan=tcp://{} target=127.0.0.1:{port} expires_in={seconds}s",
        advertised_address(bound)
    );
    println!("Scope: local network only; no TLS, relay, or global reachability is implied.");
    let expires = SystemTime::now() + Duration::from_secs(seconds);
    while SystemTime::now() < expires {
        match listener.accept() {
            Ok((incoming, _)) => {
                thread::spawn(move || {
                    if let Ok(outgoing) = TcpStream::connect(("127.0.0.1", port)) {
                        let _ = relay(incoming, outgoing);
                    }
                });
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(50));
            }
            Err(error) => return Err(error.into()),
        }
    }
    println!("STOPPED publication expired");
    Ok(())
}

pub fn publish_at(port: u16, seconds: u64, selected_relay: Option<&str>) -> Result<()> {
    let selected = selected_relay.map(str::to_owned).or_else(|| {
        std::env::var("C9_RELAY")
            .ok()
            .filter(|value| !value.is_empty())
    });
    match selected {
        Some(address) => reverse_relay::publish(port, &address, seconds),
        None => publish_lan_at(port, seconds),
    }
}

pub fn relay_at(address: &str) -> Result<()> {
    reverse_relay::serve(address)
}

fn relay(mut incoming: TcpStream, mut outgoing: TcpStream) -> io::Result<()> {
    let mut incoming_read = incoming.try_clone()?;
    let mut outgoing_write = outgoing.try_clone()?;
    let upload = thread::spawn(move || io::copy(&mut incoming_read, &mut outgoing_write));
    let _ = io::copy(&mut outgoing, &mut incoming)?;
    let _ = upload.join();
    Ok(())
}

struct RemoteSpawn {
    value: Value,
    receipt: Id,
}

fn adapter_image(
    store: &PeerStore,
    name: &str,
    capability: &SpawnCapability,
    method: &str,
) -> Result<SignedRecord> {
    let contract = capability_contract(capability)?;
    let image = PortableImage::new(
        name,
        [("main", 0)],
        [ImportSpec::new("resource", contract, [method]).map_err(Error::external)?],
        None,
        vec![
            Instruction::Argument,
            Instruction::Call {
                handle: "resource".into(),
                verb: method.into(),
                attached: Vec::new(),
                returned: Vec::new(),
            },
            Instruction::Return,
        ],
    )
    .map_err(Error::external)?;
    image
        .sign(store.identity(), image_contract_id()?, [])
        .map_err(Error::external)
}

fn remote_read(
    store: &mut PeerStore,
    address: &str,
    verb: &str,
    arguments: Value,
) -> Result<(Id, Value)> {
    let (mut mesh, mut socket, server) = connect(store, address)?;
    synchronize(store, &mut mesh, &mut socket, server, None)?;
    let call = Call::new(
        CallId::random(),
        world_ref(store.history()?.current().session)?,
        verb,
        arguments,
        Vec::new(),
        None,
    )
    .map_err(Error::external)?;
    let result = request(&mut mesh, &mut socket, call)?;
    Ok((server, outcome(&result)?.clone()))
}

fn remote_effect(
    store: &mut PeerStore,
    address: &str,
    verb: &str,
    contract: &str,
    arguments: Value,
) -> Result<(Value, Id)> {
    let (mut mesh, mut socket, server) = connect(store, address)?;
    synchronize(store, &mut mesh, &mut socket, server, None)?;
    let proposed = Call::new(
        CallId::random(),
        world_ref(store.history()?.current().session)?,
        verb,
        arguments,
        Vec::new(),
        None,
    )
    .map_err(Error::external)?;
    let call = store.prepare_spawn(proposed)?;
    let result = match request(&mut mesh, &mut socket, call.clone()) {
        Ok(result) => result,
        Err(error)
            if error.to_string().contains("approval pending")
                || error.to_string().contains("host is draining") =>
        {
            store.finish_spawn()?;
            return Err(error);
        }
        Err(error) => return Err(error),
    };
    let fields = array(outcome(&result)?, 4, "malformed compatibility result")?;
    if fields[0].as_u64() != Some(1) {
        return Err(Error::Invalid("unsupported compatibility result"));
    }
    let receipt = result.receipt.as_ref().ok_or(Error::Invalid(
        "consequential operation returned no Receipt",
    ))?;
    verify_receipt(
        receipt,
        server,
        service_contract(contract)?,
        &call,
        &fields[2],
    )?;
    accept_run(store, WorldRun::decode(&fields[3])?, receipt)?;
    store.finish_spawn()?;
    Ok((
        fields[1].clone(),
        receipt.receipt_id().map_err(Error::external)?,
    ))
}

#[allow(clippy::too_many_arguments)]
fn spawn_remote(
    store: &mut PeerStore,
    mesh: &mut MeshNode,
    socket: &mut TcpLink,
    server: Id,
    image: SignedRecord,
    entrypoint: &str,
    arguments: Value,
    budget: Budget,
    imports: Vec<(String, SpawnCapability)>,
    checkpoint: bool,
) -> Result<RemoteSpawn> {
    let request_value = encode_spawn(&image, entrypoint, arguments, budget, &imports, checkpoint)?;
    let proposed = Call::new(
        // CallID identifies this invocation, not the command text.
        CallId::random(),
        world_ref(store.history()?.current().session)?,
        "spawn",
        request_value,
        Vec::new(),
        None,
    )
    .map_err(Error::external)?;
    let call = store.prepare_spawn(proposed)?;
    let result = request(mesh, socket, call.clone())?;
    let fields = array(outcome(&result)?, 6, "malformed spawn result")?;
    if fields[0].as_u64() != Some(1) {
        return Err(Error::Invalid("unsupported spawn result"));
    }
    let records = fields[2]
        .as_array()
        .ok_or(Error::Invalid("spawn Receipts must be an array"))?
        .iter()
        .map(|value| {
            SignedRecord::decode(
                value
                    .as_bytes()
                    .ok_or(Error::Invalid("spawn Receipt must be encoded bytes"))?,
            )
            .map_err(Error::external)
        })
        .collect::<Result<Vec<_>>>()?;
    for record in &records {
        record.verify().map_err(Error::external)?;
        record.receipt_id().map_err(Error::external)?;
    }
    let checkpoint_record = if fields[3] == Value::Null {
        None
    } else {
        let record = SignedRecord::decode(
            fields[3]
                .as_bytes()
                .ok_or(Error::Invalid("checkpoint must be encoded bytes"))?,
        )
        .map_err(Error::external)?;
        record.verify().map_err(Error::external)?;
        Some(record)
    };
    let replay = verify_spawn_evidence(
        &fields[4],
        image.content_id().map_err(Error::external)?,
        store.identity().id(),
        &fields[1],
        &records,
        checkpoint_record.as_ref(),
    )?;
    let receipt = result
        .receipt
        .as_ref()
        .ok_or(Error::Invalid("spawn returned no Receipt"))?;
    verify_receipt(
        receipt,
        server,
        service_contract("spawn")?,
        &call,
        &fields[4],
    )?;
    let cached = spawn_replay(&fields[1], &records, checkpoint_record.as_ref())?;
    if store.save_replay(
        call.call_id,
        &canonical::encode(&cached).map_err(Error::external)?,
    )? != replay
    {
        return Err(Error::Invalid("spawn replay commitment changed"));
    }
    accept_run(store, WorldRun::decode(&fields[5])?, receipt)?;
    store.finish_spawn()?;
    Ok(RemoteSpawn {
        value: fields[1].clone(),
        receipt: receipt.receipt_id().map_err(Error::external)?,
    })
}

fn encode_spawn(
    image: &SignedRecord,
    entrypoint: &str,
    arguments: Value,
    budget: Budget,
    imports: &[(String, SpawnCapability)],
    checkpoint: bool,
) -> Result<Value> {
    image.verify().map_err(Error::external)?;
    if image.body().contract() != image_contract_id()? || imports.len() > 16 {
        return Err(Error::Invalid("invalid portable Actor image or imports"));
    }
    let mut names = BTreeSet::new();
    if imports
        .iter()
        .any(|(name, _)| name.is_empty() || name.len() > 64 || !names.insert(name.clone()))
    {
        return Err(Error::Invalid("invalid or duplicate Actor import"));
    }
    Ok(value_map([
        ("version", Value::from(1_u32)),
        (
            "image",
            Value::Bytes(image.encode().map_err(Error::external)?),
        ),
        ("entrypoint", Value::text(entrypoint)),
        ("arguments", arguments),
        ("budget", budget_value(budget)),
        (
            "imports",
            Value::Array(
                imports
                    .iter()
                    .map(|(name, capability)| {
                        value_map([
                            ("name", Value::text(name)),
                            ("capability", capability_value(capability)),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("checkpoint", Value::from(checkpoint)),
    ]))
}

#[allow(clippy::type_complexity)]
fn decode_spawn(
    value: &Value,
) -> Result<(
    SignedRecord,
    String,
    Value,
    Budget,
    Vec<(String, SpawnCapability)>,
    bool,
)> {
    exact_map(
        value,
        &[
            "version",
            "image",
            "entrypoint",
            "arguments",
            "budget",
            "imports",
            "checkpoint",
        ],
    )?;
    if value_field(value, "version").and_then(Value::as_u64) != Some(1) {
        return Err(Error::Invalid("unsupported spawn request"));
    }
    let record = SignedRecord::decode(
        value_field(value, "image")
            .and_then(Value::as_bytes)
            .ok_or(Error::Invalid("spawn image must be encoded bytes"))?,
    )
    .map_err(Error::external)?;
    record.verify().map_err(Error::external)?;
    if record.body().contract() != image_contract_id()? {
        return Err(Error::Invalid("spawn image has the wrong Contract"));
    }
    PortableImage::from_record(&record).map_err(Error::external)?;
    let entrypoint = value_field(value, "entrypoint")
        .and_then(Value::as_text)
        .filter(|entry| !entry.is_empty() && entry.len() <= 64)
        .ok_or(Error::Invalid("invalid Actor entrypoint"))?
        .to_owned();
    let arguments = value_field(value, "arguments")
        .ok_or(Error::Invalid("spawn arguments are missing"))?
        .clone();
    let budget = decode_budget(
        value_field(value, "budget").ok_or(Error::Invalid("spawn budget is missing"))?,
    )?;
    let values = value_field(value, "imports")
        .and_then(Value::as_array)
        .filter(|values| values.len() <= 16)
        .ok_or(Error::Invalid("invalid Actor imports"))?;
    let mut names = BTreeSet::new();
    let mut imports = Vec::with_capacity(values.len());
    for value in values {
        exact_map(value, &["name", "capability"])?;
        let name = value_field(value, "name")
            .and_then(Value::as_text)
            .filter(|name| !name.is_empty() && name.len() <= 64)
            .ok_or(Error::Invalid("invalid Actor import name"))?
            .to_owned();
        if !names.insert(name.clone()) {
            return Err(Error::Invalid("duplicate Actor import name"));
        }
        let capability = decode_capability(
            value_field(value, "capability")
                .ok_or(Error::Invalid("Actor import capability is missing"))?,
        )?;
        imports.push((name, capability));
    }
    let checkpoint = match value_field(value, "checkpoint") {
        Some(Value::Bool(value)) => *value,
        _ => return Err(Error::Invalid("checkpoint flag must be boolean")),
    };
    Ok((record, entrypoint, arguments, budget, imports, checkpoint))
}

fn budget_value(budget: Budget) -> Value {
    value_map([
        ("fuel", Value::from(budget.fuel)),
        ("memory_bytes", Value::from(budget.memory_bytes)),
        ("calls", Value::from(budget.calls)),
        ("output_bytes", Value::from(budget.output_bytes)),
        ("storage_bytes", Value::from(budget.storage_bytes)),
        ("network_bytes", Value::from(budget.network_bytes)),
        ("energy_units", Value::from(budget.energy_units)),
        ("cost_units", Value::from(budget.cost_units)),
    ])
}

fn decode_budget(value: &Value) -> Result<Budget> {
    let names = [
        "fuel",
        "memory_bytes",
        "calls",
        "output_bytes",
        "storage_bytes",
        "network_bytes",
        "energy_units",
        "cost_units",
    ];
    exact_map(value, &names)?;
    let number = |name| {
        value_field(value, name)
            .and_then(Value::as_u64)
            .ok_or(Error::Invalid("invalid Actor budget"))
    };
    let budget = Budget::new(
        number("fuel")?,
        number("memory_bytes")?,
        number("calls")?,
        number("output_bytes")?,
    )
    .external(
        number("storage_bytes")?,
        number("network_bytes")?,
        number("energy_units")?,
        number("cost_units")?,
    );
    if budget.fuel > 10_000_000
        || budget.memory_bytes > 64 * 1024 * 1024
        || budget.calls > 16
        || budget.output_bytes > 16 * 1024 * 1024
        || budget.storage_bytes > 5 * 1024 * 1024
        || budget.network_bytes > 0
        || budget.energy_units > 0
        || budget.cost_units > 0
    {
        return Err(Error::Invalid("Actor budget exceeds this host's limits"));
    }
    Ok(budget)
}

fn capability_value(capability: &SpawnCapability) -> Value {
    match capability {
        SpawnCapability::Compute { backend } => value_map([
            ("kind", Value::text("compute")),
            ("backend", Value::text(backend)),
        ]),
        SpawnCapability::Read {
            content,
            ciphertext,
        } => value_map([
            ("kind", Value::text("read")),
            ("content", content.value()),
            ("ciphertext", Value::from(*ciphertext)),
        ]),
        SpawnCapability::Write { content } => {
            value_map([("kind", Value::text("write")), ("content", content.value())])
        }
    }
}

fn decode_capability(value: &Value) -> Result<SpawnCapability> {
    match value_field(value, "kind").and_then(Value::as_text) {
        Some("compute") => {
            exact_map(value, &["kind", "backend"])?;
            let backend = value_field(value, "backend")
                .and_then(Value::as_text)
                .filter(|backend| matches!(*backend, "cpu" | "gpu" | "all"))
                .ok_or(Error::Invalid("invalid compute capability"))?;
            Ok(SpawnCapability::Compute {
                backend: backend.into(),
            })
        }
        Some("read") => {
            exact_map(value, &["kind", "content", "ciphertext"])?;
            let content = Id::from_value(
                value_field(value, "content")
                    .ok_or(Error::Invalid("read capability has no ContentID"))?,
                Some(IdKind::Content),
            )
            .map_err(Error::external)?;
            let ciphertext = match value_field(value, "ciphertext") {
                Some(Value::Bool(value)) => *value,
                _ => return Err(Error::Invalid("read capability mode must be boolean")),
            };
            Ok(SpawnCapability::Read {
                content,
                ciphertext,
            })
        }
        Some("write") => {
            exact_map(value, &["kind", "content"])?;
            Ok(SpawnCapability::Write {
                content: Id::from_value(
                    value_field(value, "content")
                        .ok_or(Error::Invalid("write capability has no ContentID"))?,
                    Some(IdKind::Content),
                )
                .map_err(Error::external)?,
            })
        }
        _ => Err(Error::Invalid("unknown spawn capability")),
    }
}

fn successful_call(value: &Value) -> Result<&Value> {
    let completion = array(value, 4, "malformed Actor Call result")?;
    if completion[0].as_u64() != Some(1) {
        return Err(Error::Invalid("unsupported Actor Call result"));
    }
    let outcome = completion[1]
        .as_array()
        .ok_or(Error::Invalid("malformed Actor Call outcome"))?;
    match (outcome.first().and_then(Value::as_u64), outcome.len()) {
        (Some(0), 2) => Ok(&outcome[1]),
        (Some(1), 3) => Err(Error::External(format!(
            "Actor Call failed: {}",
            outcome[2]
                .as_text()
                .unwrap_or("service rejected the request")
        ))),
        _ => Err(Error::Invalid("malformed Actor Call outcome")),
    }
}

fn spawn_evidence(image: Id, requester: Id, result: &SpawnResult, replay: Id) -> Result<Value> {
    let receipts = Value::Array(
        result
            .receipts
            .iter()
            .map(|record| record.receipt_id().map(Id::value).map_err(Error::external))
            .collect::<Result<_>>()?,
    );
    let checkpoint = result
        .checkpoint
        .as_ref()
        .map(|record| record.content_id().map(Id::value).map_err(Error::external))
        .transpose()?
        .unwrap_or(Value::Null);
    let encoded = canonical::encode(&result.value).map_err(Error::external)?;
    let summary = if encoded.len() <= MAX_RECEIPT_SUMMARY_BYTES {
        result.value.clone()
    } else {
        Value::Null
    };
    let commitment = Id::derive(IdKind::Content, "c9-world-spawn-result", 1, &result.value)
        .map_err(Error::external)?;
    Ok(value_map([
        ("version", Value::from(3_u32)),
        ("image", image.value()),
        ("requester", requester.value()),
        ("actor", result.actor.value()),
        ("result", commitment.value()),
        ("summary", summary),
        ("receipts", receipts),
        ("checkpoint", checkpoint),
        ("replay", replay.value()),
    ]))
}

fn verify_spawn_evidence(
    evidence: &Value,
    image: Id,
    requester: Id,
    value: &Value,
    records: &[SignedRecord],
    checkpoint: Option<&SignedRecord>,
) -> Result<Id> {
    exact_map(
        evidence,
        &[
            "version",
            "image",
            "requester",
            "actor",
            "result",
            "summary",
            "receipts",
            "checkpoint",
            "replay",
        ],
    )?;
    if value_field(evidence, "version").and_then(Value::as_u64) != Some(3) {
        return Err(Error::Invalid("unsupported spawn evidence"));
    }
    let actor = Id::from_value(
        value_field(evidence, "actor").ok_or(Error::Invalid("spawn evidence has no ActorID"))?,
        Some(IdKind::Actor),
    )
    .map_err(Error::external)?;
    let replay = Id::from_value(
        value_field(evidence, "replay")
            .ok_or(Error::Invalid("spawn evidence has no replay commitment"))?,
        Some(IdKind::Content),
    )
    .map_err(Error::external)?;
    let expected = spawn_evidence(
        image,
        requester,
        &SpawnResult {
            actor,
            value: value.clone(),
            receipts: records.to_vec(),
            checkpoint: checkpoint.cloned(),
        },
        replay,
    )?;
    if canonical::encode(evidence).map_err(Error::external)?
        != canonical::encode(&expected).map_err(Error::external)?
    {
        return Err(Error::Invalid("spawn evidence changed its execution"));
    }
    Ok(replay)
}

fn spawn_replay(
    value: &Value,
    records: &[SignedRecord],
    checkpoint: Option<&SignedRecord>,
) -> Result<Value> {
    Ok(Value::Array(vec![
        Value::from(1_u32),
        value.clone(),
        Value::Array(
            records
                .iter()
                .map(|record| record.encode().map(Value::Bytes).map_err(Error::external))
                .collect::<Result<_>>()?,
        ),
        checkpoint
            .map(|record| record.encode().map(Value::Bytes).map_err(Error::external))
            .transpose()?
            .unwrap_or(Value::Null),
    ]))
}

fn spawn_result(result: &SpawnResult, evidence: Value, state: Value) -> Result<Value> {
    let Value::Array(mut fields) =
        spawn_replay(&result.value, &result.receipts, result.checkpoint.as_ref())?
    else {
        unreachable!()
    };
    fields.extend([evidence, state]);
    Ok(Value::Array(fields))
}

fn value_map<const N: usize>(fields: [(&str, Value); N]) -> Value {
    Value::Map(
        fields
            .into_iter()
            .map(|(name, value)| (Value::text(name), value))
            .collect(),
    )
}

fn value_field<'a>(value: &'a Value, name: &str) -> Option<&'a Value> {
    let Value::Map(fields) = value else {
        return None;
    };
    fields
        .iter()
        .find_map(|(key, value)| (key.as_text() == Some(name)).then_some(value))
}

fn exact_map(value: &Value, expected: &[&str]) -> Result<()> {
    let Value::Map(fields) = value else {
        return Err(Error::Invalid("expected a named record"));
    };
    if fields.len() != expected.len()
        || expected.iter().any(|name| {
            fields
                .iter()
                .filter(|(key, _)| key.as_text() == Some(*name))
                .count()
                != 1
        })
    {
        return Err(Error::Invalid("record fields are missing or duplicated"));
    }
    Ok(())
}

fn serve_peer(
    store: &mut PeerStore,
    host: &mut SpawnHost,
    pairing: &mut Option<PairingWindow>,
    control: &HostControl,
    drain: &Arc<AtomicU64>,
    stream: TcpStream,
) -> Result<()> {
    let (mut mesh, mut socket, peer) = accept(store, stream)?;
    loop {
        let received = match socket.receive(&mut mesh) {
            Ok(received) => received,
            Err(SocketError::Io(error))
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::UnexpectedEof
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                ) =>
            {
                return Ok(());
            }
            Err(error) => return Err(Error::external(error)),
        };
        if received.sender() != peer || received.channel() != CHANNEL {
            return Err(Error::Invalid("C9P request used the wrong peer or channel"));
        }
        let Message::Call(call) = received.into_message() else {
            return Err(Error::Invalid("World endpoint accepts only typed Calls"));
        };
        let call_id = call.call_id;
        let response = match dispatch(store, host, pairing, control, drain, peer, &call) {
            Ok(response) => response,
            Err(error) => error_result(store, call_id, error)?,
        };
        socket
            .send(&mut mesh, CHANNEL, Message::Result(response))
            .map_err(Error::external)?;
        let disconnect_at = drain.load(Ordering::Acquire);
        if disconnect_at != 0 && unix_seconds()? >= disconnect_at {
            return Ok(());
        }
    }
}

fn dispatch(
    store: &mut PeerStore,
    host: &mut SpawnHost,
    pairing: &mut Option<PairingWindow>,
    control: &HostControl,
    drain: &Arc<AtomicU64>,
    peer: Id,
    call: &Call,
) -> Result<ResultMessage> {
    let disconnect_at = drain.load(Ordering::Acquire);
    if disconnect_at != 0 && call.verb == "spawn" {
        return Err(Error::External(format!(
            "host is draining and disconnects in {}s",
            disconnect_at.saturating_sub(unix_seconds()?)
        )));
    }
    match call.verb.as_str() {
        "join" => admit_or_sync(store, pairing, control, peer, call),
        "spawn" => submit_spawn(store, host, peer, call),
        "presence" => presence_result(store, drain, peer, call),
        "exec" => submit_exec(store, control, drain, peer, call),
        "file.put" => submit_file(store, control, peer, call),
        _ => Err(Error::Invalid("unsupported World verb")),
    }
}

fn presence_result(
    store: &PeerStore,
    drain: &AtomicU64,
    peer: Id,
    call: &Call,
) -> Result<ResultMessage> {
    validate_member_call(store, peer, call, "presence")?;
    if call.arguments != Value::Null {
        return Err(Error::Invalid("presence takes no arguments"));
    }
    let run = store.history()?.current();
    let draining_at = drain.load(Ordering::Acquire);
    let value = value_map([
        ("version", Value::from(1_u32)),
        ("principal", store.identity().id().value()),
        ("session", run.session.value()),
        ("objective", Value::text(&run.objective)),
        (
            "endpoint",
            store.endpoint().map_or(Value::Null, Value::text),
        ),
        ("cpu_threads", Value::from(compute::cpu_threads() as u64)),
        ("gpu", Value::from(compute::gpu_available())),
        (
            "disconnect_at",
            (draining_at != 0)
                .then_some(draining_at)
                .map_or(Value::Null, Value::from),
        ),
    ]);
    result_message(
        store,
        call.call_id,
        ResultOutcome::Ok(value),
        Vec::new(),
        None,
        CommitState::NotCommitted,
    )
}

fn submit_exec(
    store: &mut PeerStore,
    control: &HostControl,
    drain: &AtomicU64,
    peer: Id,
    call: &Call,
) -> Result<ResultMessage> {
    validate_compat_call(store, control, peer, call, "exec")?;
    let fields = array(&call.arguments, 3, "malformed compatibility command")?;
    if fields[0].as_u64() != Some(1) {
        return Err(Error::Invalid("unsupported compatibility command"));
    }
    let cwd = fields[1]
        .as_text()
        .ok_or(Error::Invalid("compatibility cwd must be text"))?;
    let command = fields[2]
        .as_text()
        .ok_or(Error::Invalid("compatibility command must be text"))?;
    let mut workspace = CompatWorkspace::open(store.root()).map_err(Error::external)?;
    if !cwd.is_empty() {
        workspace.change_dir(cwd).map_err(Error::external)?;
    }
    workspace.validate_run(command).map_err(Error::external)?;
    if let Some(replayed) = begin_effect(store, call, "compat-exec")? {
        return Ok(replayed);
    }
    let executed = workspace.run(command).map_err(effect_failed)?;
    let cwd = executed
        .cwd
        .to_str()
        .ok_or(Error::Invalid("compatibility cwd is not UTF-8"))?;
    let exit_code = executed
        .exit_code
        .and_then(|code| u64::try_from(code).ok())
        .map_or(Value::Null, Value::from);
    let evidence = value_map([
        ("command", Value::text(command)),
        ("cwd", Value::text(cwd)),
        ("exit_code", exit_code.clone()),
        ("stdout", bytes_id("stdout", &executed.stdout)?.value()),
        ("stderr", bytes_id("stderr", &executed.stderr)?.value()),
        ("timed_out", Value::from(executed.timed_out)),
        (
            "output_limited",
            Value::from(executed.output_limit_exceeded),
        ),
    ]);
    let output = value_map([
        ("cwd", Value::text(cwd)),
        ("exit_code", exit_code),
        ("stdout", Value::Bytes(executed.stdout)),
        ("stderr", Value::Bytes(executed.stderr)),
        ("timed_out", Value::from(executed.timed_out)),
        (
            "output_limited",
            Value::from(executed.output_limit_exceeded),
        ),
        (
            "disconnect_at",
            match drain.load(Ordering::Acquire) {
                0 => Value::Null,
                at => Value::from(at),
            },
        ),
    ]);
    finish_effect(store, call, "compat-exec", output, evidence)
}

fn submit_file(
    store: &mut PeerStore,
    control: &HostControl,
    peer: Id,
    call: &Call,
) -> Result<ResultMessage> {
    validate_compat_call(store, control, peer, call, "file.put")?;
    let fields = array(&call.arguments, 4, "malformed compatibility file")?;
    if fields[0].as_u64() != Some(1) {
        return Err(Error::Invalid("unsupported compatibility file"));
    }
    let path = fields[1]
        .as_text()
        .ok_or(Error::Invalid("compatibility file path must be text"))?;
    let kind = fields[2]
        .as_text()
        .ok_or(Error::Invalid("compatibility file kind must be text"))?;
    let workspace = CompatWorkspace::open(store.root()).map_err(Error::external)?;
    let bytes = match kind {
        "directory" if fields[3] == Value::Null => {
            workspace
                .validate_create_dir(path)
                .map_err(Error::external)?;
            &[][..]
        }
        "file" => {
            let bytes = fields[3]
                .as_bytes()
                .ok_or(Error::Invalid("compatibility file content must be bytes"))?;
            workspace
                .validate_write(path, bytes.len())
                .map_err(Error::external)?;
            bytes
        }
        _ => return Err(Error::Invalid("invalid compatibility file kind")),
    };
    if let Some(replayed) = begin_effect(store, call, "compat-file")? {
        return Ok(replayed);
    }
    match kind {
        "directory" if fields[3] == Value::Null => {
            workspace.create_dir(path).map_err(effect_failed)?;
        }
        "file" => {
            workspace.write(path, bytes).map_err(effect_failed)?;
        }
        _ => unreachable!("compatibility file kind was validated"),
    }
    let evidence = value_map([
        ("path", Value::text(path)),
        ("kind", Value::text(kind)),
        ("bytes", Value::from(bytes.len() as u64)),
        ("content", bytes_id("workspace-file", bytes)?.value()),
    ]);
    let output = value_map([
        ("path", Value::text(path)),
        ("kind", Value::text(kind)),
        ("bytes", Value::from(bytes.len() as u64)),
    ]);
    finish_effect(store, call, "compat-file", output, evidence)
}

fn validate_member_call(store: &PeerStore, peer: Id, call: &Call, verb: &str) -> Result<()> {
    let run = store.history()?.current();
    if call.verb != verb
        || call.handle != world_ref(run.session)?
        || !call.attached.is_empty()
        || call.deadline_millis.is_some()
        || run.lifecycle != Lifecycle::Active
        || !run.admission.devices().contains(&peer)
    {
        return Err(Error::Invalid(
            "World Handle does not authorize this operation",
        ));
    }
    Ok(())
}

fn validate_compat_call(
    store: &PeerStore,
    control: &HostControl,
    peer: Id,
    call: &Call,
    verb: &str,
) -> Result<()> {
    validate_member_call(store, peer, call, verb)?;
    let principal = peer.to_string();
    if !control.is_allowed(&principal)? {
        let prefix = &principal.strip_prefix("principal:").unwrap_or(&principal)[..12];
        if control.request_access(&principal)? {
            println!(
                "ACCESS REQUEST device={} action=compatibility-shell approve_with=`c9 host approve {prefix}`",
                short_id(peer),
            );
        }
        return Err(Error::External(format!(
            "compatibility access pending; owner must run `c9 host approve {prefix}`",
        )));
    }
    Ok(())
}

fn begin_effect(
    store: &mut PeerStore,
    call: &Call,
    contract: &str,
) -> Result<Option<ResultMessage>> {
    let receipt = store
        .history()?
        .current()
        .activity
        .iter()
        .find(|receipt| {
            receipt.body().payload().as_array().is_some_and(|fields| {
                fields.len() == 3 && fields[1].as_bytes() == Some(call.call_id.as_bytes())
            })
        })
        .cloned();
    match store.replay_state(call.call_id)? {
        ReplayState::Absent => {
            if receipt.is_some() {
                return Err(Error::Invalid("compatibility Receipt has no replay record"));
            }
            if !store.history()?.can_append() {
                return Err(Error::Invalid(
                    "World history has no room for this operation",
                ));
            }
            store.prepare_replay(call.call_id)?;
            Ok(None)
        }
        ReplayState::Prepared => Err(Error::CommitAmbiguous(
            "compatibility operation may have happened; retry cannot safely execute it again"
                .to_owned(),
        )),
        ReplayState::Complete { bytes, id } => {
            let cached = canonical::decode(&bytes).map_err(Error::external)?;
            let fields = array(&cached, 3, "malformed compatibility replay")?;
            if fields[0].as_u64() != Some(1) {
                return Err(Error::Invalid("unsupported compatibility replay"));
            }
            let evidence = Value::Array(vec![Value::from(1_u32), fields[2].clone(), id.value()]);
            if let Some(receipt) = receipt {
                verify_receipt(
                    &receipt,
                    store.identity().id(),
                    service_contract(contract)?,
                    call,
                    &evidence,
                )?;
                let value = Value::Array(vec![
                    Value::from(1_u32),
                    fields[1].clone(),
                    evidence,
                    store.history()?.current().signed_state()?,
                ]);
                return result_message(
                    store,
                    call.call_id,
                    ResultOutcome::Ok(value),
                    Vec::new(),
                    Some(receipt),
                    CommitState::Committed,
                )
                .map(Some);
            }
            commit_cached_effect(store, call, contract, fields[1].clone(), evidence)
                .map(Some)
                .map_err(effect_failed)
        }
    }
}

fn finish_effect(
    store: &mut PeerStore,
    call: &Call,
    contract: &str,
    output: Value,
    action_evidence: Value,
) -> Result<ResultMessage> {
    let cached = Value::Array(vec![
        Value::from(1_u32),
        output.clone(),
        action_evidence.clone(),
    ]);
    let replay = store
        .save_replay(
            call.call_id,
            &canonical::encode(&cached).map_err(Error::external)?,
        )
        .map_err(effect_failed)?;
    let evidence = Value::Array(vec![Value::from(1_u32), action_evidence, replay.value()]);
    commit_cached_effect(store, call, contract, output, evidence).map_err(effect_failed)
}

fn commit_cached_effect(
    store: &mut PeerStore,
    call: &Call,
    contract: &str,
    output: Value,
    evidence: Value,
) -> Result<ResultMessage> {
    if !store.history()?.can_append() {
        return Err(Error::Invalid(
            "World history has no room for this operation",
        ));
    }
    let receipt = make_receipt(
        store.identity(),
        service_contract(contract)?,
        store.history()?.current(),
        call,
        evidence.clone(),
    )?;
    let mut history = store.history()?.clone();
    let next = history
        .current()
        .record_receipt(store.identity(), receipt.clone())?;
    history.push(next)?;
    let value = Value::Array(vec![
        Value::from(1_u32),
        output,
        evidence,
        history.current().signed_state()?,
    ]);
    let response = result_message(
        store,
        call.call_id,
        ResultOutcome::Ok(value),
        Vec::new(),
        Some(receipt),
        CommitState::Committed,
    )?;
    store.commit_extension(history)?;
    Ok(response)
}

fn effect_failed(error: impl std::fmt::Display) -> Error {
    Error::CommitAmbiguous(format!(
        "compatibility operation may have happened; exact retry required: {error}"
    ))
}

fn bytes_id(label: &str, bytes: &[u8]) -> Result<Id> {
    Id::derive(
        IdKind::Content,
        "c9-world-compat-bytes",
        1,
        &Value::Array(vec![Value::text(label), Value::Bytes(bytes.to_vec())]),
    )
    .map_err(Error::external)
}

fn admit_or_sync(
    store: &mut PeerStore,
    pairing: &mut Option<PairingWindow>,
    control: &HostControl,
    peer: Id,
    call: &Call,
) -> Result<ResultMessage> {
    if call.handle != public_ref() || !call.attached.is_empty() {
        return Err(Error::Invalid("invalid World join request"));
    }
    let fields = array(&call.arguments, 4, "malformed World join")?;
    if fields[0].as_u64() != Some(3) {
        return Err(Error::Invalid("unsupported World join"));
    }
    let offered_state = if fields[1] == Value::Null {
        None
    } else {
        Some(Id::from_value(&fields[1], Some(IdKind::Content)).map_err(Error::external)?)
    };
    if fields[2] != Value::Null {
        let remote = WorldHistory::decode(&fields[2])?;
        if !remote.current().admission.devices().contains(&peer) {
            return Err(Error::Invalid("peer history does not admit its sender"));
        }
        let mut merged = store.history()?.clone();
        if merged.reconcile(&remote)? {
            store.commit(merged)?;
        }
    }

    let mut receipt = None;
    if !store
        .history()?
        .current()
        .admission
        .devices()
        .contains(&peer)
    {
        let current = store.history()?.current().clone();
        if store.identity().id() != current.owner {
            return Err(Error::Invalid("a new device requires the owner"));
        }
        if !store.history()?.can_append() {
            return Err(Error::Invalid("World history has no room for admission"));
        }
        let principal = peer.to_string();
        let approved = match fields[3].as_text() {
            Some(code) => {
                let accepted = pairing.as_mut().is_some_and(|window| window.consume(code));
                if !accepted {
                    if pairing.as_ref().is_some_and(|window| !window.is_open()) {
                        *pairing = None;
                    }
                    return Err(Error::Invalid(
                        "pairing code rejected or pairing window closed",
                    ));
                }
                *pairing = None;
                control.allow(&principal)?;
                true
            }
            None => control.is_allowed(&principal)?,
        };
        if !approved {
            let prefix = &principal.strip_prefix("principal:").unwrap_or(&principal)[..12];
            if control.request_access(&principal)? {
                println!(
                    "JOIN REQUEST device={} approve_with=`c9 host approve {prefix}`",
                    short_id(peer),
                );
            }
            return Err(Error::External(format!(
                "approval required; approval pending; owner must run `c9 host approve {prefix}`",
            )));
        }
        let mut next = current.clone();
        next.epoch = next
            .epoch
            .checked_add(1)
            .ok_or(Error::Invalid("World epoch overflow"))?;
        next.admission = Admission::extend(
            store.identity(),
            &current.admission,
            [peer],
            call.retry_fingerprint().map_err(Error::external)?,
        )?;
        next.replicas.insert(peer);
        let next = current.authorize(store.identity(), next)?;
        let mut history = store.history()?.clone();
        history.push(next)?;
        let admission_receipt = make_receipt(
            store.identity(),
            history.current().admission.contract(),
            history.current(),
            call,
            peer.value(),
        )?;
        let next = history
            .current()
            .record_receipt(store.identity(), admission_receipt.clone())?;
        history.push(next)?;
        store.commit_extension(history)?;
        receipt = Some(admission_receipt);
    }
    println!(
        "JOINED peer={} state={} epoch={}",
        peer,
        state_id(store.history()?.current())?,
        store.history()?.current().epoch,
    );
    let include_history =
        fields[2] == Value::Null && offered_state != Some(state_id(store.history()?.current())?);
    world_result(
        store,
        call.call_id,
        receipt,
        CommitState::Committed,
        include_history,
    )
}

fn submit_spawn(
    store: &mut PeerStore,
    host: &mut SpawnHost,
    peer: Id,
    call: &Call,
) -> Result<ResultMessage> {
    let run = store.history()?.current();
    if call.handle != world_ref(run.session)?
        || !call.attached.is_empty()
        || call.deadline_millis.is_some()
        || !run.admission.devices().contains(&peer)
    {
        return Err(Error::Invalid("World Handle does not authorize spawn"));
    }
    if let Some(response) = replay_spawn(store, peer, call)? {
        return Ok(response);
    }
    if run.lifecycle != Lifecycle::Active || !store.history()?.can_append() {
        return Err(Error::Invalid("World is not active or its history is full"));
    }
    let (record, entrypoint, arguments, budget, imports, checkpoint) =
        decode_spawn(&call.arguments)?;
    if checkpoint {
        return Err(Error::Invalid(
            "checkpointed Actors require a streaming transport",
        ));
    }
    let image = record.content_id().map_err(Error::external)?;
    let current_bytes = canonical::encode(&store.history()?.current().signed_state()?)
        .map_err(Error::external)?
        .len();
    if current_bytes
        .saturating_add((budget.output_bytes as usize).saturating_mul(2))
        .saturating_add(2 * 1024 * 1024)
        > canonical::MAX_VALUE_BYTES
    {
        return Err(Error::Invalid(
            "Actor result cannot fit in one World response",
        ));
    }
    for (_, capability) in &imports {
        if let SpawnCapability::Read {
            content,
            ciphertext,
        } = capability
        {
            if *ciphertext {
                store.encoded_blob(*content)?;
            } else {
                store.open_blob(*content)?;
            }
        }
    }
    store.prepare_replay(call.call_id)?;
    let completed = (|| {
        let result = host.spawn(SpawnSpec {
            principal: peer,
            image: record,
            entrypoint: entrypoint.clone(),
            arguments,
            budget,
            imports,
            nonce: call
                .call_id
                .as_bytes()
                .try_into()
                .map_err(|_| Error::Invalid("legacy CallID"))?,
            checkpoint,
        })?;
        let replay = spawn_replay(&result.value, &result.receipts, result.checkpoint.as_ref())?;
        let replay = store.save_replay(
            call.call_id,
            &canonical::encode(&replay).map_err(Error::external)?,
        )?;
        let evidence = spawn_evidence(image, peer, &result, replay)?;
        let receipt = make_receipt(
            store.identity(),
            service_contract("spawn")?,
            store.history()?.current(),
            call,
            evidence.clone(),
        )?;
        let mut history = store.history()?.clone();
        let next = history
            .current()
            .record_receipt(store.identity(), receipt.clone())?;
        history.push(next)?;
        let outcome = spawn_result(&result, evidence, history.current().signed_state()?)?;
        let response = result_message(
            store,
            call.call_id,
            ResultOutcome::Ok(outcome),
            Vec::new(),
            Some(receipt.clone()),
            CommitState::Committed,
        )?;
        Message::Result(response.clone())
            .encode()
            .map_err(Error::external)?;
        store.commit_extension(history)?;
        println!(
            "SPAWNED peer={peer} image={image} actor={} entry={entrypoint} records={} receipt={} state={}",
            result.actor,
            result.receipts.len(),
            receipt.receipt_id().map_err(Error::external)?,
            state_id(store.history()?.current())?,
        );
        Ok(response)
    })();
    completed.map_err(|error| match error {
        Error::CommitAmbiguous(_) => error,
        _ => Error::CommitAmbiguous(format!(
            "Actor execution may have happened; retry only this CallID: {error}"
        )),
    })
}

fn replay_spawn(store: &PeerStore, peer: Id, call: &Call) -> Result<Option<ResultMessage>> {
    let fingerprint = call.retry_fingerprint().map_err(Error::external)?;
    let Some(receipt) = store
        .history()?
        .current()
        .activity
        .iter()
        .find(|receipt| {
            receipt.body().payload().as_array().is_some_and(|fields| {
                fields.len() == 3 && fields[1].as_bytes() == Some(call.call_id.as_bytes())
            })
        })
        .cloned()
    else {
        if store.has_replay(call.call_id) {
            return result_message(
                store,
                call.call_id,
                ResultOutcome::error(
                    "ambiguous",
                    Value::text("Call preparation survived without a World Receipt; not rerun"),
                )
                .map_err(Error::external)?,
                Vec::new(),
                None,
                CommitState::Ambiguous,
            )
            .map(Some);
        }
        return Ok(None);
    };
    let payload = array(receipt.body().payload(), 3, "malformed stored Call Receipt")?;
    let evidence = receipt.body().result();
    if receipt.body().contract() != service_contract("spawn")?
        || payload[2].as_bytes() != Some(&fingerprint)
        || Id::from_value(
            value_field(evidence, "requester")
                .ok_or(Error::Invalid("spawn evidence has no requester"))?,
            Some(IdKind::Principal),
        )
        .map_err(Error::external)?
            != peer
    {
        return Err(Error::Invalid("CallID was reused for another request"));
    }
    let restored = (|| {
        let replay = Id::from_value(
            value_field(evidence, "replay")
                .ok_or(Error::Invalid("spawn evidence has no replay commitment"))?,
            Some(IdKind::Content),
        )
        .map_err(Error::external)?;
        let bytes = store.open_replay(call.call_id, replay)?;
        let cached = canonical::decode(&bytes).map_err(Error::external)?;
        let fields = array(&cached, 4, "malformed Actor replay")?;
        if fields[0].as_u64() != Some(1) {
            return Err(Error::Invalid("unsupported Actor replay"));
        }
        let records = fields[2]
            .as_array()
            .ok_or(Error::Invalid("Actor replay has no Receipts"))?
            .iter()
            .map(|value| {
                let record = SignedRecord::decode(
                    value
                        .as_bytes()
                        .ok_or(Error::Invalid("Actor replay Receipt is not encoded"))?,
                )
                .map_err(Error::external)?;
                record.verify().map_err(Error::external)?;
                Ok(record)
            })
            .collect::<Result<Vec<_>>>()?;
        let checkpoint = match &fields[3] {
            Value::Null => None,
            value => Some(
                SignedRecord::decode(
                    value
                        .as_bytes()
                        .ok_or(Error::Invalid("Actor replay checkpoint is not encoded"))?,
                )
                .map_err(Error::external)?,
            ),
        };
        if let Some(record) = &checkpoint {
            record.verify().map_err(Error::external)?;
        }
        let result = SpawnResult {
            actor: Id::from_value(
                value_field(evidence, "actor")
                    .ok_or(Error::Invalid("spawn evidence has no ActorID"))?,
                Some(IdKind::Actor),
            )
            .map_err(Error::external)?,
            value: fields[1].clone(),
            receipts: records,
            checkpoint,
        };
        let image = Id::from_value(
            value_field(evidence, "image").ok_or(Error::Invalid("spawn evidence has no image"))?,
            Some(IdKind::Content),
        )
        .map_err(Error::external)?;
        if verify_spawn_evidence(
            evidence,
            image,
            peer,
            &result.value,
            &result.receipts,
            result.checkpoint.as_ref(),
        )? != replay
        {
            return Err(Error::Invalid("Actor replay commitment changed"));
        }
        spawn_result(
            &result,
            evidence.clone(),
            store.history()?.current().signed_state()?,
        )
    })();
    let outcome = match restored {
        Ok(value) => ResultOutcome::Ok(value),
        Err(error) => ResultOutcome::error(
            "committed",
            Value::text(format!("Call already committed; {error}")),
        )
        .map_err(Error::external)?,
    };
    result_message(
        store,
        call.call_id,
        outcome,
        Vec::new(),
        Some(receipt),
        CommitState::Committed,
    )
    .map(Some)
}

fn synchronize(
    store: &mut PeerStore,
    mesh: &mut MeshNode,
    socket: &mut TcpLink,
    server: Id,
    pairing_code: Option<&str>,
) -> Result<()> {
    if store.initialized()
        && !store
            .history()?
            .current()
            .admission
            .devices()
            .contains(&server)
    {
        return Err(Error::Invalid("server is not admitted to this World"));
    }
    let mut send_history = false;
    for _ in 0..2 {
        let arguments = Value::Array(vec![
            Value::from(3_u32),
            if store.initialized() {
                state_id(store.history()?.current())?.value()
            } else {
                Value::Null
            },
            if send_history {
                store.history()?.canonical()?
            } else {
                Value::Null
            },
            pairing_code.map(Value::text).unwrap_or(Value::Null),
        ]);
        let call = Call::new(
            call_id("join", store.identity().id(), &arguments)?,
            public_ref(),
            "join",
            arguments,
            Vec::new(),
            deadline()?,
        )
        .map_err(Error::external)?;
        let result = request(mesh, socket, call.clone())?;
        let fields = array(outcome(&result)?, 4, "malformed World synchronization")?;
        if fields[0].as_u64() != Some(2) {
            return Err(Error::Invalid("unsupported World synchronization"));
        }
        let world_key: [u8; 32] = fields[2]
            .as_bytes()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(Error::Invalid("World synchronization omitted its key"))?;
        let returned_state =
            Id::from_value(&fields[3], Some(IdKind::Content)).map_err(Error::external)?;
        if fields[1] != Value::Null {
            let history = WorldHistory::decode(&fields[1])?;
            if !history
                .current()
                .admission
                .devices()
                .contains(&store.identity().id())
            {
                return Err(Error::Invalid(
                    "synchronized World does not admit this peer",
                ));
            }
            if !store.initialized() {
                if history.current().owner != server {
                    return Err(Error::Invalid("first contact must be the World owner"));
                }
                store.initialize(world_key, history)?;
            } else {
                if store.world_key()? != world_key {
                    return Err(Error::Invalid("peer attempted to replace the World key"));
                }
                accept_history(store, history, server)?;
            }
        } else if !store.initialized() {
            return Err(Error::Invalid("first contact omitted World history"));
        } else if store.world_key()? != world_key {
            return Err(Error::Invalid("peer attempted to replace the World key"));
        }
        if let Some(receipt) = &result.receipt {
            verify_receipt(
                receipt,
                server,
                store.history()?.current().admission.contract(),
                &call,
                &store.identity().id().value(),
            )?;
        }
        if state_id(store.history()?.current())? == returned_state {
            return Ok(());
        }
        send_history = true;
    }
    Err(Error::Invalid("World synchronization did not converge"))
}

fn world_result(
    store: &PeerStore,
    call_id: CallId,
    receipt: Option<SignedRecord>,
    commit: CommitState,
    include_history: bool,
) -> Result<ResultMessage> {
    let value = Value::Array(vec![
        Value::from(2_u32),
        if include_history {
            store.history()?.canonical()?
        } else {
            Value::Null
        },
        Value::Bytes(store.world_key()?.to_vec()),
        state_id(store.history()?.current())?.value(),
    ]);
    result_message(
        store,
        call_id,
        ResultOutcome::Ok(value),
        Vec::new(),
        receipt,
        commit,
    )
}

fn result_message(
    store: &PeerStore,
    call_id: CallId,
    outcome: ResultOutcome,
    returned: Vec<Grant>,
    receipt: Option<SignedRecord>,
    commit: CommitState,
) -> Result<ResultMessage> {
    ResultMessage::new(
        call_id,
        outcome,
        returned,
        None,
        receipt,
        Distribution::new(
            Some(0),
            Freshness::Current,
            unix_millis()?,
            Some(store.identity().id()),
            Consistency::Causal,
            PartitionState::Connected,
            commit,
            Some(store.identity().id()),
        )
        .map_err(Error::external)?,
    )
    .map_err(Error::external)
}

fn error_result(store: &PeerStore, call_id: CallId, error: Error) -> Result<ResultMessage> {
    let commit = if matches!(error, Error::CommitAmbiguous(_)) {
        CommitState::Ambiguous
    } else {
        CommitState::NotCommitted
    };
    result_message(
        store,
        call_id,
        ResultOutcome::error("denied", Value::text(error.to_string())).map_err(Error::external)?,
        Vec::new(),
        None,
        commit,
    )
}

fn request(mesh: &mut MeshNode, socket: &mut TcpLink, call: Call) -> Result<ResultMessage> {
    let expected = call.call_id;
    socket
        .send(mesh, CHANNEL, Message::Call(call))
        .map_err(Error::external)?;
    let received = socket.receive(mesh).map_err(Error::external)?;
    if received.channel() != CHANNEL {
        return Err(Error::Invalid("C9P result used the wrong channel"));
    }
    let Message::Result(result) = received.into_message() else {
        return Err(Error::Invalid("World endpoint did not return a Result"));
    };
    if result.call_id != expected {
        return Err(Error::Invalid("World Result changed its CallID"));
    }
    if let ResultOutcome::Error { code, details } = &result.outcome {
        return Err(Error::External(format!(
            "{code}: {}",
            details.as_text().unwrap_or("remote call failed")
        )));
    }
    Ok(result)
}

fn outcome(result: &ResultMessage) -> Result<&Value> {
    match &result.outcome {
        ResultOutcome::Ok(value) => Ok(value),
        ResultOutcome::Error { .. } => Err(Error::Invalid("remote Call failed")),
    }
}

fn connect(store: &PeerStore, address: &str) -> Result<(MeshNode, TcpLink, Id)> {
    let mut stream = TcpStream::connect(address)?;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
    stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT))?;
    let mut nonce = [0_u8; 32];
    OsRng.fill_bytes(&mut nonce);
    let offer = PairingOffer::create(store.identity(), nonce).map_err(Error::external)?;
    send_plain(&mut stream, &offer.encode().map_err(Error::external)?)?;
    let remote = PairingOffer::decode(&receive_plain(&mut stream)?).map_err(Error::external)?;
    let peer = remote.principal;
    let mut mesh = MeshNode::new(store.mesh_identity()?);
    mesh.accept_pairing(remote).map_err(Error::external)?;
    let mut socket = TcpLink::new(stream, peer).map_err(Error::external)?;
    socket
        .authenticate_initiator(&mut mesh)
        .map_err(Error::external)?;
    let stream = socket.into_inner();
    stream.set_read_timeout(Some(RESULT_TIMEOUT))?;
    stream.set_write_timeout(Some(SERVER_IDLE_TIMEOUT))?;
    let socket = TcpLink::new(stream, peer).map_err(Error::external)?;
    Ok((mesh, socket, peer))
}

fn connect_expected(
    store: &PeerStore,
    address: &str,
    expected: Option<Id>,
) -> Result<(MeshNode, TcpLink, Id)> {
    let connected = connect(store, address)?;
    if expected.is_some_and(|expected| expected != connected.2) {
        return Err(Error::Invalid(
            "pool endpoint authenticated as a different host",
        ));
    }
    Ok(connected)
}

fn accept(store: &PeerStore, mut stream: TcpStream) -> Result<(MeshNode, TcpLink, Id)> {
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
    stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT))?;
    let remote = PairingOffer::decode(&receive_plain(&mut stream)?).map_err(Error::external)?;
    let peer = remote.principal;
    let mut nonce = [0_u8; 32];
    OsRng.fill_bytes(&mut nonce);
    let offer = PairingOffer::create(store.identity(), nonce).map_err(Error::external)?;
    send_plain(&mut stream, &offer.encode().map_err(Error::external)?)?;
    let mut mesh = MeshNode::new(store.mesh_identity()?);
    mesh.accept_pairing(remote).map_err(Error::external)?;
    let mut socket = TcpLink::new(stream, peer).map_err(Error::external)?;
    socket
        .authenticate_responder(&mut mesh)
        .map_err(Error::external)?;
    let stream = socket.into_inner();
    stream.set_read_timeout(Some(SERVER_IDLE_TIMEOUT))?;
    stream.set_write_timeout(Some(SERVER_IDLE_TIMEOUT))?;
    let socket = TcpLink::new(stream, peer).map_err(Error::external)?;
    Ok((mesh, socket, peer))
}

fn send_plain(stream: &mut TcpStream, bytes: &[u8]) -> Result<()> {
    if bytes.is_empty() || bytes.len() > MAX_PAIRING_FRAME {
        return Err(Error::Invalid("invalid pairing frame"));
    }
    stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
    stream.write_all(bytes)?;
    stream.flush()?;
    Ok(())
}

fn receive_plain(stream: &mut TcpStream) -> Result<Vec<u8>> {
    let mut length = [0_u8; 4];
    stream.read_exact(&mut length)?;
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 || length > MAX_PAIRING_FRAME {
        return Err(Error::Invalid("invalid pairing frame"));
    }
    let mut bytes = vec![0_u8; length];
    stream.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn initial_world(owner: &Identity, objective: &str) -> Result<WorldRun> {
    let session = Id::derive(
        IdKind::Object,
        "c9-world-shell-session",
        1,
        &Value::Array(vec![owner.id().value(), Value::text(objective)]),
    )
    .map_err(Error::external)?;
    let session_contract = derived(IdKind::Contract, "session")?;
    let world_contract = WorldService::new()
        .map_err(Error::external)?
        .contract()
        .id();
    let world = World::new(session, world_contract).map_err(Error::external)?;
    let event = owner
        .sign(
            world
                .event_body(
                    [],
                    EventDraft::new(
                        owner.id(),
                        1,
                        Operation::SetMetadata(Value::Array(vec![
                            Value::text(objective),
                            Value::Null,
                            Value::Array(vec![Value::text("durable-peer")]),
                            Value::Null,
                            Value::Map(vec![]),
                        ])),
                    ),
                )
                .map_err(Error::external)?,
        )
        .map_err(Error::external)?;
    let admission = Admission::issue(
        owner,
        session_contract,
        session,
        objective,
        [owner.id()],
        domain_hash("c9-world-shell-admission", 1, &session.value()).map_err(Error::external)?,
    )?;
    WorldRun::new(
        owner,
        session,
        admission,
        vec![event],
        Id::derive(IdKind::Object, "c9-world-shell-data", 1, &session.value())
            .map_err(Error::external)?,
        BTreeSet::from([owner.id()]),
    )
}

fn accept_history(store: &mut PeerStore, remote: WorldHistory, server: Id) -> Result<()> {
    if !remote.current().admission.devices().contains(&server) {
        return Err(Error::Invalid(
            "remote history is not authored by an admitted server",
        ));
    }
    let mut merged = store.history()?.clone();
    if merged.reconcile(&remote)? {
        store.commit(merged)?;
    }
    Ok(())
}

fn accept_run(store: &mut PeerStore, remote: WorldRun, receipt: &SignedRecord) -> Result<()> {
    let current = store.history()?.current();
    if current.activity.contains(receipt) {
        if current.signed_state()? != remote.signed_state()? {
            return Err(Error::Invalid("replayed spawn changed current World state"));
        }
        return Ok(());
    }
    if receipt.body().parents() != [state_id(current)?]
        || current.verify_receipt_successor(&remote, receipt).is_err()
    {
        return Err(Error::Invalid(
            "spawn successor is not bound to its Receipt",
        ));
    }
    let mut history = store.history()?.clone();
    history.push(remote)?;
    store.commit_extension(history)
}

fn make_receipt(
    identity: &Identity,
    contract: Id,
    run: &WorldRun,
    call: &Call,
    result: Value,
) -> Result<SignedRecord> {
    identity
        .sign(
            RecordBody::new(
                [state_id(run)?],
                contract,
                identity.id(),
                "receipt",
                Value::Array(vec![
                    Value::from(1_u32),
                    Value::Bytes(call.call_id.as_bytes().to_vec()),
                    Value::Bytes(call.retry_fingerprint().map_err(Error::external)?.to_vec()),
                ]),
                result,
            )
            .map_err(Error::external)?,
        )
        .map_err(Error::external)
}

fn verify_receipt(
    receipt: &SignedRecord,
    author: Id,
    contract: Id,
    call: &Call,
    result: &Value,
) -> Result<()> {
    receipt.verify().map_err(Error::external)?;
    receipt.receipt_id().map_err(Error::external)?;
    let expected = Value::Array(vec![
        Value::from(1_u32),
        Value::Bytes(call.call_id.as_bytes().to_vec()),
        Value::Bytes(call.retry_fingerprint().map_err(Error::external)?.to_vec()),
    ]);
    if receipt.body().author() != author
        || receipt.body().contract() != contract
        || receipt.body().operation() != "receipt"
        || receipt.body().payload() != &expected
        || receipt.body().result() != result
    {
        return Err(Error::Invalid("Receipt is not bound to the exact Call"));
    }
    Ok(())
}

fn service_contract(name: &str) -> Result<Id> {
    derived(IdKind::Contract, name)
}

fn status_name(status: PutStatus) -> &'static str {
    match status {
        PutStatus::Stored => "stored",
        PutStatus::AlreadyPresent => "already-present",
        PutStatus::Repaired => "repaired",
    }
}

fn content_id(text: &str) -> Result<Id> {
    let digest = text
        .strip_prefix("content:")
        .filter(|digest| digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .ok_or(Error::Invalid("expected content:<64 hex digits>"))?;
    let mut bytes = [0_u8; 35];
    bytes[..3].copy_from_slice(&[IdKind::Content as u8, 1, 32]);
    for (index, byte) in bytes[3..].iter_mut().enumerate() {
        *byte = u8::from_str_radix(&digest[index * 2..index * 2 + 2], 16)
            .map_err(|_| Error::Invalid("invalid ContentID"))?;
    }
    Id::from_bytes(bytes).map_err(Error::external)
}

fn things(store: &PeerStore) -> Result<BTreeMap<String, Id>> {
    let mut things = BTreeMap::new();
    for receipt in &store.history()?.current().activity {
        if receipt.body().contract() != service_contract("spawn")?
            || receipt.body().operation() != "receipt"
        {
            continue;
        }
        let evidence = receipt.body().result();
        let Some(completion) = value_field(evidence, "summary")
            .filter(|value| **value != Value::Null)
            .or_else(|| value_field(evidence, "value"))
        else {
            continue;
        };
        let Ok(result) = successful_call(completion) else {
            continue;
        };
        let Some(name) = value_field(result, "name").and_then(Value::as_text) else {
            continue;
        };
        if value_field(result, "status")
            .and_then(Value::as_text)
            .is_none()
        {
            continue;
        }
        let Some(value) = value_field(result, "content") else {
            continue;
        };
        if let Ok(content) = Id::from_value(value, Some(IdKind::Content)) {
            things.insert(name.to_owned(), content);
        }
    }
    Ok(things)
}

fn resolve_content(store: &PeerStore, name_or_id: &str) -> Result<Id> {
    if name_or_id.starts_with("content:") {
        return content_id(name_or_id);
    }
    things(store)?
        .get(name_or_id)
        .copied()
        .ok_or(Error::Invalid("unknown Thing; use `c9 status`"))
}

fn print_history(store: &PeerStore) -> Result<()> {
    let activity = &store.history()?.current().activity;
    if activity.is_empty() {
        println!("No consequential actions yet.");
    } else {
        for receipt in activity {
            println!(
                "{}",
                short_id(receipt.receipt_id().map_err(Error::external)?)
            );
        }
    }
    Ok(())
}

fn shell_words(line: &str) -> Result<Vec<String>> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    for character in line.trim().chars() {
        match (quote, character) {
            (Some(expected), actual) if actual == expected => quote = None,
            (Some(_), actual) => word.push(actual),
            (None, '"' | '\'') => quote = Some(character),
            (None, actual) if actual.is_whitespace() => {
                if !word.is_empty() {
                    words.push(std::mem::take(&mut word));
                }
            }
            (None, actual) => word.push(actual),
        }
    }
    if quote.is_some() {
        return Err(Error::Invalid("unterminated quoted shell argument"));
    }
    if !word.is_empty() {
        words.push(word);
    }
    Ok(words)
}

fn world_ref(session: Id) -> Result<RemoteRef> {
    Ok(RemoteRef::from_bytes(
        domain_hash("c9-world-remote-ref", 1, &session.value()).map_err(Error::external)?,
    ))
}

fn public_ref() -> RemoteRef {
    RemoteRef::from_bytes([0_u8; 32])
}

fn call_id(domain: &str, principal: Id, arguments: &Value) -> Result<CallId> {
    Ok(CallId::from_bytes(
        domain_hash(
            "c9-world-shell-call",
            1,
            &Value::Array(vec![
                Value::text(domain),
                principal.value(),
                arguments.clone(),
            ]),
        )
        .map_err(Error::external)?,
    ))
}

fn state_id(run: &WorldRun) -> Result<Id> {
    Id::derive(
        IdKind::Content,
        "c9-world-shell-state",
        1,
        &run.signed_state()?,
    )
    .map_err(Error::external)
}

fn derived(kind: IdKind, label: &str) -> Result<Id> {
    Id::derive(kind, "c9-world-shell", 1, &Value::text(label)).map_err(Error::external)
}

fn deadline() -> Result<Option<u64>> {
    Ok(Some(
        unix_millis()?
            .checked_add(LEASE_SECONDS * 1_000)
            .ok_or(Error::Invalid("deadline overflow"))?,
    ))
}

fn unix_millis() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis().min(u128::from(u64::MAX)) as u64)
        .map_err(Error::external)
}

fn array<'a>(value: &'a Value, length: usize, message: &'static str) -> Result<&'a [Value]> {
    value
        .as_array()
        .filter(|values| values.len() == length)
        .ok_or(Error::Invalid(message))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spawn_retry_is_exact_bounded_and_receipt_bound() {
        let root = std::env::temp_dir().join(format!(
            "c9-world-call-retry-{}-{}",
            std::process::id(),
            unix_millis().unwrap()
        ));
        let mut store = PeerStore::open(root.join("server")).unwrap();
        let run = initial_world(store.identity(), "exact retry").unwrap();
        let session = run.session;
        let key = [7_u8; 32];
        store
            .initialize(key, WorldHistory::new(run).unwrap())
            .unwrap();
        let before = store.history().unwrap().clone();
        let peer = store.identity().id();
        let capability = SpawnCapability::Compute {
            backend: "cpu".into(),
        };
        let image = adapter_image(&store, "retry-compute", &capability, "submit").unwrap();
        let arguments = value_map([
            ("backend", Value::text("cpu")),
            ("elements", Value::from(1_024_u64)),
            ("rounds", Value::from(1_u64)),
            ("seed", Value::from(7_u64)),
        ]);
        let make_call = |id, output| {
            Call::new(
                CallId::from_bytes([id; 32]),
                world_ref(session).unwrap(),
                "spawn",
                encode_spawn(
                    &image,
                    "main",
                    arguments.clone(),
                    Budget::new(32, 1024 * 1024, 1, output),
                    &[("resource".into(), capability.clone())],
                    false,
                )
                .unwrap(),
                Vec::new(),
                None,
            )
            .unwrap()
        };
        let call = store.prepare_spawn(make_call(42, 16 * 1024)).unwrap();
        let pending = root.join("server").join("spawn.pending");
        fs::rename(&pending, pending.with_extension("pending.next")).unwrap();
        drop(store);
        let mut store = PeerStore::open(root.join("server")).unwrap();
        let recovered = store.prepare_spawn(make_call(47, 16 * 1024)).unwrap();
        let encoded_call = |call: &Call| Message::Call(call.clone()).encode().unwrap();
        assert_eq!(encoded_call(&recovered), encoded_call(&call));
        assert!(pending.exists());
        let mut host =
            SpawnHost::open(root.join("server"), store.mesh_identity().unwrap()).unwrap();
        let first = submit_spawn(&mut store, &mut host, peer, &call).unwrap();
        let committed = store.history().unwrap().current().clone();
        drop(store);

        // The first reply was lost. A restarted requester must retain the exact
        // invocation ID and reject unrelated work until that Call is reconciled.
        let mut store = PeerStore::open(root.join("server")).unwrap();
        let mut conflict = make_call(48, 16 * 1024);
        conflict.arguments = Value::Null;
        assert!(store.prepare_spawn(conflict).is_err());
        let retried = store.prepare_spawn(make_call(49, 16 * 1024)).unwrap();
        assert_eq!(encoded_call(&retried), encoded_call(&call));
        let replay = submit_spawn(&mut store, &mut host, peer, &retried).unwrap();
        let encoded = |outcome: &ResultOutcome| match outcome {
            ResultOutcome::Ok(value) => canonical::encode(value).unwrap(),
            ResultOutcome::Error { .. } => panic!("expected successful test Call"),
        };
        assert_eq!(encoded(&replay.outcome), encoded(&first.outcome));
        assert_eq!(
            replay.receipt.as_ref().unwrap().receipt_id().unwrap(),
            first.receipt.as_ref().unwrap().receipt_id().unwrap()
        );
        assert_eq!(
            state_id(store.history().unwrap().current()).unwrap(),
            state_id(&committed).unwrap()
        );
        assert!(store.pending_spawn().unwrap().is_some());
        store.finish_spawn().unwrap();
        assert!(store.pending_spawn().unwrap().is_none());
        let mut conflict = call.clone();
        conflict.arguments = Value::Null;
        assert!(submit_spawn(&mut store, &mut host, peer, &conflict).is_err());

        let receipt = first.receipt.as_ref().unwrap();
        let mut client = PeerStore::open(root.join("client")).unwrap();
        client.initialize(key, before.clone()).unwrap();
        let ResultOutcome::Ok(first_value) = &first.outcome else {
            unreachable!()
        };
        let fields = array(first_value, 6, "test spawn result").unwrap();
        let replay_id = Id::from_value(
            value_field(&fields[4], "replay").unwrap(),
            Some(IdKind::Content),
        )
        .unwrap();
        let saved = client
            .save_replay(
                call.call_id,
                &canonical::encode(&Value::Array(fields[..4].to_vec())).unwrap(),
            )
            .unwrap();
        assert_eq!(saved, replay_id);
        accept_run(&mut client, committed.clone(), receipt).unwrap();
        assert!(client.open_replay(call.call_id, replay_id).is_ok());
        let mut failover_host =
            SpawnHost::open(root.join("client"), client.mesh_identity().unwrap()).unwrap();
        let failover = submit_spawn(&mut client, &mut failover_host, peer, &call).unwrap();
        assert_eq!(encoded(&failover.outcome), encoded(&first.outcome));
        assert_eq!(failover.receipt, first.receipt);
        let wrong = make_receipt(
            store.identity(),
            service_contract("spawn").unwrap(),
            before.current(),
            &make_call(43, 16 * 1024),
            Value::Null,
        )
        .unwrap();
        let mut victim = PeerStore::open(root.join("victim")).unwrap();
        victim.initialize(key, before).unwrap();
        assert!(accept_run(&mut victim, committed, &wrong).is_err());

        let activity = store.history().unwrap().current().activity.len();
        let prepared = make_call(46, 16 * 1024);
        store
            .save_replay(
                prepared.call_id,
                &canonical::encode(&Value::Array(fields[..4].to_vec())).unwrap(),
            )
            .unwrap();
        let blocked = submit_spawn(&mut store, &mut host, peer, &prepared).unwrap();
        assert!(matches!(blocked.outcome, ResultOutcome::Error { .. }));
        assert_eq!(blocked.distribution.commit, CommitState::Ambiguous);
        assert_eq!(store.history().unwrap().current().activity.len(), activity);
        let echo = PortableImage::new(
            "echo-large",
            [("main", 0)],
            [],
            None,
            vec![Instruction::Argument, Instruction::Return],
        )
        .unwrap()
        .sign(store.identity(), image_contract_id().unwrap(), [])
        .unwrap();
        let large_call = Call::new(
            CallId::from_bytes([45; 32]),
            world_ref(session).unwrap(),
            "spawn",
            encode_spawn(
                &echo,
                "main",
                Value::Bytes(vec![9; 8 * 1024]),
                Budget::new(32, 1024 * 1024, 0, 16 * 1024),
                &[],
                false,
            )
            .unwrap(),
            Vec::new(),
            None,
        )
        .unwrap();
        let large = submit_spawn(&mut store, &mut host, peer, &large_call).unwrap();
        let ResultOutcome::Ok(value) = &large.outcome else {
            unreachable!()
        };
        assert_eq!(
            value_field(&array(value, 6, "test result").unwrap()[4], "summary"),
            Some(&Value::Null)
        );
        let large_state = store.history().unwrap().current().clone();
        let large_replay = submit_spawn(&mut store, &mut host, peer, &large_call).unwrap();
        assert_eq!(encoded(&large_replay.outcome), encoded(&large.outcome));
        assert_eq!(large_replay.receipt, large.receipt);
        assert_eq!(store.history().unwrap().current(), &large_state);
        assert!(
            submit_spawn(
                &mut store,
                &mut host,
                peer,
                &make_call(44, canonical::MAX_VALUE_BYTES as u64),
            )
            .is_err()
        );
        assert_eq!(
            store.history().unwrap().current().activity.len(),
            activity + 1
        );
        drop(host);
        std::fs::remove_dir_all(root).unwrap();
    }
}
