//! One durable World shared through C9-Min's authenticated encrypted C9P link.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use c9_min::{
    canonical::Value,
    contract::Consistency,
    grant::{Grant, GrantAuthority},
    handle::{Evidence, RevocationClass, Scope, Transfer},
    id::{Id, IdKind, domain_hash},
    identity::PairingOffer,
    mesh::{MeshNode, SocketError, TcpLink},
    protocol::{
        Call, CommitState, Distribution, Freshness, Message, PartitionState, RemoteRef,
        ResultMessage, ResultOutcome,
    },
    provider::PutStatus,
    record::{Identity, RecordBody, SignedRecord},
    remote::reference_for_grant,
    store::CallId,
};
use c9_world_elegant::{EventDraft, Operation, World, WorldService};
use rand::{RngCore, rngs::OsRng};

use crate::{
    Admission, Error, Lifecycle, Result, WorldRun,
    durable::{PeerStore, WorldHistory},
};

const CHANNEL: u64 = 9;
const LEASE_SECONDS: u64 = 300;
const CLOCK_SKEW_SECONDS: u64 = 5;
const MAX_PAIRING_FRAME: usize = 4 * 1024;

pub fn serve(address: &str, objective: &str, once: bool) -> Result<()> {
    let root = ephemeral("serve");
    let result = serve_at(&root, address, Some(objective), once);
    let _ = fs::remove_dir_all(root);
    result
}

pub fn join(address: &str) -> Result<()> {
    let root = ephemeral("join");
    let result = join_at(&root, address);
    let _ = fs::remove_dir_all(root);
    result
}

pub fn compute(address: &str, backend: &str, elements: u32, rounds: u32, seed: u32) -> Result<()> {
    let root = ephemeral("compute");
    let result = compute_at(&root, address, backend, elements, rounds, seed);
    let _ = fs::remove_dir_all(root);
    result
}

/// Create or resume one durable peer. The first invocation requires an objective.
pub fn serve_at(
    root: impl AsRef<Path>,
    address: &str,
    objective: Option<&str>,
    once: bool,
) -> Result<()> {
    let mut store = PeerStore::open(root)?;
    if !store.initialized() {
        let objective = objective.ok_or(Error::Invalid(
            "a new peer requires an objective; use start, not resume",
        ))?;
        let run = initial_world(store.identity(), objective)?;
        let mut world_key = [0_u8; 32];
        OsRng.fill_bytes(&mut world_key);
        store.initialize(world_key, WorldHistory::new(run)?)?;
    }
    let listener = TcpListener::bind(address)?;
    println!(
        "READY address={} peer={} session={} state={} epoch={}",
        listener.local_addr()?,
        store.identity().id(),
        store.history()?.current().session,
        state_id(store.history()?.current())?,
        store.history()?.current().epoch,
    );
    for stream in listener.incoming() {
        match stream
            .map_err(Error::from)
            .and_then(|stream| serve_peer(&mut store, stream))
        {
            Ok(()) if once => break,
            Ok(()) => {}
            Err(error) if !once => eprintln!("REJECTED {error}"),
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

pub fn join_at(root: impl AsRef<Path>, address: &str) -> Result<()> {
    let mut store = PeerStore::open(root)?;
    let (mut mesh, mut socket, server) = connect(&store, address)?;
    synchronize(&mut store, &mut mesh, &mut socket, server)?;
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

pub fn status_at(root: impl AsRef<Path>) -> Result<()> {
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

pub fn put_at(root: impl AsRef<Path>, address: &str, input: impl AsRef<Path>) -> Result<()> {
    let plaintext = fs::read(input)?;
    let mut store = PeerStore::open(root)?;
    let (mut mesh, mut socket, server) = connect(&store, address)?;
    synchronize(&mut store, &mut mesh, &mut socket, server)?;
    let (id, encoded) = store.seal_blob(&plaintext)?;
    let encoded_bytes = encoded.len();
    let grant = storage_handle(&store, &mut mesh, &mut socket, server, "put_blob", id)?;
    let arguments = Value::Array(vec![
        Value::from(1_u32),
        id.value(),
        Value::Bytes(encoded.clone()),
    ]);
    let call = Call::new(
        call_id("put-blob", store.identity().id(), &arguments)?,
        reference_for_grant(store.identity().id(), &grant).map_err(Error::external)?,
        "put_blob",
        arguments,
        Vec::new(),
        None,
    )
    .map_err(Error::external)?;
    let response = request(&mut mesh, &mut socket, call.clone())?;
    let fields = array(outcome(&response)?, 3, "malformed storage result")?;
    let result = storage_result(
        &fields[1],
        "store",
        id,
        encoded_bytes,
        store.identity().id(),
    )?;
    let receipt = response
        .receipt
        .as_ref()
        .ok_or(Error::Invalid("storage write has no Receipt"))?;
    verify_receipt(receipt, server, storage_contract()?, &call, &fields[1])?;
    accept_history(&mut store, WorldHistory::decode(&fields[2])?, server)?;
    store.put_blob(id, &encoded)?;
    println!(
        "STORED content={id} bytes={} status={} receipt={} state={}",
        plaintext.len(),
        result,
        receipt.receipt_id().map_err(Error::external)?,
        state_id(store.history()?.current())?,
    );
    Ok(())
}

pub fn fetch_at(root: impl AsRef<Path>, address: &str, content: &str) -> Result<()> {
    let id = content_id(content)?;
    let mut store = PeerStore::open(root)?;
    let (mut mesh, mut socket, server) = connect(&store, address)?;
    synchronize(&mut store, &mut mesh, &mut socket, server)?;
    let grant = storage_handle(&store, &mut mesh, &mut socket, server, "fetch_blob", id)?;
    let arguments = Value::Array(vec![Value::from(1_u32), id.value()]);
    let call = Call::new(
        call_id("fetch-blob", store.identity().id(), &arguments)?,
        reference_for_grant(store.identity().id(), &grant).map_err(Error::external)?,
        "fetch_blob",
        arguments,
        Vec::new(),
        None,
    )
    .map_err(Error::external)?;
    let response = request(&mut mesh, &mut socket, call.clone())?;
    let fields = array(outcome(&response)?, 4, "malformed storage disclosure")?;
    let encoded = fields[1]
        .as_bytes()
        .ok_or(Error::Invalid("storage response omitted ciphertext"))?;
    storage_result(
        &fields[2],
        "disclose",
        id,
        encoded.len(),
        store.identity().id(),
    )?;
    let receipt = response
        .receipt
        .as_ref()
        .ok_or(Error::Invalid("storage disclosure has no Receipt"))?;
    verify_receipt(receipt, server, storage_contract()?, &call, &fields[2])?;
    store.verify_blob(id, encoded)?;
    accept_history(&mut store, WorldHistory::decode(&fields[3])?, server)?;
    let status = store.put_blob(id, encoded)?;
    println!(
        "FETCHED content={id} status={} receipt={} state={}",
        status_name(status),
        receipt.receipt_id().map_err(Error::external)?,
        state_id(store.history()?.current())?,
    );
    Ok(())
}

pub fn read_at(root: impl AsRef<Path>, content: &str, output: impl AsRef<Path>) -> Result<()> {
    let store = PeerStore::open(root)?;
    let bytes = store.open_blob(content_id(content)?)?;
    fs::write(output, &bytes)?;
    println!("READ content={content} bytes={}", bytes.len());
    Ok(())
}

fn storage_handle(
    store: &PeerStore,
    mesh: &mut MeshNode,
    socket: &mut TcpLink,
    server: Id,
    operation: &str,
    id: Id,
) -> Result<Grant> {
    let arguments = Value::Array(vec![Value::from(1_u32), Value::text(operation), id.value()]);
    let call = Call::new(
        call_id("open-storage", store.identity().id(), &arguments)?,
        world_ref(store.history()?.current().session)?,
        "open_storage",
        arguments,
        Vec::new(),
        deadline()?,
    )
    .map_err(Error::external)?;
    let result = request(mesh, socket, call)?;
    let grant = result
        .returned
        .first()
        .filter(|_| result.returned.len() == 1)
        .ok_or(Error::Invalid("storage service returned no Handle"))?
        .clone();
    verify_storage_grant(
        &grant,
        store.history()?.current(),
        store.identity().id(),
        server,
        operation,
        id,
    )?;
    Ok(grant)
}

pub fn compute_at(
    root: impl AsRef<Path>,
    address: &str,
    backend: &str,
    elements: u32,
    rounds: u32,
    seed: u32,
) -> Result<()> {
    crate::compute::validate(backend, elements, rounds)?;
    let mut store = PeerStore::open(root)?;
    let (mut mesh, mut socket, server) = connect(&store, address)?;
    synchronize(&mut store, &mut mesh, &mut socket, server)?;

    let open_args = Value::Array(vec![Value::from(1_u32), Value::text(backend)]);
    let open = call_id("open-compute", store.identity().id(), &open_args)?;
    let open_call = Call::new(
        open,
        world_ref(store.history()?.current().session)?,
        "open_compute",
        open_args,
        Vec::new(),
        deadline()?,
    )
    .map_err(Error::external)?;
    let opened = request(&mut mesh, &mut socket, open_call)?;
    let grant = opened
        .returned
        .first()
        .filter(|_| opened.returned.len() == 1)
        .ok_or(Error::Invalid("compute service returned no Handle"))?
        .clone();
    verify_grant(
        &grant,
        store.history()?.current(),
        store.identity().id(),
        server,
        backend,
    )?;

    let arguments = submit_value(&grant, backend, elements, rounds, seed)?;
    let submitted = call_id("submit-compute", store.identity().id(), &arguments)?;
    let submitted_call = Call::new(
        submitted,
        reference_for_grant(store.identity().id(), &grant).map_err(Error::external)?,
        "submit",
        arguments,
        Vec::new(),
        deadline()?,
    )
    .map_err(Error::external)?;
    let result = request(&mut mesh, &mut socket, submitted_call.clone())?;
    let fields = array(outcome(&result)?, 3, "malformed compute result")?;
    if fields[0].as_u64() != Some(1) {
        return Err(Error::Invalid("unsupported compute result"));
    }
    let history = WorldHistory::decode(&fields[2])?;
    accept_history(&mut store, history, server)?;
    let receipt = result
        .receipt
        .as_ref()
        .ok_or(Error::Invalid("compute result has no Receipt"))?;
    verify_receipt(
        receipt,
        server,
        grant.contract(),
        &submitted_call,
        &fields[1],
    )?;
    let (device, digest, micros) =
        crate::compute::verify_result(&fields[1], backend, elements, rounds)?;
    println!(
        "COMPUTED lease=exclusive backend={backend} device={device:?} elements={elements} rounds={rounds} duration_us={micros} digest={digest} receipt={} state={}",
        receipt.receipt_id().map_err(Error::external)?,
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
    synchronize(&mut store, &mut mesh, &mut socket, server)?;

    let open_args = Value::Array(vec![Value::from(1_u32), image.value()]);
    let opened_call = Call::new(
        call_id("open-actor", store.identity().id(), &open_args)?,
        world_ref(store.history()?.current().session)?,
        "open_actor",
        open_args,
        Vec::new(),
        deadline()?,
    )
    .map_err(Error::external)?;
    let opened = request(&mut mesh, &mut socket, opened_call)?;
    let grant = opened
        .returned
        .first()
        .filter(|_| opened.returned.len() == 1)
        .ok_or(Error::Invalid("Actor service returned no Handle"))?
        .clone();
    verify_actor_grant(
        &grant,
        store.history()?.current(),
        store.identity().id(),
        server,
        image,
    )?;

    let arguments = actor_value(&grant, &record, entrypoint, Value::text(argument))?;
    let call = Call::new(
        call_id("submit-actor", store.identity().id(), &arguments)?,
        reference_for_grant(store.identity().id(), &grant).map_err(Error::external)?,
        "submit",
        arguments,
        Vec::new(),
        deadline()?,
    )
    .map_err(Error::external)?;
    let result = request(&mut mesh, &mut socket, call.clone())?;
    let fields = array(outcome(&result)?, 3, "malformed Actor result")?;
    if fields[0].as_u64() != Some(1) {
        return Err(Error::Invalid("unsupported Actor result"));
    }
    accept_history(&mut store, WorldHistory::decode(&fields[2])?, server)?;
    let receipt = result
        .receipt
        .as_ref()
        .ok_or(Error::Invalid("Actor result has no Receipt"))?;
    verify_receipt(receipt, server, grant.contract(), &call, &fields[1])?;
    println!(
        "ACTOR image={image} entry={entrypoint} result={:?} receipt={} state={}",
        fields[1],
        receipt.receipt_id().map_err(Error::external)?,
        state_id(store.history()?.current())?,
    );
    Ok(())
}

fn serve_peer(store: &mut PeerStore, stream: TcpStream) -> Result<()> {
    let (mut mesh, mut socket, peer) = accept(store, stream)?;
    let mut grants = BTreeMap::new();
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
        let response = match dispatch(store, peer, &call, &mut grants) {
            Ok(response) => response,
            Err(error) => error_result(store, call_id, error)?,
        };
        socket
            .send(&mut mesh, CHANNEL, Message::Result(response))
            .map_err(Error::external)?;
    }
}

fn dispatch(
    store: &mut PeerStore,
    peer: Id,
    call: &Call,
    grants: &mut BTreeMap<RemoteRef, Grant>,
) -> Result<ResultMessage> {
    match call.verb.as_str() {
        "join" => admit_or_sync(store, peer, call),
        "open_storage" => open_storage(store, peer, call, grants),
        "put_blob" => put_blob(store, peer, call, grants),
        "fetch_blob" => fetch_blob(store, peer, call, grants),
        "open_compute" => open_compute(store, peer, call, grants),
        "open_actor" => open_actor(store, peer, call, grants),
        "submit" => {
            let contract = grants
                .get(&call.handle)
                .ok_or(Error::Invalid("Call has no live Handle"))?
                .contract();
            if contract == compute_contract()? {
                submit_compute(store, peer, call, grants)
            } else if contract == actor_contract()? {
                submit_actor(store, peer, call, grants)
            } else {
                Err(Error::Invalid("unknown submitted Handle Contract"))
            }
        }
        _ => Err(Error::Invalid("unsupported World verb")),
    }
}

fn put_blob(
    store: &mut PeerStore,
    peer: Id,
    call: &Call,
    grants: &mut BTreeMap<RemoteRef, Grant>,
) -> Result<ResultMessage> {
    let fields = array(&call.arguments, 3, "malformed storage write")?;
    let id = Id::from_value(&fields[1], Some(IdKind::Content)).map_err(Error::external)?;
    take_storage_grant(store, peer, call, grants, "put_blob", id)?;
    let encoded = fields[2]
        .as_bytes()
        .ok_or(Error::Invalid("storage write omitted ciphertext"))?;
    if !store.history()?.can_append() {
        return Err(Error::Invalid("World history is full"));
    }
    let status = store.put_blob(id, encoded)?;
    let effect = storage_effect("store", id, encoded.len(), status_name(status), peer);
    let (receipt, effect) = storage_receipt(store, call, effect)?;
    result_message(
        store,
        call.call_id,
        ResultOutcome::Ok(Value::Array(vec![
            Value::from(1_u32),
            effect,
            store.history()?.canonical()?,
        ])),
        Vec::new(),
        Some(receipt),
        CommitState::Committed,
    )
}

fn fetch_blob(
    store: &mut PeerStore,
    peer: Id,
    call: &Call,
    grants: &mut BTreeMap<RemoteRef, Grant>,
) -> Result<ResultMessage> {
    let fields = array(&call.arguments, 2, "malformed storage fetch")?;
    let id = Id::from_value(&fields[1], Some(IdKind::Content)).map_err(Error::external)?;
    take_storage_grant(store, peer, call, grants, "fetch_blob", id)?;
    if !store.history()?.can_append() {
        return Err(Error::Invalid("World history is full"));
    }
    let encoded = store.encoded_blob(id)?;
    let effect = storage_effect("disclose", id, encoded.len(), "released", peer);
    let (receipt, effect) = storage_receipt(store, call, effect)?;
    result_message(
        store,
        call.call_id,
        ResultOutcome::Ok(Value::Array(vec![
            Value::from(1_u32),
            Value::Bytes(encoded),
            effect,
            store.history()?.canonical()?,
        ])),
        Vec::new(),
        Some(receipt),
        CommitState::Committed,
    )
}

fn commit_receipt(store: &mut PeerStore, receipt: SignedRecord) -> Result<()> {
    let mut history = store.history()?.clone();
    let next = history
        .current()
        .record_receipt(store.identity(), receipt)?;
    history.push(next)?;
    store.commit(history)
}

fn storage_receipt(
    store: &mut PeerStore,
    call: &Call,
    effect: Value,
) -> Result<(SignedRecord, Value)> {
    let contract = storage_contract()?;
    let receipt = make_receipt(
        store.identity(),
        contract,
        store.history()?.current(),
        call,
        effect.clone(),
    )?;
    commit_receipt(store, receipt.clone())?;
    Ok((receipt, effect))
}

fn admit_or_sync(store: &mut PeerStore, peer: Id, call: &Call) -> Result<ResultMessage> {
    if call.handle != public_ref() || !call.attached.is_empty() {
        return Err(Error::Invalid("invalid World join request"));
    }
    let fields = array(&call.arguments, 2, "malformed World join")?;
    if fields[0].as_u64() != Some(1) {
        return Err(Error::Invalid("unsupported World join"));
    }
    if fields[1] != Value::Null {
        let remote = WorldHistory::decode(&fields[1])?;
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
        store.commit(history)?;
        receipt = Some(admission_receipt);
    }
    println!(
        "JOINED peer={} state={} epoch={}",
        peer,
        state_id(store.history()?.current())?,
        store.history()?.current().epoch,
    );
    world_result(store, call.call_id, receipt, CommitState::Committed)
}

fn open_storage(
    store: &PeerStore,
    peer: Id,
    call: &Call,
    grants: &mut BTreeMap<RemoteRef, Grant>,
) -> Result<ResultMessage> {
    let run = store.history()?.current();
    if call.handle != world_ref(run.session)?
        || !call.attached.is_empty()
        || !run.admission.devices().contains(&peer)
        || run.lifecycle != Lifecycle::Active
    {
        return Err(Error::Invalid("World Handle does not authorize storage"));
    }
    let fields = array(&call.arguments, 3, "malformed storage-open request")?;
    let operation = fields[1]
        .as_text()
        .filter(|verb| matches!(*verb, "put_blob" | "fetch_blob"))
        .ok_or(Error::Invalid("unsupported storage operation"))?;
    let id = Id::from_value(&fields[2], Some(IdKind::Content)).map_err(Error::external)?;
    let now = unix_time()?;
    let grant = Grant::issue(
        store.identity(),
        run.admission.contract(),
        peer,
        storage_resource(run.session, operation, id)?,
        storage_contract()?,
        storage_authority(operation, id),
        now,
        now.checked_add(LEASE_SECONDS),
        call.retry_fingerprint().map_err(Error::external)?,
    )
    .map_err(Error::external)?;
    grants.insert(
        reference_for_grant(peer, &grant).map_err(Error::external)?,
        grant.clone(),
    );
    result_message(
        store,
        call.call_id,
        ResultOutcome::Ok(store.history()?.canonical()?),
        vec![grant],
        None,
        CommitState::NotApplicable,
    )
}

fn take_storage_grant(
    store: &PeerStore,
    peer: Id,
    call: &Call,
    grants: &mut BTreeMap<RemoteRef, Grant>,
    operation: &str,
    id: Id,
) -> Result<()> {
    let grant = grants
        .remove(&call.handle)
        .ok_or(Error::Invalid("storage Call has no live Handle"))?;
    verify_storage_grant(
        &grant,
        store.history()?.current(),
        peer,
        store.identity().id(),
        operation,
        id,
    )?;
    if call.verb != operation
        || !call.attached.is_empty()
        || call.handle != reference_for_grant(peer, &grant).map_err(Error::external)?
    {
        return Err(Error::Invalid("storage Call exceeds its Handle"));
    }
    grant.rights_at(unix_time()?).map_err(Error::external)?;
    Ok(())
}

fn open_compute(
    store: &PeerStore,
    peer: Id,
    call: &Call,
    grants: &mut BTreeMap<RemoteRef, Grant>,
) -> Result<ResultMessage> {
    let run = store.history()?.current();
    if call.handle != world_ref(run.session)?
        || !call.attached.is_empty()
        || !run.admission.devices().contains(&peer)
    {
        return Err(Error::Invalid("World Handle does not authorize compute"));
    }
    let fields = array(&call.arguments, 2, "malformed compute-open request")?;
    let backend = fields[1]
        .as_text()
        .ok_or(Error::Invalid("malformed compute backend"))?;
    if fields[0].as_u64() != Some(1) {
        return Err(Error::Invalid("unsupported compute-open request"));
    }
    crate::compute::validate(backend, 2, 1)?;
    let now = unix_time()?;
    let grant = Grant::issue(
        store.identity(),
        run.admission.contract(),
        peer,
        compute_resource(run.session, backend)?,
        compute_contract()?,
        compute_authority(backend),
        now,
        now.checked_add(LEASE_SECONDS),
        call.retry_fingerprint().map_err(Error::external)?,
    )
    .map_err(Error::external)?;
    let reference = reference_for_grant(peer, &grant).map_err(Error::external)?;
    grants.insert(reference, grant.clone());
    result_message(
        store,
        call.call_id,
        ResultOutcome::Ok(store.history()?.canonical()?),
        vec![grant],
        None,
        CommitState::NotApplicable,
    )
}

fn open_actor(
    store: &PeerStore,
    peer: Id,
    call: &Call,
    grants: &mut BTreeMap<RemoteRef, Grant>,
) -> Result<ResultMessage> {
    let run = store.history()?.current();
    if call.handle != world_ref(run.session)?
        || !call.attached.is_empty()
        || !run.admission.devices().contains(&peer)
    {
        return Err(Error::Invalid("World Handle does not authorize Actors"));
    }
    let fields = array(&call.arguments, 2, "malformed Actor-open request")?;
    if fields[0].as_u64() != Some(1) {
        return Err(Error::Invalid("unsupported Actor-open request"));
    }
    let image = Id::from_value(&fields[1], Some(IdKind::Content)).map_err(Error::external)?;
    let now = unix_time()?;
    let grant = Grant::issue(
        store.identity(),
        run.admission.contract(),
        peer,
        actor_resource(run.session, image)?,
        actor_contract()?,
        actor_authority(image),
        now,
        now.checked_add(LEASE_SECONDS),
        call.retry_fingerprint().map_err(Error::external)?,
    )
    .map_err(Error::external)?;
    let reference = reference_for_grant(peer, &grant).map_err(Error::external)?;
    grants.insert(reference, grant.clone());
    result_message(
        store,
        call.call_id,
        ResultOutcome::Ok(store.history()?.canonical()?),
        vec![grant],
        None,
        CommitState::NotApplicable,
    )
}

fn submit_compute(
    store: &mut PeerStore,
    peer: Id,
    call: &Call,
    grants: &mut BTreeMap<RemoteRef, Grant>,
) -> Result<ResultMessage> {
    let grant = grants
        .remove(&call.handle)
        .ok_or(Error::Invalid("compute Call has no live Handle"))?;
    let fields = array(&call.arguments, 7, "malformed compute call")?;
    let backend = fields[3]
        .as_text()
        .ok_or(Error::Invalid("malformed compute backend"))?;
    verify_grant(
        &grant,
        store.history()?.current(),
        peer,
        store.identity().id(),
        backend,
    )?;
    if call.verb != "submit"
        || !call.attached.is_empty()
        || call.handle != reference_for_grant(peer, &grant).map_err(Error::external)?
    {
        return Err(Error::Invalid("compute Call exceeds its Handle"));
    }
    let elements = u32_value(&fields[4], "bad element count")?;
    let rounds = u32_value(&fields[5], "bad round count")?;
    let seed = u32_value(&fields[6], "bad compute seed")?;
    if call.arguments != submit_value(&grant, backend, elements, rounds, seed)? {
        return Err(Error::Invalid("compute Call changed its exact arguments"));
    }
    grant.rights_at(unix_time()?).map_err(Error::external)?;
    crate::compute::validate(backend, elements, rounds)?;
    let output = crate::compute::execute(backend, elements, rounds, seed)?;
    let receipt = make_receipt(
        store.identity(),
        grant.contract(),
        store.history()?.current(),
        call,
        output.clone(),
    )?;
    let mut history = store.history()?.clone();
    let next = history
        .current()
        .record_receipt(store.identity(), receipt.clone())?;
    history.push(next)?;
    store.commit(history)?;
    let (_, digest, micros) = crate::compute::verify_result(&output, backend, elements, rounds)?;
    println!(
        "COMPUTED peer={peer} backend={backend} duration_us={micros} digest={digest} receipt={} state={}",
        receipt.receipt_id().map_err(Error::external)?,
        state_id(store.history()?.current())?,
    );
    let outcome = Value::Array(vec![
        Value::from(1_u32),
        output,
        store.history()?.canonical()?,
    ]);
    result_message(
        store,
        call.call_id,
        ResultOutcome::Ok(outcome),
        Vec::new(),
        Some(receipt),
        CommitState::Committed,
    )
}

fn submit_actor(
    store: &mut PeerStore,
    peer: Id,
    call: &Call,
    grants: &mut BTreeMap<RemoteRef, Grant>,
) -> Result<ResultMessage> {
    let grant = grants
        .remove(&call.handle)
        .ok_or(Error::Invalid("Actor Call has no live Handle"))?;
    let fields = array(&call.arguments, 6, "malformed Actor Call")?;
    let encoded = fields[3]
        .as_bytes()
        .ok_or(Error::Invalid("Actor image must be an encoded Record"))?;
    let record = SignedRecord::decode(encoded).map_err(Error::external)?;
    let image = record.content_id().map_err(Error::external)?;
    verify_actor_grant(
        &grant,
        store.history()?.current(),
        peer,
        store.identity().id(),
        image,
    )?;
    let entrypoint = fields[4]
        .as_text()
        .ok_or(Error::Invalid("Actor entrypoint must be text"))?;
    if !call.attached.is_empty()
        || call.handle != reference_for_grant(peer, &grant).map_err(Error::external)?
        || call.arguments != actor_value(&grant, &record, entrypoint, fields[5].clone())?
    {
        return Err(Error::Invalid("Actor Call exceeds its Handle"));
    }
    grant.rights_at(unix_time()?).map_err(Error::external)?;
    let output = crate::compute::actor(record, entrypoint, fields[5].clone(), peer)?;
    let receipt = make_receipt(
        store.identity(),
        grant.contract(),
        store.history()?.current(),
        call,
        output.clone(),
    )?;
    let mut history = store.history()?.clone();
    let next = history
        .current()
        .record_receipt(store.identity(), receipt.clone())?;
    history.push(next)?;
    store.commit(history)?;
    println!(
        "ACTOR peer={peer} image={image} entry={entrypoint} receipt={} state={}",
        receipt.receipt_id().map_err(Error::external)?,
        state_id(store.history()?.current())?,
    );
    let outcome = Value::Array(vec![
        Value::from(1_u32),
        output,
        store.history()?.canonical()?,
    ]);
    result_message(
        store,
        call.call_id,
        ResultOutcome::Ok(outcome),
        Vec::new(),
        Some(receipt),
        CommitState::Committed,
    )
}

fn synchronize(
    store: &mut PeerStore,
    mesh: &mut MeshNode,
    socket: &mut TcpLink,
    server: Id,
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
    let arguments = Value::Array(vec![
        Value::from(1_u32),
        if store.initialized() {
            store.history()?.canonical()?
        } else {
            Value::Null
        },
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
    let fields = array(outcome(&result)?, 3, "malformed World synchronization")?;
    if fields[0].as_u64() != Some(1) {
        return Err(Error::Invalid("unsupported World synchronization"));
    }
    let history = WorldHistory::decode(&fields[1])?;
    let world_key: [u8; 32] = fields[2]
        .as_bytes()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(Error::Invalid("World synchronization omitted its key"))?;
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
    if let Some(receipt) = &result.receipt {
        verify_receipt(
            receipt,
            server,
            store.history()?.current().admission.contract(),
            &call,
            &store.identity().id().value(),
        )?;
    }
    Ok(())
}

fn world_result(
    store: &PeerStore,
    call_id: CallId,
    receipt: Option<SignedRecord>,
    commit: CommitState,
) -> Result<ResultMessage> {
    let value = Value::Array(vec![
        Value::from(1_u32),
        store.history()?.canonical()?,
        Value::Bytes(store.world_key()?.to_vec()),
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
    result_message(
        store,
        call_id,
        ResultOutcome::error("denied", Value::text(error.to_string())).map_err(Error::external)?,
        Vec::new(),
        None,
        CommitState::NotCommitted,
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
    Ok((mesh, socket, peer))
}

fn accept(store: &PeerStore, mut stream: TcpStream) -> Result<(MeshNode, TcpLink, Id)> {
    stream.set_nodelay(true)?;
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

fn verify_grant(
    grant: &Grant,
    world: &WorldRun,
    peer: Id,
    issuer: Id,
    backend: &str,
) -> Result<()> {
    grant.verify().map_err(Error::external)?;
    let now = unix_time()?;
    if grant.issuer() != issuer
        || !world.admission.devices().contains(&issuer)
        || grant.recipient() != peer
        || grant.target() != compute_resource(world.session, backend)?
        || grant.contract() != compute_contract()?
        || grant.authority() != &compute_authority(backend)
        || grant.not_before() > now.saturating_add(CLOCK_SKEW_SECONDS)
        || grant.valid_until() != grant.not_before().checked_add(LEASE_SECONDS)
        || grant
            .valid_until()
            .is_none_or(|until| until.saturating_add(CLOCK_SKEW_SECONDS) <= now)
        || grant.parent().is_some()
        || grant.record().body().contract() != world.admission.contract()
    {
        return Err(Error::Invalid("invalid remote compute Handle"));
    }
    Ok(())
}

fn verify_actor_grant(
    grant: &Grant,
    world: &WorldRun,
    peer: Id,
    issuer: Id,
    image: Id,
) -> Result<()> {
    grant.verify().map_err(Error::external)?;
    let now = unix_time()?;
    if grant.issuer() != issuer
        || !world.admission.devices().contains(&issuer)
        || grant.recipient() != peer
        || grant.target() != actor_resource(world.session, image)?
        || grant.contract() != actor_contract()?
        || grant.authority() != &actor_authority(image)
        || grant.not_before() > now.saturating_add(CLOCK_SKEW_SECONDS)
        || grant.valid_until() != grant.not_before().checked_add(LEASE_SECONDS)
        || grant
            .valid_until()
            .is_none_or(|until| until.saturating_add(CLOCK_SKEW_SECONDS) <= now)
        || grant.parent().is_some()
        || grant.record().body().contract() != world.admission.contract()
    {
        return Err(Error::Invalid("invalid remote Actor Handle"));
    }
    Ok(())
}

fn verify_storage_grant(
    grant: &Grant,
    world: &WorldRun,
    peer: Id,
    issuer: Id,
    operation: &str,
    id: Id,
) -> Result<()> {
    grant.verify().map_err(Error::external)?;
    let now = unix_time()?;
    if world.lifecycle != Lifecycle::Active
        || grant.issuer() != issuer
        || !world.admission.devices().contains(&issuer)
        || grant.recipient() != peer
        || grant.target() != storage_resource(world.session, operation, id)?
        || grant.contract() != storage_contract()?
        || grant.authority() != &storage_authority(operation, id)
        || grant.not_before() > now.saturating_add(CLOCK_SKEW_SECONDS)
        || grant.valid_until() != grant.not_before().checked_add(LEASE_SECONDS)
        || grant
            .valid_until()
            .is_none_or(|until| until.saturating_add(CLOCK_SKEW_SECONDS) <= now)
        || grant.parent().is_some()
        || grant.record().body().contract() != world.admission.contract()
    {
        return Err(Error::Invalid("invalid remote storage Handle"));
    }
    Ok(())
}

fn submit_value(
    grant: &Grant,
    backend: &str,
    elements: u32,
    rounds: u32,
    seed: u32,
) -> Result<Value> {
    Ok(Value::Array(vec![
        Value::from(1_u32),
        grant.id().map_err(Error::external)?.value(),
        grant.target().value(),
        Value::text(backend),
        Value::from(elements),
        Value::from(rounds),
        Value::from(seed),
    ]))
}

fn actor_value(
    grant: &Grant,
    record: &SignedRecord,
    entrypoint: &str,
    arguments: Value,
) -> Result<Value> {
    Ok(Value::Array(vec![
        Value::from(1_u32),
        grant.id().map_err(Error::external)?.value(),
        grant.target().value(),
        Value::Bytes(record.encode().map_err(Error::external)?),
        Value::text(entrypoint),
        arguments,
    ]))
}

fn compute_authority(backend: &str) -> GrantAuthority {
    GrantAuthority {
        methods: BTreeSet::from(["submit".to_owned()]),
        scope: Scope::only([backend]),
        call_limit: Some(1),
        transfer: Transfer::None,
        approvals: 0,
        approvers: BTreeSet::new(),
        evidence: Evidence::Mediated,
        revocation: RevocationClass::Lease,
    }
}

fn compute_contract() -> Result<Id> {
    derived(IdKind::Contract, "compute")
}

fn actor_contract() -> Result<Id> {
    derived(IdKind::Contract, "actor")
}

fn storage_contract() -> Result<Id> {
    derived(IdKind::Contract, "storage")
}

fn storage_authority(operation: &str, id: Id) -> GrantAuthority {
    GrantAuthority {
        methods: BTreeSet::from([operation.to_owned()]),
        scope: Scope::only([id.to_string()]),
        call_limit: Some(1),
        transfer: Transfer::None,
        approvals: 0,
        approvers: BTreeSet::new(),
        evidence: Evidence::Mediated,
        revocation: RevocationClass::Lease,
    }
}

fn storage_effect(operation: &str, id: Id, bytes: usize, status: &str, peer: Id) -> Value {
    Value::Array(vec![
        Value::from(1_u32),
        Value::text(operation),
        id.value(),
        Value::from(bytes as u64),
        Value::text(status),
        peer.value(),
    ])
}

fn storage_result<'a>(
    value: &'a Value,
    operation: &str,
    id: Id,
    bytes: usize,
    peer: Id,
) -> Result<&'a str> {
    let fields = array(value, 6, "malformed storage effect")?;
    if fields[0].as_u64() != Some(1)
        || fields[1].as_text() != Some(operation)
        || Id::from_value(&fields[2], Some(IdKind::Content)).map_err(Error::external)? != id
        || fields[3].as_u64() != Some(bytes as u64)
        || Id::from_value(&fields[5], Some(IdKind::Principal)).map_err(Error::external)? != peer
    {
        return Err(Error::Invalid("storage effect changed its subject"));
    }
    fields[4]
        .as_text()
        .filter(|status| match operation {
            "store" => matches!(*status, "stored" | "already-present" | "repaired"),
            "disclose" => *status == "released",
            _ => false,
        })
        .ok_or(Error::Invalid("storage effect has an invalid status"))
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

fn actor_resource(session: Id, image: Id) -> Result<Id> {
    Id::derive(
        IdKind::Resource,
        "c9-world-actor-resource",
        1,
        &Value::Array(vec![session.value(), image.value()]),
    )
    .map_err(Error::external)
}

fn actor_authority(image: Id) -> GrantAuthority {
    GrantAuthority {
        methods: BTreeSet::from(["submit".to_owned()]),
        scope: Scope::only([image.to_string()]),
        call_limit: Some(1),
        transfer: Transfer::None,
        approvals: 0,
        approvers: BTreeSet::new(),
        evidence: Evidence::Isolated,
        revocation: RevocationClass::Lease,
    }
}

fn compute_resource(session: Id, backend: &str) -> Result<Id> {
    Id::derive(
        IdKind::Resource,
        "c9-world-compute-resource",
        1,
        &Value::Array(vec![session.value(), Value::text(backend)]),
    )
    .map_err(Error::external)
}

fn storage_resource(session: Id, operation: &str, id: Id) -> Result<Id> {
    Id::derive(
        IdKind::Resource,
        "c9-world-storage-resource",
        1,
        &Value::Array(vec![session.value(), Value::text(operation), id.value()]),
    )
    .map_err(Error::external)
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
        &run.canonical()?,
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

fn unix_time() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(Error::external)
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

fn u32_value(value: &Value, message: &'static str) -> Result<u32> {
    value
        .as_u64()
        .and_then(|value| u32::try_from(value).ok())
        .ok_or(Error::Invalid(message))
}

fn ephemeral(label: &str) -> PathBuf {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    std::env::temp_dir().join(format!("c9-world-{label}-{}-{unique}", std::process::id()))
}
