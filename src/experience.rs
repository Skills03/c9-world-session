//! The complete controlled-device journey, with every claimed failure injected.

use std::{collections::BTreeSet, path::Path, time::SystemTime};

use c9_min::{
    canonical::Value,
    handle::Transfer,
    id::{Id, IdKind},
    move_protocol::run_cross_host_move_campaign,
    node::SovereignNode,
    provider::{MemoryProvider, TransferState},
    record::{Identity, SignedRecord},
    store::object_id,
    sync::SyncState,
};
use c9_world_elegant::{Element, ElementKey, EventDraft, Operation, ViewKey, World, WorldService};

use crate::{
    Binding, BranchRun, DeviceKind, DeviceOffer, Error, Lifecycle, PlaceHandoff, Reconciler,
    Requirement, ResidueReport, Result, WorldRun, residue::ResidueGuard,
};

const USER: [u8; 32] = [1; 32];
const ALICE: [u8; 32] = USER;
const BOB: [u8; 32] = [3; 32];
const CAROL: [u8; 32] = [4; 32];
const DAVE: [u8; 32] = [5; 32];
const PLACE: [u8; 32] = [6; 32];
const SESSION_NONCE: [u8; 32] = [7; 32];
const DATA_NONCE: [u8; 32] = [8; 32];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    pub name: &'static str,
    pub passed: bool,
    pub evidence: Value,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JourneyReport {
    pub owner: Id,
    pub session: Id,
    pub data: Id,
    pub final_world_version: Id,
    pub final_epoch: u64,
    pub residue: Vec<ResidueReport>,
    pub checks: Vec<Check>,
}

impl JourneyReport {
    pub fn passed(&self) -> bool {
        self.checks.iter().all(|check| check.passed)
    }

    pub fn failed(&self) -> impl Iterator<Item = &Check> {
        self.checks.iter().filter(|check| !check.passed)
    }
}

pub fn run() -> Result<JourneyReport> {
    let unique = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_err(Error::external)?
        .as_nanos();
    let root =
        std::env::temp_dir().join(format!("c9-world-session-{}-{unique}", std::process::id()));
    let result = run_at(&root);
    if root.exists() {
        std::fs::remove_dir_all(&root)?;
    }
    result
}

pub fn run_at(root: impl AsRef<Path>) -> Result<JourneyReport> {
    let root = root.as_ref();
    if root.exists() || root.parent().is_none() {
        return Err(Error::Invalid("journey root must not already exist"));
    }
    std::fs::create_dir_all(root)?;
    journey(root)
}

fn journey(root: &Path) -> Result<JourneyReport> {
    let alice_root = root.join("alice");
    let bob_root = root.join("bob");
    let carol_root = root.join("carol-borrowed-screen");
    let dave_root = root.join("dave-stranger-compute");
    let user = Identity::from_seed(USER).map_err(Error::external)?;
    let bob_identity = Identity::from_seed(BOB).map_err(Error::external)?;
    let carol_identity = Identity::from_seed(CAROL).map_err(Error::external)?;
    let dave_identity = Identity::from_seed(DAVE).map_err(Error::external)?;
    let mut alice = node("alice", &alice_root, ALICE, "alice-storage")?;
    let mut bob = node("bob", &bob_root, BOB, "bob-storage")?;
    let mut carol = node("carol", &carol_root, CAROL, "carol-volatile")?;
    let mut dave = node("dave", &dave_root, DAVE, "dave-volatile")?;
    let admitted_principals =
        BTreeSet::from([alice.principal(), bob.principal(), carol.principal()]);
    let mut alice_bob =
        SovereignNode::pair_direct(&mut alice, &mut bob).map_err(Error::external)?;

    let initial_project = Value::Map(vec![
        (Value::text("classification"), Value::text("public-demo")),
        (
            Value::text("files"),
            Value::Array(vec![Value::text("notes"), Value::text("outline")]),
        ),
    ]);
    let (data, created_data) = alice
        .create_private_object(initial_project.clone(), DATA_NONCE)
        .map_err(Error::external)?;
    let session = object_id(alice.principal(), SESSION_NONCE).map_err(Error::external)?;
    let session_contract = derived(IdKind::Contract, "session-contract")?;
    let world_contract = WorldService::new()
        .map_err(Error::external)?
        .contract()
        .id();
    let view_contract = derived(IdKind::Contract, "view-contract")?;
    let (world, records, first_view) = initial_world(
        &user,
        session,
        world_contract,
        view_contract,
        "Project View A",
    )?;
    let carol_guard = ResidueGuard::new(&carol_root);
    let dave_guard = ResidueGuard::new(&dave_root);
    let admission = crate::Admission::issue(
        &user,
        session_contract,
        session,
        "Reorganize the project safely and continue on any available screen",
        admitted_principals.iter().copied(),
        [9; 32],
    )?;
    let mut run = WorldRun::new(
        &user,
        session,
        admission,
        records,
        data,
        BTreeSet::from([alice.principal(), bob.principal()]),
    )?;
    let (created_session, session_commit) = alice
        .create_private_object(run.canonical()?, SESSION_NONCE)
        .map_err(Error::external)?;
    if created_session != session {
        return Err(Error::Invalid("session ObjectID changed during creation"));
    }
    replicate(&mut alice, &mut bob, &mut alice_bob, data, [10; 32])?;
    replicate(&mut alice, &mut bob, &mut alice_bob, session, [11; 32])?;

    let display_contract = derived(IdKind::Contract, "display")?;
    let input_contract = derived(IdKind::Contract, "input")?;
    let bob_display = offer(
        &bob_identity,
        &run,
        DeviceKind::Display,
        display_contract,
        ["present"],
        1,
    )?;
    let bob_input = offer(
        &bob_identity,
        &run,
        DeviceKind::Input,
        input_contract,
        ["read"],
        2,
    )?;
    let mut next = run.clone();
    next.epoch += 1;
    for offer in [bob_display.clone(), bob_input.clone()] {
        next.offers.insert(offer.id(), offer);
    }
    let next = run.authorize(&user, next)?;
    let offered = Reconciler::commit(&mut alice, &run, &next)?;
    run = next;
    let requirements = vec![
        Requirement::new(
            "display",
            DeviceKind::Display,
            display_contract,
            ["present"],
            false,
        )?,
        Requirement::new("input", DeviceKind::Input, input_contract, ["read"], false)?,
    ];
    let next = Reconciler::bind(&run, &user, &requirements)?;
    let bound = Reconciler::commit(&mut alice, &run, &next)?;
    run = next;
    let mut handoff = PlaceHandoff::open(
        root.join("place-broker.journal"),
        Identity::from_seed(PLACE).map_err(Error::external)?,
        bob.principal(),
        carol.principal(),
        session,
        &bob_display,
        &bob_input,
    )?;
    let mut next = run.clone();
    next.epoch += 1;
    next.lease = Some(handoff.lease().clone());
    let next = run.authorize(&user, next)?;
    let leased = Reconciler::commit(&mut alice, &run, &next)?;
    run = next;
    let bob_sync = bob
        .sync_from(&mut alice, session, &mut alice_bob)
        .map_err(Error::external)?;

    let mut checks = vec![check(
        "admit one owner and the compatible node fixtures",
        run.owner == user.id()
            && run.admission.devices() == &admitted_principals
            && run.admission.session() == session,
        Value::Array(vec![
            run.owner.value(),
            Value::Array(admitted_principals.iter().copied().map(Id::value).collect()),
        ]),
    )];
    checks.push(check(
        "state one objective in signed sovereign state",
        run.verify().is_ok()
            && created_session == session
            && created_data.receipt.kind() == IdKind::Receipt
            && session_commit.receipt.kind() == IdKind::Receipt,
        Value::Array(vec![
            session.value(),
            data.value(),
            Value::text(&run.objective),
        ]),
    ));
    checks.push(check(
        "bind only the display and input authority used by the session",
        run.bindings.len() == requirements.len()
            && handoff.source_info().is_ok()
            && [offered.receipt, bound.receipt, leased.receipt]
                .into_iter()
                .all(|id| id.kind() == IdKind::Receipt),
        Value::Array(run.bindings.keys().map(Value::text).collect()),
    ));
    let replicated_run = Reconciler::load(&bob, session)? == run;
    let replicated_value = bob
        .current_private_value(data)
        .map_err(Error::external)?
        .clone();
    let replicated_data = c9_min::canonical::encode(&replicated_value).map_err(Error::external)?
        == c9_min::canonical::encode(&initial_project).map_err(Error::external)?;
    checks.push(check(
        "replicate encrypted state and retain causal history",
        bob_sync.state == SyncState::Synced && replicated_run && replicated_data,
        Value::Array(vec![
            session.value(),
            data.value(),
            Value::text(format!("{:?}", bob_sync.state)),
            Value::from(replicated_run),
            Value::from(replicated_data),
            replicated_value,
            Value::Array(
                bob.heads(session)
                    .map_err(Error::external)?
                    .iter()
                    .copied()
                    .map(Id::value)
                    .collect(),
            ),
        ]),
    ));

    alice_bob.set_partitioned(true);
    let waiting = bob
        .sync_from(&mut alice, session, &mut alice_bob)
        .map_err(Error::external)?;
    let offline_edit = bob
        .edit_private(
            data,
            Value::Map(vec![
                (Value::text("classification"), Value::text("public-demo")),
                (Value::text("status"), Value::text("edited offline")),
            ]),
        )
        .map_err(Error::external)?;
    checks.push(check(
        "disconnect the Internet and continue locally",
        waiting.state == SyncState::Waiting
            && offline_edit.receipt.kind() == IdKind::Receipt
            && bob.current_private_value(data).is_ok(),
        Value::Array(vec![Value::text("Waiting"), offline_edit.event.value()]),
    ));

    drop(alice);
    if alice_root.exists() {
        std::fs::remove_dir_all(&alice_root)?;
    }
    let loaded = Reconciler::load(&bob, session)?;
    let mut next = loaded.clone();
    next.epoch += 1;
    let next = loaded.authorize(&user, next)?;
    let failover_commit = Reconciler::commit(&mut bob, &loaded, &next)?;
    run = next;
    checks.push(check(
        "destroy the apparent coordinator and reconcile from replicated truth",
        !alice_root.exists()
            && run.owner == user.id()
            && failover_commit.receipt.kind() == IdKind::Receipt
            && Reconciler::load(&bob, session)? == run,
        Value::Array(vec![run.owner.value(), failover_commit.event.value()]),
    ));

    let provider_heads = bob.heads(data).map_err(Error::external)?.clone();
    let provider_value = bob
        .current_private_value(data)
        .map_err(Error::external)?
        .clone();
    let old_provider = bob.storage_name().to_owned();
    let migration = bob
        .replace_storage(Box::new(
            MemoryProvider::new("bob-replacement-storage").map_err(Error::external)?,
        ))
        .map_err(Error::external)?;
    checks.push(check(
        "remove and replace the storage provider without changing identity or state",
        old_provider != bob.storage_name()
            && migration.transfers.iter().all(|transfer| {
                matches!(
                    transfer.state,
                    TransferState::Moved | TransferState::AlreadyPresent
                )
            })
            && bob.heads(data).map_err(Error::external)? == &provider_heads
            && bob.current_private_value(data).map_err(Error::external)? == &provider_value,
        Value::Array(vec![
            Value::text(&old_provider),
            Value::text(bob.storage_name()),
            data.value(),
        ]),
    ));

    let data_heads_before_view = bob.heads(data).map_err(Error::external)?.clone();
    let (replacement_records, second_view) = replace_view(
        &user,
        &world,
        &run.world_records,
        first_view,
        view_contract,
        "Project View B",
    )?;
    let mut next = run.clone();
    next.epoch += 1;
    next.world_records = replacement_records;
    let next = run.authorize(&user, next)?;
    let view_commit = Reconciler::commit(&mut bob, &run, &next)?;
    run = next;
    let view_snapshot = run.snapshot()?;
    checks.push(check(
        "replace the application while the Thing remains canonical",
        view_snapshot.views.len() == 1
            && view_snapshot.views.contains_key(&second_view)
            && !view_snapshot.views.contains_key(&first_view)
            && bob.heads(data).map_err(Error::external)? == &data_heads_before_view
            && view_commit.receipt.kind() == IdKind::Receipt,
        Value::Array(vec![first_view.value(), second_view.value(), data.value()]),
    ));

    let mut bob_dave = SovereignNode::pair_direct(&mut bob, &mut dave).map_err(Error::external)?;
    let gpu_contract = derived(IdKind::Contract, "gpu")?;
    let dave_gpu = offer(
        &dave_identity,
        &run,
        DeviceKind::Gpu,
        gpu_contract,
        ["submit"],
        6,
    )?;
    let gpu_requirement =
        Requirement::new("gpu", DeviceKind::Gpu, gpu_contract, ["submit"], false)?;
    let mut next = run.clone();
    next.epoch += 1;
    next.admission = crate::Admission::extend(&user, &run.admission, [dave.principal()], [12; 32])?;
    next.offers.insert(dave_gpu.id(), dave_gpu.clone());
    next.bindings.insert(
        "gpu".into(),
        Binding::new(gpu_requirement.clone(), &dave_gpu)?,
    );
    let next = run.authorize(&user, next)?;
    let gpu_commit = Reconciler::commit(&mut bob, &run, &next)?;
    run = next;
    let compute_receipt = bob
        .select_compute(dave.principal())
        .map_err(Error::external)?;
    checks.push(check(
        "authorize a stranger and bind its public remote-compute offer",
        gpu_requirement.matches(&dave_gpu)
            && run.admission.previous().is_some()
            && run.admission.devices().contains(&dave.principal())
            && dave_gpu.methods() == &BTreeSet::from(["submit".into()])
            && gpu_commit.receipt.kind() == IdKind::Receipt
            && compute_receipt.kind() == IdKind::Receipt,
        Value::Array(vec![dave.principal().value(), dave_gpu.id().value()]),
    ));

    let source_before = bob
        .current_private_value(data)
        .map_err(Error::external)?
        .clone();
    let heads_before = bob.heads(data).map_err(Error::external)?.clone();
    let image = bob.portable_image().map_err(Error::external)?;
    let (proposal, execution) = BranchRun::execute(
        &mut bob_dave,
        &mut bob,
        &mut dave,
        image,
        &run,
        "gpu",
        &user,
        [40; 32],
        400,
    )?;
    let source_untouched = bob.heads(data).map_err(Error::external)? == &heads_before
        && bob.current_private_value(data).map_err(Error::external)? == &source_before;
    let mut next = run.clone();
    next.epoch += 1;
    next.branch = Some(proposal.clone());
    let next = run.authorize(&user, next)?;
    let proposal_commit = Reconciler::commit(&mut bob, &run, &next)?;
    run = next;
    let attacker_approval_denied = proposal.approve(&dave_identity, [42; 32]).is_err();
    let proposal = proposal.approve(&user, [41; 32])?;
    let mut next = run.clone();
    next.epoch += 1;
    next.branch = Some(proposal.clone());
    let next = run.authorize(&user, next)?;
    let approval_commit = Reconciler::commit(&mut bob, &run, &next)?;
    run = next;
    let merge = BranchRun::merge(&mut bob, &proposal)?;
    checks.push(check(
        "run a bounded remote Actor on an owner-released copy and merge with approval",
        source_untouched
            && attacker_approval_denied
            && !execution.net_handle_present
            && !execution.secret_handle_present
            && execution.input_handle.methods == BTreeSet::from(["read".into()])
            && execution.output_handle.methods == BTreeSet::from(["replace".into()])
            && proposal.approved()
            && bob.current_private_value(data).map_err(Error::external)? == &proposal.proposed
            && [
                proposal_commit.receipt,
                approval_commit.receipt,
                merge.receipt,
                proposal.input_disclosure_receipt,
            ]
            .into_iter()
            .all(|id| id.kind() == IdKind::Receipt),
        Value::Array(vec![
            proposal.id().value(),
            execution.actor.value(),
            merge.event.value(),
        ]),
    ));

    let _bob_carol = SovereignNode::pair_direct(&mut bob, &mut carol).map_err(Error::external)?;
    let carol_display = offer(
        &carol_identity,
        &run,
        DeviceKind::Display,
        display_contract,
        ["present"],
        7,
    )?;
    let carol_input = offer(
        &carol_identity,
        &run,
        DeviceKind::Input,
        input_contract,
        ["read"],
        8,
    )?;
    let mut next = run.clone();
    next.epoch += 1;
    next.offers
        .insert(carol_display.id(), carol_display.clone());
    next.offers.insert(carol_input.id(), carol_input.clone());
    let next = run.authorize(&user, next)?;
    let screen_offer_commit = Reconciler::commit(&mut bob, &run, &next)?;
    run = next;
    let source_epoch_worked = handoff.authorize_input(bob.principal(), 1).is_ok();
    handoff.handoff(&carol_display, &carol_input)?;
    let interaction_info = handoff.target_info()?;
    let old_epoch_denied = handoff.authorize_input(bob.principal(), 1).is_err();
    let new_epoch_accepted = handoff.authorize_input(carol.principal(), 2).is_ok();
    let move_campaign = run_cross_host_move_campaign().map_err(Error::external)?;
    let mut next = run.clone();
    next.epoch += 1;
    next.lease = Some(handoff.lease().clone());
    next.bindings.insert(
        "display".into(),
        Binding::new(
            Requirement::new(
                "display",
                DeviceKind::Display,
                display_contract,
                ["present"],
                false,
            )?,
            &carol_display,
        )?,
    );
    next.bindings.insert(
        "input".into(),
        Binding::new(
            Requirement::new("input", DeviceKind::Input, input_contract, ["read"], false)?,
            &carol_input,
        )?,
    );
    let next = run.authorize(&user, next)?;
    let screen_commit = Reconciler::commit(&mut bob, &run, &next)?;
    run = next;
    checks.push(check(
        "move interaction authority to another Place without duplication",
        source_epoch_worked
            && interaction_info.transfer == Transfer::Move
            && old_epoch_denied
            && new_epoch_accepted
            && run
                .lease
                .as_ref()
                .is_some_and(|lease| lease.holder == carol.principal() && lease.epoch == 2)
            && move_campaign.iter().all(|evidence| evidence.passed())
            && [screen_offer_commit.receipt, screen_commit.receipt]
                .into_iter()
                .all(|id| id.kind() == IdKind::Receipt),
        Value::Array(vec![carol.principal().value(), Value::from(2_u64)]),
    ));

    let continuity_owner = run.owner;
    let continuity_world = run.session;
    let continuity_data = run.data;
    let continued = bob
        .edit_private(
            data,
            Value::Map(vec![
                (Value::text("classification"), Value::text("public-demo")),
                (
                    Value::text("status"),
                    Value::text("continued from Carol's screen"),
                ),
            ]),
        )
        .map_err(Error::external)?;
    let why = bob.why(data, continued.event).map_err(Error::external)?;
    let access = bob.who_has_access(data).map_err(Error::external)?;
    checks.push(check(
        "keep identity, state, authority and causal history while continuing",
        run.owner == continuity_owner
            && run.session == continuity_world
            && run.data == continuity_data
            && access.owner == user.id()
            && why.author == bob.principal()
            && why.receipt == continued.receipt
            && continued.receipt.kind() == IdKind::Receipt,
        Value::Array(vec![
            continuity_owner.value(),
            continuity_world.value(),
            continuity_data.value(),
            continued.event.value(),
        ]),
    ));

    let place_closure = handoff.close()?;
    let left = run.leave(&user)?;
    let leave_commit = Reconciler::commit(&mut bob, &run, &left)?;
    run = left;
    let late_merge_denied = BranchRun::merge(&mut bob, &proposal).is_err();
    let carol_residue = carol_guard.purge_place(carol, place_closure)?;
    let dave_residue = dave_guard.purge_remote(dave, &execution)?;
    let final_loaded = Reconciler::load(&bob, session)?;
    checks.push(check(
        "leave borrowed devices with no managed data or ongoing C9 authority",
        run.lifecycle == Lifecycle::Left
            && run.offers.is_empty()
            && run.bindings.is_empty()
            && run.lease.is_none()
            && run.authority_epoch > 1
            && late_merge_denied
            && leave_commit.receipt.kind() == IdKind::Receipt
            && carol_residue.verify().is_ok()
            && dave_residue.verify().is_ok()
            && final_loaded.canonical()? == run.canonical()?
            && bob.current_private_value(data).is_ok(),
        Value::Array(vec![
            carol_residue.canonical(),
            dave_residue.canonical(),
            Value::from(false),
        ]),
    ));

    let snapshot = run.snapshot()?;
    drop(bob);
    if bob_root.exists() {
        std::fs::remove_dir_all(&bob_root)?;
    }
    Ok(JourneyReport {
        owner: user.id(),
        session,
        data,
        final_world_version: snapshot.version,
        final_epoch: run.epoch,
        residue: vec![carol_residue, dave_residue],
        checks,
    })
}

fn node(name: &str, root: &Path, seed: [u8; 32], storage: &str) -> Result<SovereignNode> {
    SovereignNode::open(
        name,
        root,
        seed,
        Box::new(MemoryProvider::new(storage).map_err(Error::external)?),
    )
    .map_err(Error::external)
}

fn replicate(
    owner: &mut SovereignNode,
    recipient: &mut SovereignNode,
    link: &mut c9_min::mesh::DirectLink,
    object: Id,
    nonce: [u8; 32],
) -> Result<()> {
    let invitation = owner
        .invite_replica(object, recipient.principal(), nonce)
        .map_err(Error::external)?;
    recipient
        .accept_replica(owner, invitation, link)
        .map_err(Error::external)?;
    let report = recipient
        .sync_from(owner, object, link)
        .map_err(Error::external)?;
    if report.state != SyncState::Synced {
        return Err(Error::Invalid("initial replica did not synchronize"));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn offer<const N: usize>(
    identity: &Identity,
    run: &WorldRun,
    kind: DeviceKind,
    contract: Id,
    methods: [&str; N],
    nonce: u8,
) -> Result<DeviceOffer> {
    DeviceOffer::issue(
        identity,
        run.admission.contract(),
        run.session,
        kind,
        contract,
        methods,
        [nonce; 32],
    )
}

fn initial_world(
    owner: &Identity,
    session: Id,
    world_contract: Id,
    view_contract: Id,
    view_name: &str,
) -> Result<(World, Vec<SignedRecord>, ViewKey)> {
    let world = World::new(session, world_contract).map_err(Error::external)?;
    let metadata = Value::Array(vec![
        Value::text("Temporary sovereign project"),
        Value::Null,
        Value::Array(vec![Value::text("temporary"), Value::text("sovereign")]),
        Value::Null,
        Value::Map(vec![]),
    ]);
    let first = sign_world(owner, &world, [], 1, Operation::SetMetadata(metadata))?;
    let parent = first.content_id().map_err(Error::external)?;
    let view = ViewKey::derive(session, "initial-view", [1; 32]).map_err(Error::external)?;
    let second = sign_world(
        owner,
        &world,
        [parent],
        2,
        Operation::Put(view_element(
            view,
            "initial-view",
            [1; 32],
            view_name,
            view_contract,
        )?),
    )?;
    Ok((world, vec![first, second], view))
}

fn replace_view(
    owner: &Identity,
    world: &World,
    records: &[SignedRecord],
    old: ViewKey,
    view_contract: Id,
    name: &str,
) -> Result<(Vec<SignedRecord>, ViewKey)> {
    let mut records = records.to_vec();
    let parent = records
        .last()
        .ok_or(Error::Invalid("World history is empty"))?
        .content_id()
        .map_err(Error::external)?;
    let remove = sign_world(
        owner,
        world,
        [parent],
        3,
        Operation::Remove(ElementKey::View(old)),
    )?;
    let parent = remove.content_id().map_err(Error::external)?;
    let new = ViewKey::derive(world.id, "replacement-view", [2; 32]).map_err(Error::external)?;
    let put = sign_world(
        owner,
        world,
        [parent],
        4,
        Operation::Put(view_element(
            new,
            "replacement-view",
            [2; 32],
            name,
            view_contract,
        )?),
    )?;
    records.extend([remove, put]);
    Ok((records, new))
}

fn view_element(
    key: ViewKey,
    source: &str,
    nonce: [u8; 32],
    name: &str,
    contract: Id,
) -> Result<Element> {
    Element::new(
        ElementKey::View(key),
        source,
        nonce,
        Value::Array(vec![
            key.value(),
            Value::text(name),
            Value::Null,
            Value::Array(vec![contract.value()]),
            contract.value(),
            Value::Null,
            Value::Array(vec![]),
            Value::from(0_u32),
            Value::from(true),
            Value::Map(vec![]),
        ]),
    )
    .map_err(Error::external)
}

fn sign_world(
    owner: &Identity,
    world: &World,
    parents: impl IntoIterator<Item = Id>,
    sequence: u64,
    operation: Operation,
) -> Result<SignedRecord> {
    let body = world
        .event_body(parents, EventDraft::new(owner.id(), sequence, operation))
        .map_err(Error::external)?;
    owner.sign(body).map_err(Error::external)
}

fn derived(kind: IdKind, label: &str) -> Result<Id> {
    Id::derive(kind, "c9-world-session-demo", 1, &Value::text(label)).map_err(Error::external)
}

fn check(name: &'static str, passed: bool, evidence: Value) -> Check {
    Check {
        name,
        passed,
        evidence,
    }
}
