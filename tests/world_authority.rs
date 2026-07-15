use std::collections::BTreeSet;

use c9_min::{
    canonical::Value,
    id::{Id, IdKind},
    record::Identity,
};
use c9_world_elegant::{EventDraft, Operation, World, WorldService};
use c9_world_session::{Admission, WorldRun};

fn id(kind: IdKind, label: &str) -> Id {
    Id::derive(kind, "c9-world-state-test", 1, &Value::text(label)).unwrap()
}

#[test]
fn admitted_devices_continue_exact_state_while_outsiders_cannot() {
    let owner = Identity::from_seed([91; 32]).unwrap();
    let attacker = Identity::from_seed([92; 32]).unwrap();
    let replica = Identity::from_seed([93; 32]).unwrap();
    let session = id(IdKind::Object, "session");
    let session_contract = id(IdKind::Contract, "session");
    let admission = Admission::issue(
        &owner,
        session_contract,
        session,
        "test the signed state chain",
        [owner.id(), replica.id()],
        [1; 32],
    )
    .unwrap();
    let world_contract = WorldService::new().unwrap().contract().id();
    let world = World::new(session, world_contract).unwrap();
    let metadata = Value::Array(vec![
        Value::text("Signed test World"),
        Value::Null,
        Value::Array(vec![]),
        Value::Null,
        Value::Map(vec![]),
    ]);
    let record = owner
        .sign(
            world
                .event_body(
                    [],
                    EventDraft::new(owner.id(), 1, Operation::SetMetadata(metadata)),
                )
                .unwrap(),
        )
        .unwrap();
    let run = WorldRun::new(
        &owner,
        session,
        admission,
        vec![record],
        id(IdKind::Object, "data"),
        BTreeSet::from([owner.id()]),
    )
    .unwrap();

    let mut forged = run.clone();
    forged.epoch += 1;
    assert!(forged.verify().is_err());
    assert!(run.authorize(&attacker, forged.clone()).is_err());

    let next = run.authorize(&owner, forged).unwrap();
    run.verify_transition(&next).unwrap();
    let mut stolen_membership = next.clone();
    stolen_membership.epoch += 1;
    stolen_membership.replicas.insert(replica.id());
    assert!(next.authorize(&replica, stolen_membership).is_err());
    let mut continued = next.clone();
    continued.epoch += 1;
    let continued = next.authorize(&replica, continued).unwrap();
    next.verify_transition(&continued).unwrap();
    let decoded = WorldRun::decode(&next.canonical().unwrap()).unwrap();
    assert_eq!(decoded.canonical().unwrap(), next.canonical().unwrap());
}
