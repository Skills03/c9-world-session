use c9_min::{
    canonical::Value,
    id::{Id, IdKind},
    record::Identity,
};
use c9_world_session::{Admission, DeviceKind, DeviceOffer, PlaceHandoff};

fn id(kind: IdKind, label: &str) -> Id {
    Id::derive(kind, "c9-world-session-invariant", 1, &Value::text(label)).unwrap()
}

#[test]
fn only_the_owner_can_extend_admission() {
    let owner = Identity::from_seed([81; 32]).unwrap();
    let attacker = Identity::from_seed([82; 32]).unwrap();
    let device = id(IdKind::Principal, "device");
    let stranger = id(IdKind::Principal, "stranger");
    let session = id(IdKind::Object, "session");
    let contract = id(IdKind::Contract, "session");
    let admission = Admission::issue(
        &owner,
        contract,
        session,
        "test objective",
        [device],
        [1; 32],
    )
    .unwrap();
    let extended = Admission::extend(&owner, &admission, [stranger], [2; 32]).unwrap();
    assert!(extended.extends(&admission));
    assert!(extended.devices().contains(&stranger));
    assert!(Admission::extend(&attacker, &admission, [stranger], [3; 32]).is_err());
}

#[test]
fn an_invalid_successor_lease_cannot_move_the_interaction_handle() {
    let root = std::env::temp_dir().join(format!("c9-world-place-test-{}", std::process::id()));
    if root.exists() {
        std::fs::remove_dir_all(&root).unwrap();
    }
    std::fs::create_dir_all(&root).unwrap();
    let source_identity = Identity::from_seed([84; 32]).unwrap();
    let target_identity = Identity::from_seed([85; 32]).unwrap();
    let source = source_identity.id();
    let target = target_identity.id();
    let session = id(IdKind::Object, "place-session");
    let session_contract = id(IdKind::Contract, "session-contract");
    let display_contract = id(IdKind::Contract, "display-contract");
    let input_contract = id(IdKind::Contract, "input-contract");
    let source_display = DeviceOffer::issue(
        &source_identity,
        session_contract,
        session,
        DeviceKind::Display,
        display_contract,
        ["present"],
        [1; 32],
    )
    .unwrap();
    let source_input = DeviceOffer::issue(
        &source_identity,
        session_contract,
        session,
        DeviceKind::Input,
        input_contract,
        ["read"],
        [2; 32],
    )
    .unwrap();
    let wrong_display = DeviceOffer::issue(
        &target_identity,
        session_contract,
        session,
        DeviceKind::Input,
        display_contract,
        ["read"],
        [3; 32],
    )
    .unwrap();
    let target_input = DeviceOffer::issue(
        &target_identity,
        session_contract,
        session,
        DeviceKind::Input,
        input_contract,
        ["read"],
        [4; 32],
    )
    .unwrap();
    let mut handoff = PlaceHandoff::open(
        root.join("kernel.journal"),
        Identity::from_seed([83; 32]).unwrap(),
        source,
        target,
        session,
        &source_display,
        &source_input,
    )
    .unwrap();
    assert!(handoff.handoff(&wrong_display, &target_input).is_err());
    assert!(handoff.source_info().is_ok());
    assert!(handoff.target_info().is_err());
    assert!(handoff.authorize_input(source, 1).is_ok());
    drop(handoff);
    std::fs::remove_dir_all(root).unwrap();
}
