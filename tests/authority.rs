use c9_min::{
    canonical::Value,
    id::{Id, IdKind},
    record::Identity,
};
use c9_world_session::{DeviceKind, DeviceOffer, Requirement};

fn id(kind: IdKind, label: &str) -> Id {
    Id::derive(kind, "c9-world-session-test", 1, &Value::text(label)).unwrap()
}

#[test]
fn a_public_offer_can_never_satisfy_a_private_requirement() {
    let identity = Identity::from_seed([71; 32]).unwrap();
    let session = id(IdKind::Object, "session");
    let session_contract = id(IdKind::Contract, "session");
    let gpu_contract = id(IdKind::Contract, "gpu");
    let public = DeviceOffer::issue(
        &identity,
        session_contract,
        session,
        DeviceKind::Gpu,
        gpu_contract,
        ["submit"],
        [2; 32],
    )
    .unwrap();
    let private = Requirement::new(
        "private-gpu",
        DeviceKind::Gpu,
        gpu_contract,
        ["submit"],
        true,
    )
    .unwrap();
    let declassified = Requirement::new(
        "public-gpu",
        DeviceKind::Gpu,
        gpu_contract,
        ["submit"],
        false,
    )
    .unwrap();
    assert!(!private.matches(&public));
    assert!(declassified.matches(&public));
}

#[test]
fn an_offer_is_bound_to_its_session_signer_contract_and_exact_methods() {
    let identity = Identity::from_seed([72; 32]).unwrap();
    let session = id(IdKind::Object, "session");
    let session_contract = id(IdKind::Contract, "session");
    let display_contract = id(IdKind::Contract, "display");
    let offer = DeviceOffer::issue(
        &identity,
        session_contract,
        session,
        DeviceKind::Display,
        display_contract,
        ["present"],
        [3; 32],
    )
    .unwrap();
    assert_eq!(offer.owner(), identity.id());
    assert_eq!(offer.session(), session);
    assert_eq!(offer.contract(), display_contract);
    assert_eq!(
        offer.methods(),
        &["present".to_owned()].into_iter().collect()
    );
    let decoded = DeviceOffer::decode(
        c9_min::record::SignedRecord::decode(&offer.encode().unwrap()).unwrap(),
        session_contract,
    )
    .unwrap();
    assert_eq!(decoded, offer);
    assert!(
        DeviceOffer::decode(
            c9_min::record::SignedRecord::decode(&offer.encode().unwrap()).unwrap(),
            id(IdKind::Contract, "wrong"),
        )
        .is_err()
    );
}
