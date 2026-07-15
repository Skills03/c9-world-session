//! The whole temporary computer is one canonical value in one encrypted causal Object.

use std::collections::{BTreeMap, BTreeSet};

use c9_min::{
    canonical::Value,
    id::{Id, IdKind},
    node::{PrivateCommit, SovereignNode},
    record::{Identity, RecordBody, SignedRecord},
};
use c9_world_elegant::{Snapshot, World, WorldService};

use crate::{
    Binding, BranchProposal, DeviceKind, DeviceOffer, Error, InteractionLease, Requirement, Result,
};

const ADMIT_OPERATION: &str = "world.session.admit";
const STATE_OPERATION: &str = "world.session.state";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Admission {
    session: Id,
    owner: Id,
    objective: String,
    devices: BTreeSet<Id>,
    previous: Option<Id>,
    nonce: [u8; 32],
    record: SignedRecord,
}

impl Admission {
    pub fn issue(
        identity: &Identity,
        contract: Id,
        session: Id,
        objective: impl Into<String>,
        devices: impl IntoIterator<Item = Id>,
        nonce: [u8; 32],
    ) -> Result<Self> {
        let objective = objective.into();
        let devices = devices.into_iter().collect::<BTreeSet<_>>();
        validate_admission(session, identity.id(), &objective, &devices)?;
        if contract.kind() != IdKind::Contract {
            return Err(Error::Invalid("admission requires a ContractID"));
        }
        let payload = admission_value(session, identity.id(), &objective, &devices, None, nonce);
        let body = RecordBody::new(
            [],
            contract,
            identity.id(),
            ADMIT_OPERATION,
            payload,
            Value::Null,
        )
        .map_err(Error::external)?;
        Self::decode(identity.sign(body).map_err(Error::external)?)
    }

    pub fn extend(
        identity: &Identity,
        previous: &Self,
        devices: impl IntoIterator<Item = Id>,
        nonce: [u8; 32],
    ) -> Result<Self> {
        if identity.id() != previous.owner {
            return Err(Error::Invalid("only the owner may extend an admission"));
        }
        let mut admitted = previous.devices.clone();
        admitted.extend(devices);
        if admitted == previous.devices {
            return Err(Error::Invalid("admission extension adds no device"));
        }
        validate_admission(
            previous.session,
            previous.owner,
            &previous.objective,
            &admitted,
        )?;
        let parent = previous.id()?;
        let payload = admission_value(
            previous.session,
            previous.owner,
            &previous.objective,
            &admitted,
            Some(parent),
            nonce,
        );
        let body = RecordBody::new(
            [parent],
            previous.contract(),
            previous.owner,
            ADMIT_OPERATION,
            payload,
            Value::Null,
        )
        .map_err(Error::external)?;
        let next = Self::decode(identity.sign(body).map_err(Error::external)?)?;
        if !next.extends(previous) {
            return Err(Error::Invalid("invalid admission extension"));
        }
        Ok(next)
    }

    pub fn decode(record: SignedRecord) -> Result<Self> {
        record.verify().map_err(Error::external)?;
        let body = record.body();
        if body.contract().kind() != IdKind::Contract
            || body.operation() != ADMIT_OPERATION
            || body.result() != &Value::Null
        {
            return Err(Error::Invalid("record is not a session admission"));
        }
        let fields = array(body.payload(), 7, "malformed session admission")?;
        if fields[0].as_u64() != Some(1) {
            return Err(Error::Invalid("unsupported session admission"));
        }
        let session = typed_id(&fields[1], IdKind::Object)?;
        let owner = typed_id(&fields[2], IdKind::Principal)?;
        let objective = text(&fields[3], 1, 4096)?.to_owned();
        let devices = id_set(&fields[4], IdKind::Principal)?;
        let previous = optional_id(&fields[5], IdKind::Content)?;
        let nonce = bytes32(&fields[6])?;
        validate_admission(session, owner, &objective, &devices)?;
        let expected_parents = previous.into_iter().collect::<Vec<_>>();
        if body.author() != owner
            || body.parents() != expected_parents
            || body.payload()
                != &admission_value(session, owner, &objective, &devices, previous, nonce)
        {
            return Err(Error::Invalid(
                "session admission signer or encoding is invalid",
            ));
        }
        Ok(Self {
            session,
            owner,
            objective,
            devices,
            previous,
            nonce,
            record,
        })
    }

    pub const fn session(&self) -> Id {
        self.session
    }

    pub const fn owner(&self) -> Id {
        self.owner
    }

    pub fn objective(&self) -> &str {
        &self.objective
    }

    pub fn devices(&self) -> &BTreeSet<Id> {
        &self.devices
    }

    pub fn contract(&self) -> Id {
        self.record.body().contract()
    }

    pub fn id(&self) -> Result<Id> {
        self.record.content_id().map_err(Error::external)
    }

    pub const fn previous(&self) -> Option<Id> {
        self.previous
    }

    pub fn extends(&self, previous: &Self) -> bool {
        self.session == previous.session
            && self.owner == previous.owner
            && self.objective == previous.objective
            && self.contract() == previous.contract()
            && self.previous == previous.id().ok()
            && self.devices.is_superset(&previous.devices)
            && self.devices.len() > previous.devices.len()
    }

    fn encode(&self) -> Result<Vec<u8>> {
        self.record.encode().map_err(Error::external)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Lifecycle {
    Active,
    Left,
}

impl Lifecycle {
    fn decode(value: &Value) -> Result<Self> {
        Ok(match value.as_u64() {
            Some(0) => Self::Active,
            Some(1) => Self::Left,
            _ => return Err(Error::Invalid("invalid session lifecycle")),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorldRun {
    pub session: Id,
    pub owner: Id,
    pub objective: String,
    pub epoch: u64,
    pub admission: Admission,
    pub world_records: Vec<SignedRecord>,
    pub data: Id,
    pub replicas: BTreeSet<Id>,
    pub offers: BTreeMap<Id, DeviceOffer>,
    pub bindings: BTreeMap<String, Binding>,
    pub branch: Option<BranchProposal>,
    pub lease: Option<InteractionLease>,
    pub activity: Vec<SignedRecord>,
    pub authority_epoch: u64,
    pub lifecycle: Lifecycle,
    authorization: Option<SignedRecord>,
}

impl WorldRun {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        identity: &Identity,
        session: Id,
        admission: Admission,
        world_records: Vec<SignedRecord>,
        data: Id,
        replicas: BTreeSet<Id>,
    ) -> Result<Self> {
        if identity.id() != admission.owner() {
            return Err(Error::Invalid("only the owner may create a WorldRun"));
        }
        let mut run = Self {
            session,
            owner: admission.owner(),
            objective: admission.objective().to_owned(),
            epoch: 1,
            admission,
            world_records,
            data,
            replicas,
            offers: BTreeMap::new(),
            bindings: BTreeMap::new(),
            branch: None,
            lease: None,
            activity: Vec::new(),
            authority_epoch: 1,
            lifecycle: Lifecycle::Active,
            authorization: None,
        };
        run.verify_state()?;
        run.authorization = Some(run.sign_state(identity, [])?);
        run.verify()?;
        Ok(run)
    }

    pub fn snapshot(&self) -> Result<Snapshot> {
        let contract = self
            .world_records
            .first()
            .ok_or(Error::Invalid("WorldRun has no World history"))?
            .body()
            .contract();
        if contract
            != WorldService::new()
                .map_err(Error::external)?
                .contract()
                .id()
        {
            return Err(Error::Invalid(
                "WorldRun history uses a non-normative Contract",
            ));
        }
        let world = World::new(self.session, contract).map_err(Error::external)?;
        for record in &self.world_records {
            let event = world
                .decode_event(record.clone())
                .map_err(Error::external)?;
            if event.principal != self.owner {
                return Err(Error::Invalid(
                    "World history was not authored by its owner",
                ));
            }
        }
        let snapshot = world
            .materialize(self.world_records.clone())
            .map_err(Error::external)?;
        snapshot.verify().map_err(Error::external)?;
        Ok(snapshot)
    }

    fn verify_state(&self) -> Result<()> {
        if self.session.kind() != IdKind::Object
            || self.owner.kind() != IdKind::Principal
            || self.objective.is_empty()
            || self.objective.len() > 4096
            || self.epoch == 0
            || self.admission.session() != self.session
            || self.admission.owner() != self.owner
            || self.admission.objective() != self.objective
            || self.data.kind() != IdKind::Object
            || self.replicas.is_empty()
            || self
                .replicas
                .iter()
                .any(|id| id.kind() != IdKind::Principal || !self.admission.devices.contains(id))
            || self.authority_epoch == 0
            || self.authority_epoch > self.epoch
        {
            return Err(Error::Invalid("invalid WorldRun identity or continuity"));
        }
        let snapshot = self.snapshot()?;
        if snapshot.world != self.session || snapshot.archived || !snapshot.conflicts.is_empty() {
            return Err(Error::Invalid(
                "WorldRun requires one live conflict-free World",
            ));
        }
        for (id, offer) in &self.offers {
            if *id != offer.id()
                || offer.session() != self.session
                || !self.admission.devices.contains(&offer.owner())
                || offer.session_contract() != self.admission.contract()
            {
                return Err(Error::Invalid(
                    "WorldRun contains an unauthorized device offer",
                ));
            }
        }
        if self.bindings.iter().any(|(role, binding)| {
            role != binding.role()
                || self
                    .offers
                    .get(&binding.offer)
                    .is_none_or(|offer| binding.verify(offer).is_err())
        }) {
            return Err(Error::Invalid("invalid WorldRun binding"));
        }
        if let Some(branch) = &self.branch {
            branch.verify()?;
            if branch.session != self.session
                || branch.data != self.data
                || branch.owner() != self.owner
                || branch.approval_contract() != self.admission.contract()
            {
                return Err(Error::Invalid("branch belongs to another WorldRun"));
            }
        }
        if let Some(lease) = &self.lease {
            lease.verify()?;
            let display = self.offers.get(&lease.display_offer);
            let input = self.offers.get(&lease.input_offer);
            if lease.session != self.session
                || !self.admission.devices.contains(&lease.holder)
                || display.is_none_or(|offer| {
                    offer.kind() != DeviceKind::Display || offer.owner() != lease.holder
                })
                || input.is_none_or(|offer| {
                    offer.kind() != DeviceKind::Input || offer.owner() != lease.holder
                })
            {
                return Err(Error::Invalid("lease is not backed by the holder's offers"));
            }
        }
        let mut activity = BTreeSet::new();
        for receipt in &self.activity {
            receipt.verify().map_err(Error::external)?;
            if receipt.body().operation() != "receipt"
                || !self.admission.devices().contains(&receipt.body().author())
                || !activity.insert(receipt.receipt_id().map_err(Error::external)?)
            {
                return Err(Error::Invalid("invalid WorldRun activity Receipt"));
            }
        }
        if self.lifecycle == Lifecycle::Left
            && (!self.offers.is_empty()
                || !self.bindings.is_empty()
                || self.branch.is_some()
                || self.lease.is_some())
        {
            return Err(Error::Invalid(
                "a left WorldRun retains live session authority",
            ));
        }
        Ok(())
    }

    pub fn verify(&self) -> Result<()> {
        self.verify_state()?;
        let authorization = self
            .authorization
            .as_ref()
            .ok_or(Error::Invalid("WorldRun has no owner authorization"))?;
        authorization.verify().map_err(Error::external)?;
        let body = authorization.body();
        let expected_parents = if self.epoch == 1 { 0 } else { 1 };
        if body.contract() != self.admission.contract()
            || !self.admission.devices().contains(&body.author())
            || (self.epoch == 1 && body.author() != self.owner)
            || body.operation() != STATE_OPERATION
            || body.result() != &Value::Null
            || body.payload() != &self.core()?
            || body.parents().len() != expected_parents
            || body
                .parents()
                .iter()
                .any(|parent| parent.kind() != IdKind::Content)
        {
            return Err(Error::Invalid("invalid admitted-device WorldRun state"));
        }
        Ok(())
    }

    pub fn authorize(&self, identity: &Identity, mut next: Self) -> Result<Self> {
        self.verify()?;
        next.authorization = None;
        self.verify_state_transition(&next)?;
        let parent = self.authorization_id()?;
        next.authorization = Some(next.sign_state(identity, [parent])?);
        self.verify_transition(&next)?;
        Ok(next)
    }

    pub fn verify_transition(&self, next: &Self) -> Result<()> {
        self.verify()?;
        next.verify()?;
        let parent = self.authorization_id()?;
        if next
            .authorization
            .as_ref()
            .is_none_or(|record| record.body().parents() != [parent])
        {
            return Err(Error::Invalid("WorldRun authorization chain is broken"));
        }
        let signer = next
            .authorization
            .as_ref()
            .expect("verified above")
            .body()
            .author();
        if (next.admission != self.admission
            || next.replicas != self.replicas
            || next.lifecycle != self.lifecycle)
            && signer != self.owner
        {
            return Err(Error::Invalid(
                "only the owner may change membership or lifecycle",
            ));
        }
        self.verify_state_transition(next)
    }

    pub(crate) fn verify_receipt_successor(
        &self,
        next: &Self,
        receipt: &SignedRecord,
    ) -> Result<()> {
        self.verify_transition(next)?;
        let mut expected = self.clone();
        expected.epoch = expected
            .epoch
            .checked_add(1)
            .ok_or(Error::Invalid("epoch overflow"))?;
        expected.activity.push(receipt.clone());
        if expected.core()? != next.core()? {
            return Err(Error::Invalid(
                "Receipt successor contains unrelated changes",
            ));
        }
        Ok(())
    }

    fn verify_state_transition(&self, next: &Self) -> Result<()> {
        self.verify_state()?;
        next.verify_state()?;
        if next.session != self.session
            || next.owner != self.owner
            || next.objective != self.objective
            || (next.admission != self.admission && !next.admission.extends(&self.admission))
            || next.data != self.data
            || !next.replicas.is_superset(&self.replicas)
            || next.epoch
                != self
                    .epoch
                    .checked_add(1)
                    .ok_or(Error::Invalid("epoch overflow"))?
            || !next.world_records.starts_with(&self.world_records)
            || !next.activity.starts_with(&self.activity)
            || (next.lifecycle == Lifecycle::Active
                && self
                    .offers
                    .iter()
                    .any(|(id, offer)| next.offers.get(id) != Some(offer)))
            || (self.lifecycle == Lifecycle::Left && next.lifecycle != Lifecycle::Left)
        {
            return Err(Error::Invalid(
                "WorldRun transition rewrites durable identity or history",
            ));
        }
        match next.lifecycle {
            Lifecycle::Active => {
                if self.lifecycle != Lifecycle::Active
                    || next.authority_epoch != self.authority_epoch
                {
                    return Err(Error::Invalid(
                        "active transition changed the authority epoch",
                    ));
                }
            }
            Lifecycle::Left => {
                if self.lifecycle != Lifecycle::Active
                    || next.authority_epoch
                        != self
                            .authority_epoch
                            .checked_add(1)
                            .ok_or(Error::Invalid("authority epoch overflow"))?
                {
                    return Err(Error::Invalid("leave did not close the authority epoch"));
                }
            }
        }
        match (&self.lease, &next.lease) {
            (Some(previous), Some(current))
                if previous != current
                    && current.epoch
                        != previous
                            .epoch
                            .checked_add(1)
                            .ok_or(Error::Invalid("lease epoch overflow"))? =>
            {
                return Err(Error::Invalid(
                    "interaction lease did not advance exactly once",
                ));
            }
            (None, Some(current)) if current.epoch != 1 => {
                return Err(Error::Invalid("first interaction lease must use epoch one"));
            }
            (Some(_), None) if next.lifecycle != Lifecycle::Left => {
                return Err(Error::Invalid(
                    "active WorldRun dropped its interaction lease",
                ));
            }
            _ => {}
        }
        match (&self.branch, &next.branch) {
            (Some(_), None) if next.lifecycle == Lifecycle::Active => {
                return Err(Error::Invalid("active WorldRun dropped its branch"));
            }
            (Some(previous), Some(current))
                if previous.id() != current.id()
                    || (previous.approved() && !current.approved()) =>
            {
                return Err(Error::Invalid(
                    "branch proposal identity or approval state regressed",
                ));
            }
            _ => {}
        }
        Ok(())
    }

    fn core(&self) -> Result<Value> {
        Ok(Value::Array(vec![
            Value::from(3_u32),
            self.session.value(),
            self.owner.value(),
            Value::text(&self.objective),
            Value::from(self.epoch),
            Value::Bytes(self.admission.encode()?),
            Value::Array(
                self.world_records
                    .iter()
                    .map(|record| record.encode().map(Value::Bytes).map_err(Error::external))
                    .collect::<Result<_>>()?,
            ),
            self.data.value(),
            Value::Array(self.replicas.iter().copied().map(Id::value).collect()),
            Value::Array(
                self.offers
                    .values()
                    .map(|offer| offer.encode().map(Value::Bytes))
                    .collect::<Result<_>>()?,
            ),
            Value::Array(self.bindings.values().map(Binding::canonical).collect()),
            match &self.branch {
                Some(branch) => branch.canonical()?,
                None => Value::Null,
            },
            self.lease
                .as_ref()
                .map_or(Value::Null, InteractionLease::canonical),
            Value::Array(
                self.activity
                    .iter()
                    .map(|receipt| receipt.encode().map(Value::Bytes).map_err(Error::external))
                    .collect::<Result<_>>()?,
            ),
            Value::from(self.authority_epoch),
            Value::from(self.lifecycle as u32),
            Value::Map(vec![]),
        ]))
    }

    pub fn canonical(&self) -> Result<Value> {
        self.verify()?;
        self.signed_state()
    }

    pub(crate) fn signed_state(&self) -> Result<Value> {
        Ok(Value::Bytes(
            self.authorization
                .as_ref()
                .ok_or(Error::Invalid("WorldRun has no owner authorization"))?
                .encode()
                .map_err(Error::external)?,
        ))
    }

    pub fn decode(value: &Value) -> Result<Self> {
        let encoded = value
            .as_bytes()
            .ok_or(Error::Invalid("WorldRun must be an encoded signed Record"))?;
        let authorization = SignedRecord::decode(encoded).map_err(Error::external)?;
        let state = authorization.body().payload().clone();
        let fields = array(&state, 17, "malformed WorldRun")?;
        if fields[0].as_u64() != Some(3) || !matches!(fields[16], Value::Map(_)) {
            return Err(Error::Invalid("unsupported or extended WorldRun"));
        }
        let admission_bytes = fields[5]
            .as_bytes()
            .ok_or(Error::Invalid("admission must be encoded bytes"))?;
        let admission =
            Admission::decode(SignedRecord::decode(admission_bytes).map_err(Error::external)?)?;
        let records = fields[6]
            .as_array()
            .ok_or(Error::Invalid("World records must be an array"))?
            .iter()
            .map(|value| {
                let bytes = value
                    .as_bytes()
                    .ok_or(Error::Invalid("World Record must be encoded bytes"))?;
                SignedRecord::decode(bytes).map_err(Error::external)
            })
            .collect::<Result<Vec<_>>>()?;
        let mut offers = BTreeMap::new();
        for value in fields[9]
            .as_array()
            .ok_or(Error::Invalid("offers must be an array"))?
        {
            let bytes = value
                .as_bytes()
                .ok_or(Error::Invalid("offer must be encoded bytes"))?;
            let offer = DeviceOffer::decode(
                SignedRecord::decode(bytes).map_err(Error::external)?,
                admission.contract(),
            )?;
            if offers.insert(offer.id(), offer).is_some() {
                return Err(Error::Invalid("duplicate offer"));
            }
        }
        let mut bindings = BTreeMap::new();
        for value in fields[10]
            .as_array()
            .ok_or(Error::Invalid("bindings must be an array"))?
        {
            let binding = Binding::decode(value)?;
            if bindings
                .insert(binding.role().to_owned(), binding)
                .is_some()
            {
                return Err(Error::Invalid("duplicate binding"));
            }
        }
        let run = Self {
            session: typed_id(&fields[1], IdKind::Object)?,
            owner: typed_id(&fields[2], IdKind::Principal)?,
            objective: text(&fields[3], 1, 4096)?.to_owned(),
            epoch: fields[4]
                .as_u64()
                .ok_or(Error::Invalid("invalid WorldRun epoch"))?,
            admission,
            world_records: records,
            data: typed_id(&fields[7], IdKind::Object)?,
            replicas: id_set(&fields[8], IdKind::Principal)?,
            offers,
            bindings,
            branch: if fields[11] == Value::Null {
                None
            } else {
                Some(BranchProposal::decode(&fields[11])?)
            },
            lease: if fields[12] == Value::Null {
                None
            } else {
                Some(InteractionLease::decode(&fields[12])?)
            },
            activity: fields[13]
                .as_array()
                .ok_or(Error::Invalid("activity must be an array"))?
                .iter()
                .map(|value| {
                    SignedRecord::decode(
                        value
                            .as_bytes()
                            .ok_or(Error::Invalid("activity Receipt must be encoded bytes"))?,
                    )
                    .map_err(Error::external)
                })
                .collect::<Result<_>>()?,
            authority_epoch: fields[14]
                .as_u64()
                .ok_or(Error::Invalid("invalid authority epoch"))?,
            lifecycle: Lifecycle::decode(&fields[15])?,
            authorization: Some(authorization),
        };
        run.verify()?;
        if run.canonical()? != *value {
            return Err(Error::Invalid("noncanonical WorldRun"));
        }
        Ok(run)
    }

    pub fn leave(&self, identity: &Identity) -> Result<Self> {
        let mut next = self.clone();
        next.epoch = next
            .epoch
            .checked_add(1)
            .ok_or(Error::Invalid("epoch overflow"))?;
        next.offers.clear();
        next.bindings.clear();
        next.branch = None;
        next.lease = None;
        next.authority_epoch = next
            .authority_epoch
            .checked_add(1)
            .ok_or(Error::Invalid("authority epoch overflow"))?;
        next.lifecycle = Lifecycle::Left;
        self.authorize(identity, next)
    }

    pub fn record_receipt(&self, identity: &Identity, receipt: SignedRecord) -> Result<Self> {
        receipt.verify().map_err(Error::external)?;
        receipt.receipt_id().map_err(Error::external)?;
        if receipt.body().author() != identity.id()
            || !self.admission.devices().contains(&identity.id())
        {
            return Err(Error::Invalid(
                "activity Receipt is not from an admitted device",
            ));
        }
        let mut next = self.clone();
        next.epoch = next
            .epoch
            .checked_add(1)
            .ok_or(Error::Invalid("epoch overflow"))?;
        next.activity.push(receipt);
        self.authorize(identity, next)
    }

    fn sign_state(
        &self,
        identity: &Identity,
        parents: impl IntoIterator<Item = Id>,
    ) -> Result<SignedRecord> {
        if !self.admission.devices().contains(&identity.id()) {
            return Err(Error::Invalid(
                "only an admitted device may authorize WorldRun state",
            ));
        }
        identity
            .sign(
                RecordBody::new(
                    parents,
                    self.admission.contract(),
                    identity.id(),
                    STATE_OPERATION,
                    self.core()?,
                    Value::Null,
                )
                .map_err(Error::external)?,
            )
            .map_err(Error::external)
    }

    fn authorization_id(&self) -> Result<Id> {
        self.authorization
            .as_ref()
            .ok_or(Error::Invalid("WorldRun has no owner authorization"))?
            .content_id()
            .map_err(Error::external)
    }
}

pub struct Reconciler;

impl Reconciler {
    pub fn load(node: &SovereignNode, session: Id) -> Result<WorldRun> {
        WorldRun::decode(
            node.current_private_value(session)
                .map_err(Error::external)?,
        )
    }

    pub fn commit(
        node: &mut SovereignNode,
        previous: &WorldRun,
        next: &WorldRun,
    ) -> Result<PrivateCommit> {
        previous.verify_transition(next)?;
        if node
            .current_private_value(previous.session)
            .map_err(Error::external)?
            != &previous.canonical()?
        {
            return Err(Error::Invalid("reconciler observed a stale WorldRun"));
        }
        node.edit_private(next.session, next.canonical()?)
            .map_err(Error::external)
    }

    pub fn bind(
        run: &WorldRun,
        identity: &Identity,
        requirements: &[Requirement],
    ) -> Result<WorldRun> {
        run.verify()?;
        if run.lifecycle != Lifecycle::Active {
            return Err(Error::Invalid("cannot bind a left WorldRun"));
        }
        let mut requirements = requirements.to_vec();
        requirements.sort_by(|left, right| left.role.cmp(&right.role));
        if requirements
            .windows(2)
            .any(|pair| pair[0].role == pair[1].role)
        {
            return Err(Error::Invalid("duplicate requirement role"));
        }
        let mut used = BTreeSet::new();
        let mut bindings = BTreeMap::new();
        for requirement in requirements {
            let offer = run
                .offers
                .values()
                .filter(|offer| !used.contains(&offer.id()) && requirement.matches(offer))
                .min_by_key(|offer| offer.id())
                .ok_or(Error::Invalid(
                    "mandatory device requirement is unavailable",
                ))?;
            used.insert(offer.id());
            let role = requirement.role.clone();
            bindings.insert(role, Binding::new(requirement, offer)?);
        }
        let mut next = run.clone();
        next.epoch = next
            .epoch
            .checked_add(1)
            .ok_or(Error::Invalid("epoch overflow"))?;
        next.bindings = bindings;
        run.authorize(identity, next)
    }
}

fn admission_value(
    session: Id,
    owner: Id,
    objective: &str,
    devices: &BTreeSet<Id>,
    previous: Option<Id>,
    nonce: [u8; 32],
) -> Value {
    Value::Array(vec![
        Value::from(1_u32),
        session.value(),
        owner.value(),
        Value::text(objective),
        Value::Array(devices.iter().copied().map(Id::value).collect()),
        previous.map_or(Value::Null, Id::value),
        Value::Bytes(nonce.to_vec()),
    ])
}

fn validate_admission(
    session: Id,
    owner: Id,
    objective: &str,
    devices: &BTreeSet<Id>,
) -> Result<()> {
    if session.kind() != IdKind::Object
        || owner.kind() != IdKind::Principal
        || objective.is_empty()
        || objective.len() > 4096
        || devices.is_empty()
        || devices.len() > 64
        || devices.iter().any(|id| id.kind() != IdKind::Principal)
    {
        return Err(Error::Invalid("invalid session admission"));
    }
    Ok(())
}

fn array<'a>(value: &'a Value, length: usize, message: &'static str) -> Result<&'a [Value]> {
    value
        .as_array()
        .filter(|values| values.len() == length)
        .ok_or(Error::Invalid(message))
}

fn typed_id(value: &Value, kind: IdKind) -> Result<Id> {
    Id::from_value(value, Some(kind)).map_err(Error::external)
}

fn optional_id(value: &Value, kind: IdKind) -> Result<Option<Id>> {
    if value == &Value::Null {
        Ok(None)
    } else {
        typed_id(value, kind).map(Some)
    }
}

fn id_set(value: &Value, kind: IdKind) -> Result<BTreeSet<Id>> {
    let values = value
        .as_array()
        .ok_or(Error::Invalid("IDs must be an array"))?;
    let mut ids = BTreeSet::new();
    for value in values {
        if !ids.insert(typed_id(value, kind)?) {
            return Err(Error::Invalid("duplicate ID"));
        }
    }
    Ok(ids)
}

fn text(value: &Value, minimum: usize, maximum: usize) -> Result<&str> {
    value
        .as_text()
        .filter(|text| (minimum..=maximum).contains(&text.len()))
        .ok_or(Error::Invalid("invalid text"))
}

fn bytes32(value: &Value) -> Result<[u8; 32]> {
    value
        .as_bytes()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(Error::Invalid("expected 32 bytes"))
}
