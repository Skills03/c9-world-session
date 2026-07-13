//! Safe branches: one exact owner-released input, an isolated Actor, and an approved merge.

use std::collections::BTreeSet;

use c9_min::{
    canonical::Value,
    demo::{projected_object_value, remote_execute},
    id::{Id, IdKind, domain_hash},
    mesh::DirectLink,
    node::{ExecutionEvidence, SovereignNode},
    record::{Identity, RecordBody, SignedRecord},
    store::CallId,
};

use crate::{DeviceKind, Error, Lifecycle, Result, WorldRun};

const RELEASE_OPERATION: &str = "world.branch.release";
const APPROVE_OPERATION: &str = "world.branch.approve";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BranchProposal {
    id: Id,
    pub session: Id,
    pub data: Id,
    pub base_heads: BTreeSet<Id>,
    pub actor: Id,
    pub image: Id,
    pub proposed: Value,
    pub run_receipt: Id,
    pub write_receipt: Id,
    pub input_disclosure_receipt: Id,
    pub output_disclosure_receipt: Id,
    release: SignedRecord,
    receipt_records: Vec<SignedRecord>,
    approval: Option<MergeApproval>,
    nonce: [u8; 32],
}

impl BranchProposal {
    #[allow(clippy::too_many_arguments)]
    fn new(
        session: Id,
        data: Id,
        base_heads: BTreeSet<Id>,
        actor: Id,
        image: Id,
        proposed: Value,
        run_receipt: Id,
        write_receipt: Id,
        input_disclosure_receipt: Id,
        output_disclosure_receipt: Id,
        release: SignedRecord,
        receipt_records: Vec<SignedRecord>,
        nonce: [u8; 32],
    ) -> Result<Self> {
        let release_id = release.content_id().map_err(Error::external)?;
        let id = proposal_id(
            session,
            data,
            &base_heads,
            actor,
            image,
            &proposed,
            run_receipt,
            write_receipt,
            input_disclosure_receipt,
            output_disclosure_receipt,
            release_id,
            nonce,
        )?;
        let proposal = Self {
            id,
            session,
            data,
            base_heads,
            actor,
            image,
            proposed,
            run_receipt,
            write_receipt,
            input_disclosure_receipt,
            output_disclosure_receipt,
            release,
            receipt_records,
            approval: None,
            nonce,
        };
        proposal.verify()?;
        Ok(proposal)
    }

    pub const fn id(&self) -> Id {
        self.id
    }

    pub fn owner(&self) -> Id {
        self.release.body().author()
    }

    pub fn approval_contract(&self) -> Id {
        self.release.body().contract()
    }

    pub const fn approved(&self) -> bool {
        self.approval.is_some()
    }

    pub fn approve(&self, identity: &Identity, nonce: [u8; 32]) -> Result<Self> {
        self.verify()?;
        if self.approval.is_some() {
            return Err(Error::Invalid("branch proposal is already approved"));
        }
        let mut approved = self.clone();
        approved.approval = Some(MergeApproval::issue(identity, self, nonce)?);
        approved.verify()?;
        Ok(approved)
    }

    pub fn verify(&self) -> Result<()> {
        let release_id = self.release.content_id().map_err(Error::external)?;
        let (_recipient, _offer) = self.verify_release()?;
        let receipt_ids = [
            self.run_receipt,
            self.write_receipt,
            self.input_disclosure_receipt,
            self.output_disclosure_receipt,
        ];
        if self.receipt_records.len() != receipt_ids.len() {
            return Err(Error::Invalid("branch Receipt records are incomplete"));
        }
        for (record, expected) in self.receipt_records.iter().zip(receipt_ids) {
            record.verify().map_err(Error::external)?;
            if record.receipt_id().map_err(Error::external)? != expected {
                return Err(Error::Invalid("branch Receipt record ID changed"));
            }
        }
        if self.session.kind() != IdKind::Object
            || self.data.kind() != IdKind::Object
            || self.base_heads.is_empty()
            || self
                .base_heads
                .iter()
                .any(|id| id.kind() != IdKind::Content)
            || self.actor.kind() != IdKind::Actor
            || self.image.kind() != IdKind::Content
            || [
                self.run_receipt,
                self.write_receipt,
                self.input_disclosure_receipt,
                self.output_disclosure_receipt,
            ]
            .into_iter()
            .any(|id| id.kind() != IdKind::Receipt)
            || proposal_id(
                self.session,
                self.data,
                &self.base_heads,
                self.actor,
                self.image,
                &self.proposed,
                self.run_receipt,
                self.write_receipt,
                self.input_disclosure_receipt,
                self.output_disclosure_receipt,
                release_id,
                self.nonce,
            )? != self.id
        {
            return Err(Error::Invalid("invalid branch proposal"));
        }
        if let Some(approval) = &self.approval {
            approval.verify(self)?;
        }
        Ok(())
    }

    fn verify_release(&self) -> Result<(Id, Id)> {
        self.release.verify().map_err(Error::external)?;
        let body = self.release.body();
        let fields = array(body.payload(), 7, "malformed branch input release")?;
        let recipient = typed_id(&fields[3], IdKind::Principal)?;
        let offer = typed_id(&fields[4], IdKind::Content)?;
        let nonce = bytes32(&fields[6])?;
        let parents = self.base_heads.iter().copied().collect::<Vec<_>>();
        if fields[0].as_u64() != Some(1)
            || body.author().kind() != IdKind::Principal
            || body.contract().kind() != IdKind::Contract
            || body.operation() != RELEASE_OPERATION
            || body.result() != &Value::Null
            || body.parents() != parents
            || typed_id(&fields[1], IdKind::Object)? != self.session
            || typed_id(&fields[2], IdKind::Object)? != self.data
            || nonce != self.nonce
            || body.payload()
                != &release_value(
                    self.session,
                    self.data,
                    recipient,
                    offer,
                    fields[5].clone(),
                    nonce,
                )
        {
            return Err(Error::Invalid(
                "branch input was not exactly owner-released",
            ));
        }
        Ok((recipient, offer))
    }

    pub(crate) fn canonical(&self) -> Result<Value> {
        Ok(Value::Array(vec![
            Value::from(3_u32),
            self.id.value(),
            self.session.value(),
            self.data.value(),
            Value::Array(self.base_heads.iter().copied().map(Id::value).collect()),
            self.actor.value(),
            self.image.value(),
            self.proposed.clone(),
            self.run_receipt.value(),
            self.write_receipt.value(),
            self.input_disclosure_receipt.value(),
            self.output_disclosure_receipt.value(),
            Value::Bytes(self.release.encode().map_err(Error::external)?),
            match &self.approval {
                Some(approval) => Value::Bytes(approval.record.encode().map_err(Error::external)?),
                None => Value::Null,
            },
            Value::Array(
                self.receipt_records
                    .iter()
                    .map(|record| record.encode().map(Value::Bytes).map_err(Error::external))
                    .collect::<Result<_>>()?,
            ),
            Value::Bytes(self.nonce.to_vec()),
        ]))
    }

    pub(crate) fn decode(value: &Value) -> Result<Self> {
        let fields = array(value, 16, "malformed branch proposal")?;
        if fields[0].as_u64() != Some(3) {
            return Err(Error::Invalid("unsupported branch proposal"));
        }
        let mut proposal = Self {
            id: typed_id(&fields[1], IdKind::Content)?,
            session: typed_id(&fields[2], IdKind::Object)?,
            data: typed_id(&fields[3], IdKind::Object)?,
            base_heads: id_set(&fields[4], IdKind::Content)?,
            actor: typed_id(&fields[5], IdKind::Actor)?,
            image: typed_id(&fields[6], IdKind::Content)?,
            proposed: fields[7].clone(),
            run_receipt: typed_id(&fields[8], IdKind::Receipt)?,
            write_receipt: typed_id(&fields[9], IdKind::Receipt)?,
            input_disclosure_receipt: typed_id(&fields[10], IdKind::Receipt)?,
            output_disclosure_receipt: typed_id(&fields[11], IdKind::Receipt)?,
            release: SignedRecord::decode(
                fields[12]
                    .as_bytes()
                    .ok_or(Error::Invalid("release must be encoded bytes"))?,
            )
            .map_err(Error::external)?,
            receipt_records: fields[14]
                .as_array()
                .ok_or(Error::Invalid("Receipt records must be an array"))?
                .iter()
                .map(|value| {
                    SignedRecord::decode(
                        value
                            .as_bytes()
                            .ok_or(Error::Invalid("Receipt must be encoded bytes"))?,
                    )
                    .map_err(Error::external)
                })
                .collect::<Result<_>>()?,
            approval: None,
            nonce: bytes32(&fields[15])?,
        };
        proposal.verify()?;
        if fields[13] != Value::Null {
            let record = SignedRecord::decode(
                fields[13]
                    .as_bytes()
                    .ok_or(Error::Invalid("approval must be encoded bytes"))?,
            )
            .map_err(Error::external)?;
            proposal.approval = Some(MergeApproval::decode(record, &proposal)?);
        }
        proposal.verify()?;
        if proposal.canonical()? != *value {
            return Err(Error::Invalid("noncanonical branch proposal"));
        }
        Ok(proposal)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct MergeApproval {
    record: SignedRecord,
}

impl MergeApproval {
    fn issue(identity: &Identity, proposal: &BranchProposal, nonce: [u8; 32]) -> Result<Self> {
        proposal.verify()?;
        if identity.id() != proposal.owner() {
            return Err(Error::Invalid("only the World owner may approve a merge"));
        }
        let body = RecordBody::new(
            [proposal.id()],
            proposal.approval_contract(),
            proposal.owner(),
            APPROVE_OPERATION,
            approval_value(proposal.id(), proposal.owner(), nonce),
            Value::Null,
        )
        .map_err(Error::external)?;
        Self::decode(identity.sign(body).map_err(Error::external)?, proposal)
    }

    fn decode(record: SignedRecord, proposal: &BranchProposal) -> Result<Self> {
        record.verify().map_err(Error::external)?;
        let body = record.body();
        let fields = array(body.payload(), 4, "malformed merge approval")?;
        let nonce = bytes32(&fields[3])?;
        if fields[0].as_u64() != Some(1)
            || body.contract() != proposal.approval_contract()
            || body.author() != proposal.owner()
            || body.operation() != APPROVE_OPERATION
            || body.result() != &Value::Null
            || body.parents() != [proposal.id()]
            || typed_id(&fields[1], IdKind::Content)? != proposal.id()
            || typed_id(&fields[2], IdKind::Principal)? != proposal.owner()
            || body.payload() != &approval_value(proposal.id(), proposal.owner(), nonce)
        {
            return Err(Error::Invalid("merge approval is not bound to this World"));
        }
        Ok(Self { record })
    }

    fn verify(&self, proposal: &BranchProposal) -> Result<()> {
        Self::decode(self.record.clone(), proposal).map(|_| ())
    }
}

pub struct BranchRun;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergeCommit {
    pub event: Id,
    pub receipt: Id,
    pub broker_receipt: Id,
}

impl BranchRun {
    #[allow(clippy::too_many_arguments)]
    pub fn execute(
        link: &mut DirectLink,
        caller: &mut SovereignNode,
        executor: &mut SovereignNode,
        image: SignedRecord,
        world: &WorldRun,
        role: &str,
        owner: &Identity,
        nonce: [u8; 32],
        channel: u64,
    ) -> Result<(BranchProposal, ExecutionEvidence)> {
        world.verify()?;
        if owner.id() != world.owner {
            return Err(Error::Invalid("branch release requires the World owner"));
        }
        let binding = world
            .bindings
            .get(role)
            .ok_or(Error::Invalid("branch compute role is not bound"))?;
        let offer = world
            .offers
            .get(&binding.offer)
            .ok_or(Error::Invalid("branch compute offer is unavailable"))?;
        binding.verify(offer)?;
        let data_owner = caller
            .who_has_access(world.data)
            .map_err(Error::external)?
            .owner;
        if data_owner != world.owner
            || binding.requirement.private_data
            || !matches!(
                offer.kind(),
                DeviceKind::Compute | DeviceKind::Gpu | DeviceKind::Agent
            )
            || offer.owner() != executor.principal()
        {
            return Err(Error::Invalid(
                "borrowed compute requires an exact owner release",
            ));
        }
        let base_heads = caller.heads(world.data).map_err(Error::external)?.clone();
        let input = caller
            .current_private_value(world.data)
            .map_err(Error::external)?
            .clone();
        let release = owner
            .sign(
                RecordBody::new(
                    base_heads.iter().copied(),
                    world.admission.contract(),
                    world.owner,
                    RELEASE_OPERATION,
                    release_value(
                        world.session,
                        world.data,
                        executor.principal(),
                        offer.id(),
                        input.clone(),
                        nonce,
                    ),
                    Value::Null,
                )
                .map_err(Error::external)?,
            )
            .map_err(Error::external)?;
        let input_disclosure_receipt = caller
            .receipt_disclosure(
                executor.principal(),
                &input,
                "world.branch.input",
                call_id(nonce, "input-disclosure")?,
            )
            .map_err(Error::external)?;
        let release = Box::new((base_heads, release, input_disclosure_receipt));
        let execution = std::thread::scope(|scope| -> Result<_> {
            let link = &mut *link;
            let caller = &mut *caller;
            let executor = &mut *executor;
            std::thread::Builder::new()
                .stack_size(8 * 1024 * 1024)
                .spawn_scoped(scope, move || {
                    remote_execute(link, caller, executor, image, input, nonce, channel)
                })
                .map_err(Error::external)?
                .join()
                .map_err(|_| Error::Invalid("remote runtime panicked"))?
                .map_err(Error::external)
        })?;
        let (base_heads, release, input_disclosure_receipt) = *release;
        let proposal = Self::capture(
            world,
            base_heads,
            release,
            input_disclosure_receipt,
            &execution,
            caller,
            executor,
            nonce,
        )?;
        Ok((proposal, execution))
    }

    #[allow(clippy::too_many_arguments)]
    fn capture(
        world: &WorldRun,
        base_heads: BTreeSet<Id>,
        release: SignedRecord,
        input_disclosure_receipt: Id,
        execution: &ExecutionEvidence,
        caller: &SovereignNode,
        executor: &SovereignNode,
        nonce: [u8; 32],
    ) -> Result<BranchProposal> {
        if execution.requested_by != caller.principal()
            || execution.executor != executor.principal()
            || execution.net_handle_present
            || execution.secret_handle_present
            || execution.input_handle.methods != BTreeSet::from(["read".into()])
            || execution.output_handle.methods != BTreeSet::from(["replace".into()])
        {
            return Err(Error::Invalid(
                "branch Actor received ambient or excessive authority",
            ));
        }
        let output_disclosure_receipt = execution
            .disclosure_receipt
            .ok_or(Error::Invalid("remote output has no disclosure Receipt"))?;
        let receipt_records = [
            execution.run_receipt,
            execution.write_receipt,
            input_disclosure_receipt,
            output_disclosure_receipt,
        ]
        .into_iter()
        .map(|receipt| {
            trusted_receipt(caller, receipt)
                .or_else(|| trusted_receipt(executor, receipt))
                .ok_or(Error::Invalid(
                    "branch consequence has no trusted Kernel Receipt",
                ))
        })
        .collect::<Result<Vec<_>>>()?;
        BranchProposal::new(
            world.session,
            world.data,
            base_heads,
            execution.actor,
            execution.image,
            projected_object_value(&execution.output)
                .ok_or(Error::Invalid("remote Actor returned no proposed value"))?
                .clone(),
            execution.run_receipt,
            execution.write_receipt,
            input_disclosure_receipt,
            output_disclosure_receipt,
            release,
            receipt_records,
            nonce,
        )
    }

    pub fn merge(node: &mut SovereignNode, proposal: &BranchProposal) -> Result<MergeCommit> {
        proposal.verify()?;
        proposal
            .approval
            .as_ref()
            .ok_or(Error::Invalid("branch proposal has no owner approval"))?
            .verify(proposal)?;
        let world = WorldRun::decode(
            node.current_private_value(proposal.session)
                .map_err(Error::external)?,
        )?;
        if world.lifecycle != Lifecycle::Active
            || world
                .branch
                .as_ref()
                .map(BranchProposal::canonical)
                .transpose()?
                != Some(proposal.canonical()?)
        {
            return Err(Error::Invalid(
                "branch is not current active World authority",
            ));
        }
        let heads = node.heads(proposal.data).map_err(Error::external)?.clone();
        if heads != proposal.base_heads {
            return Err(Error::Invalid("branch base is stale"));
        }
        let commit = node
            .edit_private(proposal.data, proposal.proposed.clone())
            .map_err(Error::external)?;
        Ok(MergeCommit {
            event: commit.event,
            receipt: commit.receipt,
            broker_receipt: commit.broker_receipt,
        })
    }
}

fn release_value(
    session: Id,
    data: Id,
    recipient: Id,
    offer: Id,
    input: Value,
    nonce: [u8; 32],
) -> Value {
    Value::Array(vec![
        Value::from(1_u32),
        session.value(),
        data.value(),
        recipient.value(),
        offer.value(),
        input,
        Value::Bytes(nonce.to_vec()),
    ])
}

fn approval_value(proposal: Id, owner: Id, nonce: [u8; 32]) -> Value {
    Value::Array(vec![
        Value::from(1_u32),
        proposal.value(),
        owner.value(),
        Value::Bytes(nonce.to_vec()),
    ])
}

fn trusted_receipt(node: &SovereignNode, receipt: Id) -> Option<SignedRecord> {
    node.receipt_record(receipt)
        .filter(|record| record.verify().is_ok() && record.receipt_id().ok() == Some(receipt))
}

#[allow(clippy::too_many_arguments)]
fn proposal_id(
    session: Id,
    data: Id,
    base_heads: &BTreeSet<Id>,
    actor: Id,
    image: Id,
    proposed: &Value,
    run_receipt: Id,
    write_receipt: Id,
    input_disclosure_receipt: Id,
    output_disclosure_receipt: Id,
    release: Id,
    nonce: [u8; 32],
) -> Result<Id> {
    Id::derive(
        IdKind::Content,
        "c9-world-branch-proposal-v2",
        2,
        &Value::Array(vec![
            session.value(),
            data.value(),
            Value::Array(base_heads.iter().copied().map(Id::value).collect()),
            actor.value(),
            image.value(),
            proposed.clone(),
            run_receipt.value(),
            write_receipt.value(),
            input_disclosure_receipt.value(),
            output_disclosure_receipt.value(),
            release.value(),
            Value::Bytes(nonce.to_vec()),
        ]),
    )
    .map_err(Error::external)
}

fn call_id(nonce: [u8; 32], label: &str) -> Result<CallId> {
    let digest = domain_hash(
        "c9-world-branch-call",
        1,
        &Value::Array(vec![Value::Bytes(nonce.to_vec()), Value::text(label)]),
    )
    .map_err(Error::external)?;
    Ok(CallId::from_bytes(digest))
}

fn array<'a>(value: &'a Value, length: usize, message: &'static str) -> Result<&'a [Value]> {
    value
        .as_array()
        .filter(|fields| fields.len() == length)
        .ok_or(Error::Invalid(message))
}

fn typed_id(value: &Value, kind: IdKind) -> Result<Id> {
    Id::from_value(value, Some(kind)).map_err(Error::external)
}

fn id_set(value: &Value, kind: IdKind) -> Result<BTreeSet<Id>> {
    value
        .as_array()
        .ok_or(Error::Invalid("IDs must be an array"))?
        .iter()
        .map(|value| typed_id(value, kind))
        .collect()
}

fn bytes32(value: &Value) -> Result<[u8; 32]> {
    value
        .as_bytes()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(Error::Invalid("expected 32 bytes"))
}
