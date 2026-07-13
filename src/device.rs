//! Signed resource offers and deterministic requirement matching.

use std::collections::BTreeSet;

use c9_min::{
    canonical::Value,
    id::{Id, IdKind},
    record::{Identity, RecordBody, SignedRecord},
};

use crate::{Error, Result};

const OFFER_OPERATION: &str = "world.session.offer";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum DeviceKind {
    Storage,
    Compute,
    Gpu,
    Display,
    Input,
    View,
    Agent,
}

impl DeviceKind {
    const fn code(self) -> u8 {
        self as u8
    }

    fn decode(value: &Value) -> Result<Self> {
        Ok(match value.as_u64() {
            Some(0) => Self::Storage,
            Some(1) => Self::Compute,
            Some(2) => Self::Gpu,
            Some(3) => Self::Display,
            Some(4) => Self::Input,
            Some(5) => Self::View,
            Some(6) => Self::Agent,
            _ => return Err(Error::Invalid("unknown device kind")),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceOffer {
    id: Id,
    session: Id,
    owner: Id,
    kind: DeviceKind,
    contract: Id,
    methods: BTreeSet<String>,
    nonce: [u8; 32],
    record: SignedRecord,
}

impl DeviceOffer {
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        identity: &Identity,
        session_contract: Id,
        session: Id,
        kind: DeviceKind,
        contract: Id,
        methods: impl IntoIterator<Item = impl Into<String>>,
        nonce: [u8; 32],
    ) -> Result<Self> {
        let methods = methods.into_iter().map(Into::into).collect::<BTreeSet<_>>();
        validate(session, identity.id(), contract, &methods)?;
        if session_contract.kind() != IdKind::Contract {
            return Err(Error::Invalid("offer requires a ContractID"));
        }
        let payload = offer_value(session, identity.id(), kind, contract, &methods, nonce);
        let body = RecordBody::new(
            [],
            session_contract,
            identity.id(),
            OFFER_OPERATION,
            payload,
            Value::Null,
        )
        .map_err(Error::external)?;
        let record = identity.sign(body).map_err(Error::external)?;
        Self::decode(record, session_contract)
    }

    pub fn decode(record: SignedRecord, session_contract: Id) -> Result<Self> {
        record.verify().map_err(Error::external)?;
        let body = record.body();
        if body.contract() != session_contract
            || body.operation() != OFFER_OPERATION
            || body.result() != &Value::Null
            || !body.parents().is_empty()
        {
            return Err(Error::Invalid("record is not a device offer"));
        }
        let fields = array(body.payload(), 7)?;
        if fields[0].as_u64() != Some(2) {
            return Err(Error::Invalid("unsupported device offer version"));
        }
        let session = typed_id(&fields[1], IdKind::Object)?;
        let owner = typed_id(&fields[2], IdKind::Principal)?;
        let kind = DeviceKind::decode(&fields[3])?;
        let contract = typed_id(&fields[4], IdKind::Contract)?;
        let methods = string_set(&fields[5])?;
        let nonce = bytes32(&fields[6])?;
        validate(session, owner, contract, &methods)?;
        if body.author() != owner {
            return Err(Error::Invalid("device offer signer is not its owner"));
        }
        let expected = offer_value(session, owner, kind, contract, &methods, nonce);
        if body.payload() != &expected {
            return Err(Error::Invalid("noncanonical device offer"));
        }
        let id = record.content_id().map_err(Error::external)?;
        Ok(Self {
            id,
            session,
            owner,
            kind,
            contract,
            methods,
            nonce,
            record,
        })
    }

    pub const fn id(&self) -> Id {
        self.id
    }

    pub const fn session(&self) -> Id {
        self.session
    }

    pub const fn owner(&self) -> Id {
        self.owner
    }

    pub const fn kind(&self) -> DeviceKind {
        self.kind
    }

    pub const fn contract(&self) -> Id {
        self.contract
    }

    pub(crate) fn session_contract(&self) -> Id {
        self.record.body().contract()
    }

    pub fn methods(&self) -> &BTreeSet<String> {
        &self.methods
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.record.encode().map_err(Error::external)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Requirement {
    pub role: String,
    pub kind: DeviceKind,
    pub contract: Id,
    pub methods: BTreeSet<String>,
    pub private_data: bool,
}

impl Requirement {
    pub fn new(
        role: impl Into<String>,
        kind: DeviceKind,
        contract: Id,
        methods: impl IntoIterator<Item = impl Into<String>>,
        private_data: bool,
    ) -> Result<Self> {
        let requirement = Self {
            role: role.into(),
            kind,
            contract,
            methods: methods.into_iter().map(Into::into).collect(),
            private_data,
        };
        requirement.verify()?;
        Ok(requirement)
    }

    pub fn verify(&self) -> Result<()> {
        if self.role.is_empty()
            || self.role.len() > 128
            || self.contract.kind() != IdKind::Contract
            || self.methods.is_empty()
            || self.methods.len() > 64
            || self
                .methods
                .iter()
                .any(|method| method.is_empty() || method.len() > 64)
        {
            return Err(Error::Invalid("invalid device requirement"));
        }
        Ok(())
    }

    pub fn matches(&self, offer: &DeviceOffer) -> bool {
        self.kind == offer.kind
            && self.contract == offer.contract
            && self.methods.is_subset(&offer.methods)
            && !self.private_data
    }

    fn canonical(&self) -> Value {
        Value::Array(vec![
            Value::text(&self.role),
            Value::from(self.kind.code() as u32),
            self.contract.value(),
            Value::Array(self.methods.iter().map(Value::text).collect()),
            Value::from(self.private_data),
        ])
    }

    fn decode(value: &Value) -> Result<Self> {
        let fields = array(value, 5)?;
        let requirement = Self::new(
            fields[0]
                .as_text()
                .ok_or(Error::Invalid("invalid requirement role"))?,
            DeviceKind::decode(&fields[1])?,
            typed_id(&fields[2], IdKind::Contract)?,
            string_set(&fields[3])?,
            boolean(&fields[4])?,
        )?;
        if requirement.canonical() != *value {
            return Err(Error::Invalid("noncanonical device requirement"));
        }
        Ok(requirement)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    pub requirement: Requirement,
    pub offer: Id,
}

impl Binding {
    pub fn new(requirement: Requirement, offer: &DeviceOffer) -> Result<Self> {
        requirement.verify()?;
        if !requirement.matches(offer) {
            return Err(Error::Invalid(
                "offer does not satisfy its committed requirement",
            ));
        }
        Ok(Self {
            requirement,
            offer: offer.id(),
        })
    }

    pub fn role(&self) -> &str {
        &self.requirement.role
    }

    pub fn verify(&self, offer: &DeviceOffer) -> Result<()> {
        if self.offer != offer.id() || !self.requirement.matches(offer) {
            return Err(Error::Invalid(
                "binding no longer satisfies its requirement",
            ));
        }
        Ok(())
    }

    pub(crate) fn canonical(&self) -> Value {
        Value::Array(vec![self.requirement.canonical(), self.offer.value()])
    }

    pub(crate) fn decode(value: &Value) -> Result<Self> {
        let fields = array(value, 2)?;
        Ok(Self {
            requirement: Requirement::decode(&fields[0])?,
            offer: typed_id(&fields[1], IdKind::Content)?,
        })
    }
}

fn offer_value(
    session: Id,
    owner: Id,
    kind: DeviceKind,
    contract: Id,
    methods: &BTreeSet<String>,
    nonce: [u8; 32],
) -> Value {
    Value::Array(vec![
        Value::from(2_u32),
        session.value(),
        owner.value(),
        Value::from(kind.code() as u32),
        contract.value(),
        Value::Array(methods.iter().map(Value::text).collect()),
        Value::Bytes(nonce.to_vec()),
    ])
}

fn validate(session: Id, owner: Id, contract: Id, methods: &BTreeSet<String>) -> Result<()> {
    if session.kind() != IdKind::Object
        || owner.kind() != IdKind::Principal
        || contract.kind() != IdKind::Contract
        || methods.is_empty()
        || methods.len() > 64
        || methods
            .iter()
            .any(|method| method.is_empty() || method.len() > 64)
    {
        return Err(Error::Invalid("invalid device offer"));
    }
    Ok(())
}

fn array(value: &Value, length: usize) -> Result<&[Value]> {
    value
        .as_array()
        .filter(|values| values.len() == length)
        .ok_or(Error::Invalid("malformed device offer"))
}

fn typed_id(value: &Value, kind: IdKind) -> Result<Id> {
    Id::from_value(value, Some(kind)).map_err(Error::external)
}

fn boolean(value: &Value) -> Result<bool> {
    match value {
        Value::Bool(value) => Ok(*value),
        _ => Err(Error::Invalid("expected boolean")),
    }
}

fn bytes32(value: &Value) -> Result<[u8; 32]> {
    value
        .as_bytes()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(Error::Invalid("expected 32 bytes"))
}

fn string_set(value: &Value) -> Result<BTreeSet<String>> {
    let values = value
        .as_array()
        .ok_or(Error::Invalid("methods must be an array"))?;
    let mut methods = BTreeSet::new();
    for value in values {
        let method = value
            .as_text()
            .filter(|method| !method.is_empty() && method.len() <= 64)
            .ok_or(Error::Invalid("invalid method"))?;
        if !methods.insert(method.to_owned()) {
            return Err(Error::Invalid("duplicate method"));
        }
    }
    Ok(methods)
}
