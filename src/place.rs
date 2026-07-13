//! One epoch-fenced interaction authority moved atomically between Place principals.

use std::{collections::BTreeSet, path::Path};

use c9_min::{
    actor::Actor,
    canonical::Value,
    handle::{Evidence, Handle, HandleInfo, RevocationClass, Rights, Scope, Transfer},
    id::{Id, IdKind, domain_hash},
    kernel::Kernel,
    record::Identity,
    store::CallId,
};

use crate::{DeviceKind, DeviceOffer, Error, Result};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InteractionLease {
    pub session: Id,
    pub epoch: u64,
    pub holder: Id,
    pub display_offer: Id,
    pub input_offer: Id,
}

impl InteractionLease {
    pub fn new(
        session: Id,
        epoch: u64,
        holder: Id,
        display_offer: Id,
        input_offer: Id,
    ) -> Result<Self> {
        let lease = Self {
            session,
            epoch,
            holder,
            display_offer,
            input_offer,
        };
        lease.verify()?;
        Ok(lease)
    }

    pub fn verify(&self) -> Result<()> {
        if self.session.kind() != IdKind::Object
            || self.epoch == 0
            || self.holder.kind() != IdKind::Principal
            || self.display_offer.kind() != IdKind::Content
            || self.input_offer.kind() != IdKind::Content
        {
            return Err(Error::Invalid("invalid interaction lease"));
        }
        Ok(())
    }

    pub(crate) fn canonical(&self) -> Value {
        Value::Array(vec![
            Value::from(1_u32),
            self.session.value(),
            Value::from(self.epoch),
            self.holder.value(),
            self.display_offer.value(),
            self.input_offer.value(),
        ])
    }

    pub(crate) fn decode(value: &Value) -> Result<Self> {
        let fields = value
            .as_array()
            .filter(|fields| fields.len() == 6 && fields[0].as_u64() == Some(1))
            .ok_or(Error::Invalid("malformed interaction lease"))?;
        let lease = Self::new(
            typed_id(&fields[1], IdKind::Object)?,
            fields[2]
                .as_u64()
                .ok_or(Error::Invalid("invalid lease epoch"))?,
            typed_id(&fields[3], IdKind::Principal)?,
            typed_id(&fields[4], IdKind::Content)?,
            typed_id(&fields[5], IdKind::Content)?,
        )?;
        if lease.canonical() != *value {
            return Err(Error::Invalid("noncanonical interaction lease"));
        }
        Ok(lease)
    }
}

pub struct PlaceHandoff {
    kernel: Kernel,
    source: Actor,
    target: Actor,
    controls: Option<Handle>,
    lease: InteractionLease,
}

pub(crate) struct AuthorityClosure {
    pub(crate) session: Id,
    pub(crate) holder: Id,
}

impl PlaceHandoff {
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        journal: impl AsRef<Path>,
        identity: Identity,
        source_principal: Id,
        target_principal: Id,
        session: Id,
        display_offer: &DeviceOffer,
        input_offer: &DeviceOffer,
    ) -> Result<Self> {
        validate_place_offers(session, source_principal, display_offer, input_offer)?;
        let mut kernel = Kernel::open(journal, identity).map_err(Error::external)?;
        let source = kernel
            .spawn_actor_for(source_principal)
            .map_err(Error::external)?;
        let target = kernel
            .spawn_actor_for(target_principal)
            .map_err(Error::external)?;
        let controls = kernel
            .create_object_with_rights(
                &source,
                Value::Null,
                call_id(session, "interaction")?,
                interaction_rights(),
            )
            .map_err(Error::external)?
            .handle;
        let lease = InteractionLease::new(
            session,
            1,
            source_principal,
            display_offer.id(),
            input_offer.id(),
        )?;
        Ok(Self {
            kernel,
            source,
            target,
            controls: Some(controls),
            lease,
        })
    }

    pub fn lease(&self) -> &InteractionLease {
        &self.lease
    }

    pub fn source_info(&self) -> Result<HandleInfo> {
        let controls = self.controls()?;
        self.kernel
            .handle_info(&self.source, controls)
            .map_err(Error::external)
    }

    /// Validate the successor before moving, so failure leaves the source live.
    pub fn handoff(
        &mut self,
        display_offer: &DeviceOffer,
        input_offer: &DeviceOffer,
    ) -> Result<()> {
        if self.lease.holder != self.source.principal() {
            return Err(Error::Invalid("interaction source does not hold the lease"));
        }
        validate_place_offers(
            self.lease.session,
            self.target.principal(),
            display_offer,
            input_offer,
        )?;
        let next = InteractionLease::new(
            self.lease.session,
            self.lease
                .epoch
                .checked_add(1)
                .ok_or(Error::Invalid("lease epoch overflow"))?,
            self.target.principal(),
            display_offer.id(),
            input_offer.id(),
        )?;
        let controls = self
            .controls
            .as_mut()
            .ok_or(Error::Invalid("interaction Handle is closed"))?;
        self.kernel
            .move_handle(&self.source, controls, &self.target)
            .map_err(Error::external)?;
        self.lease = next;
        Ok(())
    }

    pub fn target_info(&self) -> Result<HandleInfo> {
        let controls = self.controls()?;
        if self.kernel.handle_info(&self.source, controls).is_ok() {
            return Err(Error::Invalid("old Place retained interaction authority"));
        }
        self.kernel
            .handle_info(&self.target, controls)
            .map_err(Error::external)
    }

    /// Check principal and epoch before the Handle, rejecting stale input.
    pub fn authorize_input(&self, holder: Id, epoch: u64) -> Result<()> {
        if self.lease.holder != holder || self.lease.epoch != epoch {
            return Err(Error::Invalid("stale interaction lease"));
        }
        let actor = if holder == self.source.principal() {
            &self.source
        } else if holder == self.target.principal() {
            &self.target
        } else {
            return Err(Error::Invalid("unknown interaction holder"));
        };
        let info = self
            .kernel
            .handle_info(actor, self.controls()?)
            .map_err(Error::external)?;
        if !info.methods.contains("read") {
            return Err(Error::Invalid("interaction Handle cannot receive input"));
        }
        Ok(())
    }

    pub(crate) fn close(mut self) -> Result<AuthorityClosure> {
        let owner = if self.lease.holder == self.source.principal() {
            &self.source
        } else {
            &self.target
        };
        self.kernel
            .stop_handle(
                owner,
                self.controls
                    .take()
                    .ok_or(Error::Invalid("interaction Handle is already closed"))?,
            )
            .map_err(Error::external)?;
        Ok(AuthorityClosure {
            session: self.lease.session,
            holder: self.lease.holder,
        })
    }

    fn controls(&self) -> Result<&Handle> {
        self.controls
            .as_ref()
            .ok_or(Error::Invalid("interaction Handle is closed"))
    }
}

fn interaction_rights() -> Rights {
    Rights {
        methods: BTreeSet::from(["read".into(), "replace".into()]),
        scope: Scope::only(["session"]),
        call_limit: None,
        lifetime: None,
        transfer: Transfer::Move,
        approvals: 0,
        approvers: BTreeSet::new(),
        evidence: Evidence::Isolated,
        revocation: RevocationClass::Session,
    }
}

fn validate_place_offers(
    session: Id,
    holder: Id,
    display: &DeviceOffer,
    input: &DeviceOffer,
) -> Result<()> {
    if display.session() != session
        || input.session() != session
        || display.owner() != holder
        || input.owner() != holder
        || display.kind() != DeviceKind::Display
        || input.kind() != DeviceKind::Input
        || !display.methods().contains("present")
        || !input.methods().contains("read")
    {
        return Err(Error::Invalid(
            "interaction offers do not belong to the Place",
        ));
    }
    Ok(())
}

fn call_id(session: Id, label: &str) -> Result<CallId> {
    let digest = domain_hash(
        "c9-world-place-call",
        1,
        &Value::Array(vec![session.value(), Value::text(label)]),
    )
    .map_err(Error::external)?;
    Ok(CallId::from_bytes(digest))
}

fn typed_id(value: &Value, kind: IdKind) -> Result<Id> {
    Id::from_value(value, Some(kind)).map_err(Error::external)
}
