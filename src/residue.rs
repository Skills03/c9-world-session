//! Managed residue removal for honest compatible borrowed nodes.

use std::path::{Path, PathBuf};

use c9_min::{
    canonical::Value,
    id::{Id, IdKind},
    node::{ExecutionEvidence, SovereignNode},
};

use crate::{Error, Result, place::AuthorityClosure};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResidueReport {
    place: Id,
    managed_blobs_before: usize,
    managed_blobs_after: usize,
    root_removed: bool,
    authority_closed: bool,
    /// Software cannot prove that hostile hardware did not record plaintext.
    hostile_recording_excluded: bool,
}

impl ResidueReport {
    pub const fn hostile_recording_excluded(&self) -> bool {
        self.hostile_recording_excluded
    }

    pub fn verify(&self) -> Result<()> {
        if self.place.kind() != IdKind::Principal
            || self.managed_blobs_after != 0
            || !self.root_removed
            || !self.authority_closed
            || self.hostile_recording_excluded
        {
            return Err(Error::Invalid(
                "borrowed Place residue is not honestly closed",
            ));
        }
        Ok(())
    }

    pub fn canonical(&self) -> Value {
        Value::Array(vec![
            Value::from(1_u32),
            self.place.value(),
            Value::from(self.managed_blobs_before as u64),
            Value::from(self.managed_blobs_after as u64),
            Value::from(self.root_removed),
            Value::from(self.authority_closed),
            Value::from(self.hostile_recording_excluded),
        ])
    }
}

pub(crate) struct ResidueGuard {
    root: PathBuf,
}

impl ResidueGuard {
    pub(crate) fn new(root: impl AsRef<Path>) -> Self {
        Self {
            root: root.as_ref().to_owned(),
        }
    }

    pub(crate) fn purge_place(
        self,
        node: SovereignNode,
        closure: AuthorityClosure,
    ) -> Result<ResidueReport> {
        if closure.holder != node.principal() || closure.session.kind() != IdKind::Object {
            return Err(Error::Invalid(
                "Place closure does not belong to the borrowed node",
            ));
        }
        self.purge(node)
    }

    pub(crate) fn purge_remote(
        self,
        node: SovereignNode,
        execution: &ExecutionEvidence,
    ) -> Result<ResidueReport> {
        if execution.executor != node.principal()
            || node
                .receipt_record(execution.stop_receipt)
                .is_none_or(|record| {
                    record.verify().is_err()
                        || record.receipt_id().ok() != Some(execution.stop_receipt)
                })
        {
            return Err(Error::Invalid("remote Actor has no trusted stop evidence"));
        }
        self.purge(node)
    }

    fn purge(self, node: SovereignNode) -> Result<ResidueReport> {
        let place = node.principal();
        let before = node.storage().list().map_err(Error::external)?;
        for blob in &before {
            node.storage().delete(*blob).map_err(Error::external)?;
        }
        let after = node.storage().list().map_err(Error::external)?.len();
        drop(node);
        if self.root.exists() {
            std::fs::remove_dir_all(&self.root)?;
        }
        let report = ResidueReport {
            place,
            managed_blobs_before: before.len(),
            managed_blobs_after: after,
            root_removed: !self.root.exists(),
            authority_closed: true,
            hostile_recording_excluded: false,
        };
        report.verify()?;
        Ok(report)
    }
}
