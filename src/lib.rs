//! One temporary sovereign computer, derived entirely from C9-Min.

mod branch;
mod compute;
mod device;
mod durable;
mod error;
mod experience;
mod pairing;
mod place;
mod residue;
mod session;
mod shell;
mod spawn;

pub use branch::{BranchProposal, BranchRun, MergeCommit};
pub use device::{Binding, DeviceKind, DeviceOffer, Requirement};
pub use error::{Error, Result};
pub use experience::{Check, JourneyReport, run, run_at};
pub use place::{InteractionLease, PlaceHandoff};
pub use residue::ResidueReport;
pub use session::{Admission, Lifecycle, Reconciler, WorldRun};
pub use shell::{
    access_at, actor_at, actor_new_at, compute_at, endpoint_at, fetch_at, history_at, host_at,
    join_at_with_code, join_at_with_invite, leave_at, publish_lan_at, put_at, read_at,
    serve_at_with_pairing, shell_at_with_code, shell_attached_at, status_at, status_ids_at, why_at,
};
