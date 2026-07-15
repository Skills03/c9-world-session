//! A Pool is only a local view of verified peers in one existing World.
//!
//! It creates no identity, membership, authority, discovery, or scheduler. The
//! caller verifies discovery evidence and supplies currently live observations;
//! this module only filters and orders them deterministically.

use std::{collections::BTreeMap, fs, path::Path};

use c9_min::id::{Id, IdKind};

use crate::{Error, Result};

const NAME_FILE: &str = "pool.name";
const MAX_NAME_BYTES: usize = 128;
const MAX_ENDPOINT_BYTES: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolBackend {
    Cpu,
    Gpu,
}

/// One already-verified discovery observation.
///
/// Discovery liveness is not durable membership. `draining` keeps a peer
/// visible while excluding it from new compute placement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolPeer {
    principal: Id,
    session: Id,
    endpoint: String,
    cpu: bool,
    gpu: bool,
    draining: bool,
}

impl PoolPeer {
    #[allow(clippy::too_many_arguments)]
    pub fn from_verified(
        principal: Id,
        session: Id,
        endpoint: impl Into<String>,
        cpu: bool,
        gpu: bool,
        draining: bool,
    ) -> Result<Self> {
        let endpoint = endpoint.into();
        if principal.kind() != IdKind::Principal
            || session.kind() != IdKind::Object
            || endpoint.is_empty()
            || endpoint.len() > MAX_ENDPOINT_BYTES
            || endpoint.chars().any(char::is_control)
            || endpoint.chars().any(char::is_whitespace)
        {
            return Err(Error::Invalid("invalid verified pool peer"));
        }
        Ok(Self {
            principal,
            session,
            endpoint,
            cpu,
            gpu,
            draining,
        })
    }

    pub const fn principal(&self) -> Id {
        self.principal
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub const fn has_cpu(&self) -> bool {
        self.cpu
    }

    pub const fn has_gpu(&self) -> bool {
        self.gpu
    }

    pub const fn is_draining(&self) -> bool {
        self.draining
    }

    fn supports(&self, backend: PoolBackend) -> bool {
        match backend {
            PoolBackend::Cpu => self.cpu,
            PoolBackend::Gpu => self.gpu,
        }
    }
}

/// A deterministic, authority-free view derived for one World session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pool {
    session: Id,
    name: Option<String>,
    peers: BTreeMap<Id, PoolPeer>,
}

impl Pool {
    pub fn open(
        root: impl AsRef<Path>,
        session: Id,
        peers: impl IntoIterator<Item = PoolPeer>,
    ) -> Result<Self> {
        if session.kind() != IdKind::Object {
            return Err(Error::Invalid("pool requires a World session ObjectID"));
        }
        let mut current = BTreeMap::new();
        for peer in peers.into_iter().filter(|peer| peer.session == session) {
            match current.get(&peer.principal) {
                Some(existing) if existing != &peer => {
                    return Err(Error::Invalid("conflicting verified pool peers"));
                }
                Some(_) => {}
                None => {
                    current.insert(peer.principal, peer);
                }
            }
        }
        Ok(Self {
            session,
            name: load_name(root)?,
            peers: current,
        })
    }

    pub const fn session(&self) -> Id {
        self.session
    }

    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// Verified, currently live observations in this World session.
    pub fn peers(&self) -> impl Iterator<Item = &PoolPeer> {
        self.peers.values()
    }

    /// Stable order for fanout or retry. No placement decision is persisted.
    pub fn fanout(&self, backend: PoolBackend) -> Vec<&PoolPeer> {
        self.peers
            .values()
            .filter(|peer| !peer.draining && peer.supports(backend))
            .collect()
    }

    /// Stable storage replication targets. Storage is not a CPU capability;
    /// callers must bind every endpoint to `PoolPeer::principal()` again after
    /// the authenticated transport handshake.
    pub fn storage_peers(&self) -> Vec<&PoolPeer> {
        self.peers.values().filter(|peer| !peer.draining).collect()
    }
}

pub fn load_name(root: impl AsRef<Path>) -> Result<Option<String>> {
    let path = root.as_ref().join(NAME_FILE);
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let name = String::from_utf8(bytes).map_err(Error::external)?;
    Ok(Some(normalize_name(&name)?))
}

pub fn save_name(root: impl AsRef<Path>, name: Option<&str>) -> Result<()> {
    let root = root.as_ref();
    let path = root.join(NAME_FILE);
    let Some(name) = name else {
        return match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        };
    };
    let name = normalize_name(name)?;
    fs::create_dir_all(root)?;
    fs::write(path, name.as_bytes())?;
    Ok(())
}

fn normalize_name(name: &str) -> Result<String> {
    let name = name.trim();
    if name.is_empty() || name.len() > MAX_NAME_BYTES || name.chars().any(char::is_control) {
        return Err(Error::Invalid("invalid pool name"));
    }
    Ok(name.to_owned())
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use c9_min::canonical::Value;

    use super::*;

    #[test]
    fn human_name_is_optional_local_and_persistent() {
        let root = temp("name");
        let session = id(IdKind::Object, "session");
        let pool = Pool::open(&root, session, []).unwrap();
        assert_eq!(pool.name(), None);

        save_name(&root, Some("  Family machines  ")).unwrap();
        assert_eq!(
            Pool::open(&root, session, []).unwrap().name(),
            Some("Family machines")
        );
        assert!(save_name(&root, Some("bad\nname")).is_err());
        save_name(&root, None).unwrap();
        assert_eq!(Pool::open(&root, session, []).unwrap().name(), None);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn compute_candidates_are_same_world_live_nondraining_and_deterministic() {
        let root = temp("compute");
        let session = id(IdKind::Object, "world-a");
        let foreign = id(IdKind::Object, "world-b");
        let peers = vec![
            peer("three", session, true, true, true),
            peer("four", session, true, true, false),
            peer("two", session, false, true, false),
            peer("one", session, true, false, false),
            peer("five", session, true, true, false),
            peer("foreign", foreign, true, true, false),
        ];
        let mut reversed = peers.clone();
        reversed.reverse();
        let first = Pool::open(&root, session, peers).unwrap();
        let second = Pool::open(&root, session, reversed).unwrap();

        assert_eq!(first.peers().count(), 5);
        let cpu = first
            .fanout(PoolBackend::Cpu)
            .into_iter()
            .map(PoolPeer::principal)
            .collect::<Vec<_>>();
        let gpu = first
            .fanout(PoolBackend::Gpu)
            .into_iter()
            .map(PoolPeer::principal)
            .collect::<Vec<_>>();
        assert_eq!(cpu.len(), 3);
        assert_eq!(gpu.len(), 3);
        assert!(cpu.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(gpu.windows(2).all(|pair| pair[0] < pair[1]));
        assert_eq!(
            cpu,
            second
                .fanout(PoolBackend::Cpu)
                .into_iter()
                .map(PoolPeer::principal)
                .collect::<Vec<_>>()
        );
        assert_eq!(
            gpu,
            second
                .fanout(PoolBackend::Gpu)
                .into_iter()
                .map(PoolPeer::principal)
                .collect::<Vec<_>>()
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn duplicate_observations_are_idempotent_but_conflicts_are_rejected() {
        let root = temp("duplicates");
        let session = id(IdKind::Object, "session");
        let original = peer("one", session, true, false, false);
        let pool = Pool::open(&root, session, [original.clone(), original.clone()]).unwrap();
        assert_eq!(pool.peers().count(), 1);

        let changed = PoolPeer::from_verified(
            original.principal(),
            session,
            "127.0.0.1:9999",
            true,
            false,
            false,
        )
        .unwrap();
        assert!(Pool::open(&root, session, [original, changed]).is_err());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn storage_targets_need_no_compute_offer_and_exclude_draining_peers() {
        let root = temp("storage");
        let session = id(IdKind::Object, "session");
        let storage_only = peer("storage-only", session, false, false, false);
        let draining = peer("draining", session, true, true, true);
        let pool = Pool::open(&root, session, [draining, storage_only.clone()]).unwrap();

        assert_eq!(pool.storage_peers(), vec![&storage_only]);
        let _ = fs::remove_dir_all(root);
    }

    fn peer(label: &str, session: Id, cpu: bool, gpu: bool, draining: bool) -> PoolPeer {
        PoolPeer::from_verified(
            id(IdKind::Principal, label),
            session,
            format!("{label}.example:9049"),
            cpu,
            gpu,
            draining,
        )
        .unwrap()
    }

    fn id(kind: IdKind, label: &str) -> Id {
        Id::derive(kind, "c9-world-pool-test", 1, &Value::text(label)).unwrap()
    }

    fn temp(label: &str) -> std::path::PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "c9-world-pool-{label}-{}-{unique}",
            std::process::id()
        ))
    }
}
