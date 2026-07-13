//! Durable per-device identity and encrypted replicated World history.

use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

use c9_min::{
    canonical::{self, Value},
    id::{Id, IdKind, domain_hash},
    provider::{
        BlobProvider, CiphertextBlob, FileProvider, PrivateRecordKey, PutStatus,
        open_private_payload, seal_private_payload,
    },
    record::Identity,
};
use rand::{RngCore, rngs::OsRng};

use crate::{Error, Result, WorldRun};

const SEED: &str = "identity.seed";
const SESSION: &str = "world.id";
const KEY: &str = "world.key";
const LOG: &str = "world.log";
const BLOBS: &str = "storage";
const MAX_HISTORY: usize = 1_024;
const MAX_FRAME: usize = 16 * 1024 * 1024;
const MAX_SHARED_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WorldHistory {
    runs: Vec<WorldRun>,
}

impl WorldHistory {
    pub fn new(run: WorldRun) -> Result<Self> {
        let history = Self { runs: vec![run] };
        history.verify()?;
        Ok(history)
    }

    pub fn current(&self) -> &WorldRun {
        self.runs.last().expect("verified history is nonempty")
    }

    pub fn can_append(&self) -> bool {
        self.runs.len() < MAX_HISTORY
    }

    pub fn push(&mut self, next: WorldRun) -> Result<()> {
        if self.runs.len() >= MAX_HISTORY {
            return Err(Error::Invalid("World history limit reached"));
        }
        self.current().verify_transition(&next)?;
        self.runs.push(next);
        Ok(())
    }

    /// Accept only an exact extension. Divergent histories remain explicit.
    pub fn reconcile(&mut self, remote: &Self) -> Result<bool> {
        self.verify()?;
        remote.verify()?;
        if self.current().session != remote.current().session {
            return Err(Error::Invalid("peer offered another World"));
        }
        let shared = self
            .runs
            .iter()
            .zip(&remote.runs)
            .take_while(|(left, right)| left == right)
            .count();
        if shared != self.runs.len().min(remote.runs.len()) {
            return Err(Error::Invalid("concurrent World histories conflict"));
        }
        if remote.runs.len() > self.runs.len() {
            self.runs.clone_from(&remote.runs);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub fn canonical(&self) -> Result<Value> {
        self.verify()?;
        Ok(Value::Array(vec![
            Value::from(1_u32),
            Value::Array(
                self.runs
                    .iter()
                    .map(WorldRun::canonical)
                    .collect::<Result<_>>()?,
            ),
        ]))
    }

    pub fn decode(value: &Value) -> Result<Self> {
        let fields = value
            .as_array()
            .filter(|fields| fields.len() == 2 && fields[0].as_u64() == Some(1))
            .ok_or(Error::Invalid("malformed World history"))?;
        let runs = fields[1]
            .as_array()
            .ok_or(Error::Invalid("malformed World history"))?
            .iter()
            .map(WorldRun::decode)
            .collect::<Result<Vec<_>>>()?;
        let history = Self { runs };
        history.verify()?;
        if history.canonical()? != *value {
            return Err(Error::Invalid("noncanonical World history"));
        }
        Ok(history)
    }

    fn verify(&self) -> Result<()> {
        if self.runs.is_empty() || self.runs.len() > MAX_HISTORY {
            return Err(Error::Invalid("invalid World history length"));
        }
        self.runs[0].verify()?;
        for pair in self.runs.windows(2) {
            pair[0].verify_transition(&pair[1])?;
        }
        Ok(())
    }
}

pub(crate) struct PeerStore {
    root: PathBuf,
    seed: [u8; 32],
    identity: Identity,
    session: Option<Id>,
    world_key: Option<[u8; 32]>,
    history: Option<WorldHistory>,
}

impl PeerStore {
    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        let root = root.as_ref().to_owned();
        fs::create_dir_all(&root)?;
        let seed = load_or_create_seed(&root.join(SEED))?;
        let identity = Identity::from_seed(seed).map_err(Error::external)?;
        let session_path = root.join(SESSION);
        let key_path = root.join(KEY);
        let log_path = root.join(LOG);
        let present = [session_path.exists(), key_path.exists(), log_path.exists()];
        if present.iter().any(|value| *value) && present.iter().any(|value| !*value) {
            return Err(Error::Invalid("incomplete durable peer state"));
        }
        if !present[0] {
            return Ok(Self {
                root,
                seed,
                identity,
                session: None,
                world_key: None,
                history: None,
            });
        }
        let session = Id::from_value(
            &canonical::decode(&fs::read(&session_path)?).map_err(Error::external)?,
            Some(IdKind::Object),
        )
        .map_err(Error::external)?;
        let device_key = device_key(seed, identity.id())?;
        let key_blob = CiphertextBlob::decode(&fs::read(&key_path)?).map_err(Error::external)?;
        let opened =
            open_private_payload(&key_blob, &device_key, &key_context(session, identity.id()))
                .map_err(Error::external)?;
        let world_key: [u8; 32] = opened
            .try_into()
            .map_err(|_| Error::Invalid("invalid stored World key"))?;
        let history = load_log(&log_path, session, &world_key)?;
        Ok(Self {
            root,
            seed,
            identity,
            session: Some(session),
            world_key: Some(world_key),
            history: Some(history),
        })
    }

    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    pub fn mesh_identity(&self) -> Result<Identity> {
        Identity::from_seed(self.seed).map_err(Error::external)
    }

    pub fn initialized(&self) -> bool {
        self.history.is_some()
    }

    pub fn history(&self) -> Result<&WorldHistory> {
        self.history
            .as_ref()
            .ok_or(Error::Invalid("peer has not joined a World"))
    }

    pub fn world_key(&self) -> Result<[u8; 32]> {
        self.world_key
            .ok_or(Error::Invalid("peer has no World key"))
    }

    pub fn initialize(&mut self, world_key: [u8; 32], history: WorldHistory) -> Result<()> {
        if self.initialized() {
            return Err(Error::Invalid("peer already belongs to a World"));
        }
        let session = history.current().session;
        write_new(
            &self.root.join(SESSION),
            &canonical::encode(&session.value()).map_err(Error::external)?,
        )?;
        let seed = fs::read(self.root.join(SEED))?;
        let seed: [u8; 32] = seed
            .try_into()
            .map_err(|_| Error::Invalid("invalid identity seed"))?;
        let device_key = device_key(seed, self.identity.id())?;
        let key_blob = seal_private_payload(
            &world_key,
            &device_key,
            &key_context(session, self.identity.id()),
        )
        .map_err(Error::external)?;
        write_new(&self.root.join(KEY), key_blob.as_bytes())?;
        File::create(self.root.join(LOG))?.sync_all()?;
        append_log(&self.root.join(LOG), session, &world_key, &history)?;
        self.session = Some(session);
        self.world_key = Some(world_key);
        self.history = Some(history);
        Ok(())
    }

    pub fn commit(&mut self, history: WorldHistory) -> Result<()> {
        let mut merged = self.history()?.clone();
        let changed = merged.reconcile(&history)?;
        if !changed && merged != history {
            return Err(Error::Invalid("cannot replace newer local World history"));
        }
        if changed {
            append_log(
                &self.root.join(LOG),
                self.session.expect("initialized store has a session"),
                &self.world_key()?,
                &merged,
            )?;
            self.history = Some(merged);
        }
        Ok(())
    }

    pub fn seal_blob(&self, plaintext: &[u8]) -> Result<(Id, Vec<u8>)> {
        if plaintext.len() > MAX_SHARED_BYTES {
            return Err(Error::Invalid("shared blob exceeds 4 MiB"));
        }
        let blob = seal_private_payload(
            plaintext,
            &PrivateRecordKey::from_bytes(self.world_key()?),
            &blob_context(self.history()?.current().session),
        )
        .map_err(Error::external)?;
        let id = blob.address();
        Ok((id, blob.as_bytes().to_vec()))
    }

    pub fn put_blob(&self, id: Id, encoded: &[u8]) -> Result<PutStatus> {
        self.verify_blob(id, encoded)?;
        self.provider()?.put(id, encoded).map_err(Error::external)
    }

    pub fn verify_blob(&self, id: Id, encoded: &[u8]) -> Result<()> {
        let blob = CiphertextBlob::decode(encoded).map_err(Error::external)?;
        if id != blob.address() {
            return Err(Error::Invalid("shared blob changed its ContentID"));
        }
        let plaintext = open_private_payload(
            &blob,
            &PrivateRecordKey::from_bytes(self.world_key()?),
            &blob_context(self.history()?.current().session),
        )
        .map_err(Error::external)?;
        if plaintext.len() > MAX_SHARED_BYTES {
            return Err(Error::Invalid("shared blob exceeds 4 MiB"));
        }
        Ok(())
    }

    pub fn encoded_blob(&self, id: Id) -> Result<Vec<u8>> {
        let encoded = self
            .provider()?
            .get(id)
            .map_err(Error::external)?
            .ok_or(Error::Invalid("shared blob is unavailable here"))?;
        self.verify_blob(id, &encoded)?;
        Ok(encoded)
    }

    pub fn open_blob(&self, id: Id) -> Result<Vec<u8>> {
        let blob = CiphertextBlob::decode(&self.encoded_blob(id)?).map_err(Error::external)?;
        open_private_payload(
            &blob,
            &PrivateRecordKey::from_bytes(self.world_key()?),
            &blob_context(self.history()?.current().session),
        )
        .map_err(Error::external)
    }

    fn provider(&self) -> Result<FileProvider> {
        FileProvider::open("world", self.root.join(BLOBS)).map_err(Error::external)
    }
}

fn load_or_create_seed(path: &Path) -> Result<[u8; 32]> {
    if path.exists() {
        return fs::read(path)?
            .try_into()
            .map_err(|_| Error::Invalid("invalid identity seed"));
    }
    let mut seed = [0_u8; 32];
    OsRng.fill_bytes(&mut seed);
    write_new(path, &seed)?;
    Ok(seed)
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn device_key(seed: [u8; 32], principal: Id) -> Result<PrivateRecordKey> {
    Ok(PrivateRecordKey::from_bytes(
        domain_hash(
            "c9-world-device-storage-key",
            1,
            &Value::Array(vec![Value::Bytes(seed.to_vec()), principal.value()]),
        )
        .map_err(Error::external)?,
    ))
}

fn key_context(session: Id, principal: Id) -> Value {
    Value::Array(vec![
        Value::from(1_u32),
        Value::text("c9-world-key"),
        session.value(),
        principal.value(),
    ])
}

fn state_context(session: Id) -> Value {
    Value::Array(vec![
        Value::from(1_u32),
        Value::text("c9-world-history"),
        session.value(),
    ])
}

fn blob_context(session: Id) -> Value {
    Value::Array(vec![
        Value::from(1_u32),
        Value::text("c9-world-blob"),
        session.value(),
    ])
}

fn append_log(path: &Path, session: Id, key: &[u8; 32], history: &WorldHistory) -> Result<()> {
    let plaintext = canonical::encode(&history.canonical()?).map_err(Error::external)?;
    let blob = seal_private_payload(
        &plaintext,
        &PrivateRecordKey::from_bytes(*key),
        &state_context(session),
    )
    .map_err(Error::external)?;
    let length = u32::try_from(blob.as_bytes().len())
        .map_err(|_| Error::Invalid("World state frame is too large"))?;
    let mut file = OpenOptions::new().append(true).open(path)?;
    file.write_all(&length.to_be_bytes())?;
    file.write_all(blob.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

fn load_log(path: &Path, session: Id, key: &[u8; 32]) -> Result<WorldHistory> {
    let mut file = OpenOptions::new().read(true).write(true).open(path)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    let mut cursor = 0_usize;
    let mut valid = 0_usize;
    let mut latest = None;
    while bytes.len().saturating_sub(cursor) >= 4 {
        let length = u32::from_be_bytes(bytes[cursor..cursor + 4].try_into().unwrap()) as usize;
        if length == 0 || length > MAX_FRAME {
            return Err(Error::Invalid("invalid durable World frame"));
        }
        if bytes.len().saturating_sub(cursor + 4) < length {
            break;
        }
        let end = cursor + 4 + length;
        let blob = CiphertextBlob::decode(&bytes[cursor + 4..end]).map_err(Error::external)?;
        let plaintext = open_private_payload(
            &blob,
            &PrivateRecordKey::from_bytes(*key),
            &state_context(session),
        )
        .map_err(Error::external)?;
        let history =
            WorldHistory::decode(&canonical::decode(&plaintext).map_err(Error::external)?)?;
        if history.current().session != session {
            return Err(Error::Invalid("stored history belongs to another World"));
        }
        latest = Some(history);
        cursor = end;
        valid = end;
    }
    if valid != bytes.len() {
        file.set_len(valid as u64)?;
        file.seek(SeekFrom::Start(valid as u64))?;
        file.sync_all()?;
    }
    latest.ok_or(Error::Invalid("durable World log is empty"))
}
