//! Durable per-device identity and encrypted replicated World history.

use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

use c9_min::{
    canonical::{self, Value},
    id::{Id, IdKind, domain_hash},
    protocol::{Call, Message},
    provider::{
        BlobProvider, CiphertextBlob, FileProvider, PrivateRecordKey, PutStatus,
        open_private_payload, seal_private_payload,
    },
    record::Identity,
    store::CallId,
};
use rand::{RngCore, rngs::OsRng};

use crate::{Error, Result, WorldRun};

const SEED: &str = "identity.seed";
const SESSION: &str = "world.id";
const KEY: &str = "world.key";
const LOG: &str = "world.log";
const BLOBS: &str = "storage";
const REPLAYS: &str = "replays";
const SPAWN_OUTBOX: &str = "spawn.pending";
const ENDPOINT: &str = "endpoint";
const MAX_HISTORY: usize = 1_024;
const MAX_FRAME: usize = 16 * 1024 * 1024;
const FRAME_RESERVE: usize = 64 * 1024;
const MAX_SHARED_BYTES: usize = 4 * 1024 * 1024;
const MAX_REPLAY_BYTES: usize = canonical::MAX_VALUE_BYTES;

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
        if self.runs.len().saturating_add(2) > MAX_HISTORY {
            return false;
        }
        let history = self
            .canonical()
            .and_then(|value| canonical::encode(&value).map_err(Error::external));
        let current = self
            .current()
            .canonical()
            .and_then(|value| canonical::encode(&value).map_err(Error::external));
        matches!((history, current), (Ok(history), Ok(current)) if history.len().saturating_add(current.len().saturating_mul(2)).saturating_add(FRAME_RESERVE.saturating_mul(2)) <= MAX_FRAME)
    }

    pub fn push(&mut self, next: WorldRun) -> Result<()> {
        if self.runs.len() >= MAX_HISTORY {
            return Err(Error::Invalid("World history limit reached"));
        }
        self.current().verify_transition(&next)?;
        self.runs.push(next);
        Ok(())
    }

    /// Accept only an exact signed extension. Divergence remains explicit.
    pub fn reconcile(&mut self, remote: &Self) -> Result<bool> {
        self.verify()?;
        remote.verify()?;
        if self.current().session != remote.current().session {
            return Err(Error::Invalid("peer offered another World"));
        }
        let mut shared = 0;
        for (left, right) in self.runs.iter().zip(&remote.runs) {
            if left.signed_state()? != right.signed_state()? {
                break;
            }
            shared += 1;
        }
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
        Ok(Value::Array(vec![
            Value::from(1_u32),
            Value::Array(
                self.runs
                    .iter()
                    .map(WorldRun::signed_state)
                    .collect::<Result<_>>()?,
            ),
        ]))
    }

    pub fn decode(value: &Value) -> Result<Self> {
        let fields = value
            .as_array()
            .filter(|fields| fields.len() == 2)
            .ok_or(Error::Invalid("malformed World history"))?;
        if fields[0].as_u64() != Some(1) {
            return Err(Error::Invalid("unsupported World history"));
        }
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

pub(crate) enum ReplayState {
    Absent,
    Prepared,
    Complete { bytes: Vec<u8>, id: Id },
}

impl PeerStore {
    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        let root = root.as_ref().to_owned();
        fs::create_dir_all(&root)?;
        protect(&root, true)?;
        let seed = load_or_create_seed(&root.join(SEED))?;
        protect(&root.join(SEED), false)?;
        let identity = Identity::from_seed(seed).map_err(Error::external)?;
        let session_path = root.join(SESSION);
        let key_path = root.join(KEY);
        let log_path = root.join(LOG);
        if session_path.exists() && key_path.exists() {
            recover_log_files(&log_path)?;
        }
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
        for path in [&session_path, &key_path, &log_path] {
            protect(path, false)?;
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

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn mesh_identity(&self) -> Result<Identity> {
        Identity::from_seed(self.seed).map_err(Error::external)
    }

    pub fn initialized(&self) -> bool {
        self.history.is_some()
    }

    pub fn remember_endpoint(&self, endpoint: &str) -> Result<()> {
        if endpoint.is_empty() || endpoint.len() > 512 || endpoint.contains(['\r', '\n']) {
            return Err(Error::Invalid("invalid peer endpoint"));
        }
        write_atomic(&self.root.join(ENDPOINT), endpoint.as_bytes())
    }

    pub fn endpoint(&self) -> Result<String> {
        String::from_utf8(fs::read(self.root.join(ENDPOINT))?)
            .map_err(|_| Error::Invalid("stored peer endpoint is not UTF-8"))
    }

    pub fn forget_endpoint(&self) -> Result<()> {
        match fs::remove_file(self.root.join(ENDPOINT)) {
            Ok(()) => sync_parent(&self.root.join(ENDPOINT)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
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
        write_log(&self.root.join(LOG), session, &world_key, &history)?;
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
            self.persist(merged)?;
        }
        Ok(())
    }

    pub fn commit_extension(&mut self, history: WorldHistory) -> Result<()> {
        let current = self.history()?;
        if history.runs.len() <= current.runs.len() {
            return Err(Error::Invalid("World update is not an exact extension"));
        }
        for (left, right) in current.runs.iter().zip(&history.runs) {
            if left.signed_state()? != right.signed_state()? {
                return Err(Error::Invalid("World update is not an exact extension"));
            }
        }
        self.persist(history)
    }

    fn persist(&mut self, history: WorldHistory) -> Result<()> {
        let written = write_log(
            &self.root.join(LOG),
            self.session.expect("initialized store has a session"),
            &self.world_key()?,
            &history,
        );
        if matches!(written, Err(Error::CommitAmbiguous(_)))
            && let Ok(reopened) = Self::open(&self.root)
        {
            *self = reopened;
        }
        written?;
        self.history = Some(history);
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

    pub fn has_blob(&self, id: Id) -> bool {
        self.encoded_blob(id).is_ok()
    }

    pub fn prepare_spawn(&self, proposed: Call) -> Result<Call> {
        if let Some(pending) = self.pending_spawn()? {
            return (pending.retry_fingerprint().map_err(Error::external)?
                == proposed.retry_fingerprint().map_err(Error::external)?)
            .then_some(pending)
            .ok_or(Error::Invalid("another Actor invocation is pending"));
        }
        let encoded = Message::Call(proposed.clone())
            .encode()
            .map_err(Error::external)?;
        let blob = seal_private_payload(
            &encoded,
            &PrivateRecordKey::from_bytes(self.world_key()?),
            &outbox_context(self.history()?.current().session, self.identity().id()),
        )
        .map_err(Error::external)?;
        let path = self.root.join(SPAWN_OUTBOX);
        write_atomic(&path, blob.as_bytes())?;
        Ok(proposed)
    }

    pub fn pending_spawn(&self) -> Result<Option<Call>> {
        let path = self.root.join(SPAWN_OUTBOX);
        let next = log_sidecar(&path, ".next");
        let recovering = !path.exists() && next.exists();
        if !path.exists() && !recovering {
            return Ok(None);
        }
        let blob = CiphertextBlob::decode(&fs::read(if recovering { &next } else { &path })?)
            .map_err(Error::external)?;
        let encoded = open_private_payload(
            &blob,
            &PrivateRecordKey::from_bytes(self.world_key()?),
            &outbox_context(self.history()?.current().session, self.identity().id()),
        )
        .map_err(Error::external)?;
        let Message::Call(call) = Message::decode(&encoded).map_err(Error::external)? else {
            return Err(Error::Invalid("spawn outbox does not contain a Call"));
        };
        if recovering {
            fs::rename(next, &path)?;
            sync_parent(&path)?;
        }
        Ok(Some(call))
    }

    pub fn finish_spawn(&self) -> Result<()> {
        let path = self.root.join(SPAWN_OUTBOX);
        fs::remove_file(&path)?;
        sync_parent(&path)
    }

    pub fn save_replay(&self, call: CallId, plaintext: &[u8]) -> Result<Id> {
        if plaintext.len() > MAX_REPLAY_BYTES {
            return Err(Error::Invalid("Actor replay exceeds the protocol limit"));
        }
        let id = replay_id(plaintext)?;
        let directory = self.root.join(REPLAYS);
        fs::create_dir_all(&directory)?;
        protect(&directory, true)?;
        sync_parent(&directory)?;
        let path = directory.join(call_name(call));
        if path.exists() {
            return (self.open_replay(call, id)? == plaintext)
                .then_some(id)
                .ok_or(Error::Invalid("CallID replay cache conflicts"));
        }
        let blob = seal_private_payload(
            plaintext,
            &PrivateRecordKey::from_bytes(self.world_key()?),
            &replay_context(self.history()?.current().session, call),
        )
        .map_err(Error::external)?;
        write_atomic(&path, blob.as_bytes())?;
        let _ = fs::remove_file(directory.join(format!("{}.intent", call_name(call))));
        let _ = sync_parent(&path);
        Ok(id)
    }

    pub fn prepare_replay(&self, call: CallId) -> Result<()> {
        let directory = self.root.join(REPLAYS);
        fs::create_dir_all(&directory)?;
        protect(&directory, true)?;
        sync_parent(&directory)?;
        let path = directory.join(format!("{}.intent", call_name(call)));
        if !path.exists() {
            write_new(&path, call.as_bytes())?;
            sync_parent(&path)?;
        }
        Ok(())
    }

    pub fn has_replay(&self, call: CallId) -> bool {
        let path = self.root.join(REPLAYS).join(call_name(call));
        path.exists()
            || log_sidecar(&path, ".next").exists()
            || path.with_extension("intent").exists()
    }

    pub fn replay_state(&self, call: CallId) -> Result<ReplayState> {
        let path = self.root.join(REPLAYS).join(call_name(call));
        let next = log_sidecar(&path, ".next");
        let encoded = if path.exists() {
            Some(fs::read(&path)?)
        } else if next.exists() {
            Some(fs::read(&next)?)
        } else {
            None
        };
        if let Some(encoded) = encoded {
            let blob = CiphertextBlob::decode(&encoded).map_err(Error::external)?;
            let bytes = open_private_payload(
                &blob,
                &PrivateRecordKey::from_bytes(self.world_key()?),
                &replay_context(self.history()?.current().session, call),
            )
            .map_err(Error::external)?;
            return Ok(ReplayState::Complete {
                id: replay_id(&bytes)?,
                bytes,
            });
        }
        if path.with_extension("intent").exists() {
            Ok(ReplayState::Prepared)
        } else {
            Ok(ReplayState::Absent)
        }
    }

    pub fn open_replay(&self, call: CallId, expected: Id) -> Result<Vec<u8>> {
        let path = self.root.join(REPLAYS).join(call_name(call));
        let next = log_sidecar(&path, ".next");
        let recovering = !path.exists() && next.exists();
        let blob = CiphertextBlob::decode(&fs::read(if recovering { &next } else { &path })?)
            .map_err(Error::external)?;
        let plaintext = open_private_payload(
            &blob,
            &PrivateRecordKey::from_bytes(self.world_key()?),
            &replay_context(self.history()?.current().session, call),
        )
        .map_err(Error::external)?;
        if replay_id(&plaintext)? != expected {
            return Err(Error::Invalid("CallID replay cache changed"));
        }
        if recovering {
            fs::rename(next, &path)?;
            sync_parent(&path)?;
        }
        Ok(plaintext)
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
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let next = log_sidecar(path, ".next");
    if next.exists() {
        fs::remove_file(&next)?;
    }
    write_new(&next, bytes)?;
    fs::rename(next, path)?;
    sync_parent(path)
}

fn protect(path: &Path, directory: bool) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            path,
            fs::Permissions::from_mode(if directory { 0o700 } else { 0o600 }),
        )?;
    }
    #[cfg(not(unix))]
    let _ = (path, directory);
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

fn replay_context(session: Id, call: CallId) -> Value {
    Value::Array(vec![
        Value::from(1_u32),
        Value::text("c9-world-replay"),
        session.value(),
        Value::Bytes(call.as_bytes().to_vec()),
    ])
}

fn outbox_context(session: Id, device: Id) -> Value {
    Value::Array(vec![
        Value::from(1_u32),
        Value::text("c9-world-spawn-outbox"),
        session.value(),
        device.value(),
    ])
}

fn replay_id(bytes: &[u8]) -> Result<Id> {
    Id::derive(
        IdKind::Content,
        "c9-world-replay",
        1,
        &Value::Bytes(bytes.to_vec()),
    )
    .map_err(Error::external)
}

fn call_name(call: CallId) -> String {
    call.as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn write_log(path: &Path, session: Id, key: &[u8; 32], history: &WorldHistory) -> Result<()> {
    let plaintext = canonical::encode(&history.canonical()?).map_err(Error::external)?;
    let blob = seal_private_payload(
        &plaintext,
        &PrivateRecordKey::from_bytes(*key),
        &state_context(session),
    )
    .map_err(Error::external)?;
    let frame_len = blob.as_bytes().len();
    if frame_len == 0 || frame_len > MAX_FRAME {
        return Err(Error::Invalid("World state frame is too large"));
    }
    let length =
        u32::try_from(frame_len).map_err(|_| Error::Invalid("World state frame is too large"))?;
    let mut frame = Vec::with_capacity(frame_len + 4);
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(blob.as_bytes());
    let next = log_sidecar(path, ".next");
    let previous = log_sidecar(path, ".previous");
    if next.exists() {
        fs::remove_file(&next)?;
    }
    write_new(&next, &frame)?;
    if path.exists() {
        if previous.exists() {
            fs::remove_file(&previous)?;
        }
        fs::rename(path, &previous)?;
        if let Err(error) = fs::rename(&next, path) {
            let _ = fs::rename(&previous, path);
            return Err(error.into());
        }
    } else {
        fs::rename(next, path)?;
    }
    if let Err(error) = sync_parent(path) {
        return Err(Error::CommitAmbiguous(format!(
            "World commit may have succeeded; reopen and retry the same CallID: {error}"
        )));
    }
    if previous.exists() {
        let _ = fs::remove_file(&previous);
        let _ = sync_parent(path);
    }
    Ok(())
}

fn load_log(path: &Path, session: Id, key: &[u8; 32]) -> Result<WorldHistory> {
    let bytes = fs::read(path)?;
    let mut cursor = 0_usize;
    let mut latest = None;
    let mut frames = 0_usize;
    while bytes.len().saturating_sub(cursor) >= 4 {
        let length = u32::from_be_bytes(bytes[cursor..cursor + 4].try_into().unwrap()) as usize;
        if length == 0 || length > MAX_FRAME {
            return Err(Error::Invalid("invalid durable World frame"));
        }
        if bytes.len().saturating_sub(cursor + 4) < length {
            break;
        }
        let end = cursor + 4 + length;
        latest = Some((cursor + 4, end));
        frames += 1;
        cursor = end;
    }
    let (start, end) = latest.ok_or(Error::Invalid("durable World log is empty"))?;
    let blob = CiphertextBlob::decode(&bytes[start..end]).map_err(Error::external)?;
    let plaintext = open_private_payload(
        &blob,
        &PrivateRecordKey::from_bytes(*key),
        &state_context(session),
    )
    .map_err(Error::external)?;
    let value = canonical::decode(&plaintext).map_err(Error::external)?;
    let history = WorldHistory::decode(&value)?;
    if history.current().session != session {
        return Err(Error::Invalid("stored history belongs to another World"));
    }
    if frames > 1 || end != bytes.len() {
        write_log(path, session, key, &history)?;
    }
    Ok(history)
}

fn recover_log_files(path: &Path) -> Result<()> {
    let next = log_sidecar(path, ".next");
    let previous = log_sidecar(path, ".previous");
    if path.exists() {
        let _ = fs::remove_file(next);
        let _ = fs::remove_file(previous);
        let _ = sync_parent(path);
        return Ok(());
    } else if previous.exists() {
        fs::rename(previous, path)?;
        if next.exists() {
            fs::remove_file(next)?;
        }
    } else if next.exists() {
        fs::rename(next, path)?;
    }
    sync_parent(path)?;
    Ok(())
}

fn log_sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

fn sync_parent(path: &Path) -> Result<()> {
    #[cfg(unix)]
    std::fs::File::open(path.parent().ok_or(Error::Invalid("log has no parent"))?)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}
