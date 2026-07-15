//! Minimal persistent host for C9-Min portable Actors. Reads leave service state
//! unchanged; the Actor consumes plaintext and its outer Receipt records output.

use std::{collections::BTreeSet, path::Path};

use c9_min::{
    actor::Actor,
    canonical::Value,
    contract::{Consistency, Contract, Effect, Field, Method, ReceiptPolicy, Retry, Type},
    handle::{Attenuation, Handle, Scope},
    id::{Id, IdKind, domain_hash},
    kernel::{CallResponse, Kernel},
    record::{Identity, SignedRecord},
    runtime::Budget,
    service::{AuthoredServiceCall, AuthoredServiceHandler, AuthoredServiceResult, ServiceError},
    store::CallId,
};

use crate::{Error, Result, compute, durable::PeerStore};

const MAX_BLOB: usize = 4 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SpawnCapability {
    Compute { backend: String },
    Read { content: Id, ciphertext: bool },
    Write { content: Id },
}

impl SpawnCapability {
    fn route<'a>(
        &self,
        compute: &'a Handle,
        storage: &'a Handle,
    ) -> Result<(&'a Handle, &'static str, String)> {
        match self {
            Self::Compute { backend } if matches!(backend.as_str(), "cpu" | "gpu" | "all") => {
                Ok((compute, "submit", backend.clone()))
            }
            Self::Read {
                content,
                ciphertext,
            } => {
                content_id(*content)?;
                Ok((
                    storage,
                    if *ciphertext { "get" } else { "read" },
                    content.to_string(),
                ))
            }
            Self::Write { content } => {
                content_id(*content)?;
                Ok((storage, "put", content.to_string()))
            }
            _ => Err(Error::Invalid("invalid compute backend")),
        }
    }
}

pub(crate) fn capability_contract(capability: &SpawnCapability) -> Result<Id> {
    match capability {
        SpawnCapability::Compute { .. } => compute_contract(),
        SpawnCapability::Read { .. } | SpawnCapability::Write { .. } => storage_contract(),
    }
    .map(|contract| contract.id())
}

pub fn image_contract_id() -> Result<Id> {
    Contract::new(
        "C9.ActorImage",
        [
            Method::new("actor.image", Type::Any, Type::Text { max: 32 })
                .effect(Effect::Write)
                .consistency(Consistency::Immutable)
                .retry(Retry::CallId)
                .receipt(ReceiptPolicy::Required),
        ],
    )
    .map(|contract| contract.id())
    .map_err(Error::external)
}

pub(crate) struct SpawnSpec {
    pub principal: Id,
    pub image: SignedRecord,
    pub entrypoint: String,
    pub arguments: Value,
    pub budget: Budget,
    pub imports: Vec<(String, SpawnCapability)>,
    pub nonce: [u8; 32],
    pub checkpoint: bool,
}

pub(crate) struct SpawnResult {
    pub actor: Id,
    pub value: Value,
    /// Install, spawn, inner calls, run, checkpoint, and stop, in causal order.
    pub receipts: Vec<SignedRecord>,
    pub checkpoint: Option<SignedRecord>,
}

pub(crate) struct SpawnHost {
    kernel: Kernel,
    actor: Actor,
    compute: Handle,
    storage: Handle,
}

impl SpawnHost {
    pub fn open(root: impl AsRef<Path>, identity: Identity) -> Result<Self> {
        let root = root.as_ref();
        let store = PeerStore::open(root)?;
        if store.identity().id() != identity.id() {
            return Err(Error::Invalid("SpawnHost identity does not own peer root"));
        }
        let mut kernel =
            Kernel::open(root.join("spawn.kernel"), identity).map_err(Error::external)?;
        let principal = kernel.principal();
        let compute_contract = compute_contract()?;
        let storage_contract = storage_contract()?;
        for (contract, stage) in [
            (compute_contract.clone(), "compute-contract-v1"),
            (storage_contract.clone(), "content-contract-v2"),
        ] {
            kernel
                .install_contract(contract, setup_call(principal, stage)?)
                .map_err(Error::external)?;
        }
        let contracts = [compute_contract.id(), storage_contract.id()];
        let owners = kernel
            .durable_service_snapshots()
            .into_iter()
            .filter(|service| contracts.contains(&service.contract))
            .map(|service| service.owner)
            .collect::<BTreeSet<_>>();
        if owners.len() > 1 {
            return Err(Error::Invalid("SpawnHost services have different owners"));
        }
        let actor = match owners.first() {
            Some(owner) => kernel.recover_service_actor(*owner),
            None => kernel.spawn_actor(),
        }
        .map_err(Error::external)?;
        let compute = service(
            &mut kernel,
            &actor,
            compute_contract.id(),
            principal,
            "compute-service-v1",
            ComputeService,
        )?;
        let storage = service(
            &mut kernel,
            &actor,
            storage_contract.id(),
            principal,
            "content-service-v2",
            StorageService(store),
        )?;
        Ok(Self {
            kernel,
            actor,
            compute,
            storage,
        })
    }

    pub fn spawn(&mut self, spec: SpawnSpec) -> Result<SpawnResult> {
        let requester = self
            .kernel
            .spawn_actor_for(spec.principal)
            .map_err(Error::external)?;
        let runtime = self
            .kernel
            .runtime_handle(&requester)
            .map_err(Error::external)?;
        let mut roots = Vec::new();
        let mut grants = Vec::new();
        let mut control = None;
        let mut stopped = false;
        let run = (|| {
            let installed = self.invoke(
                &requester,
                &runtime,
                "install",
                Value::Bytes(spec.image.encode().map_err(Error::external)?),
                &[],
                spec.nonce,
            )?;
            let image = spec.image.content_id().map_err(Error::external)?;
            for (_, capability) in &spec.imports {
                let (source, method, selector) = capability.route(&self.compute, &self.storage)?;
                roots.push(
                    self.kernel
                        .derive_handle(
                            &self.actor,
                            source,
                            Attenuation::new()
                                .methods([method])
                                .scope(Scope::only([selector]))
                                .calls(1),
                        )
                        .map_err(Error::external)?,
                );
                grants.push(
                    self.kernel
                        .share_handle(&self.actor, roots.last().expect("just pushed"), &requester)
                        .map_err(Error::external)?,
                );
            }
            let attached = grants.iter().collect::<Vec<_>>();
            let mut spawned = self.invoke(
                &requester,
                &runtime,
                "spawn",
                spawn_value(&spec, image),
                &attached,
                spec.nonce,
            )?;
            let actor = typed(spawned.outcome.value(), IdKind::Actor)?;
            control = Some(
                spawned
                    .returned_handles
                    .pop()
                    .ok_or(Error::Invalid("Runtime returned no Actor Handle"))?,
            );
            let run = self.invoke(
                &requester,
                control.as_ref().expect("set above"),
                "run",
                Value::Null,
                &[],
                spec.nonce,
            )?;
            let run_value = required(run.outcome.value())?;
            let result = field(run_value, "result")
                .ok_or(Error::Invalid("Runtime returned malformed result"))?;
            let value = field(result, "value")
                .ok_or(Error::Invalid("Runtime returned no value"))?
                .clone();
            let inner = field(run_value, "inner_receipts")
                .and_then(Value::as_array)
                .ok_or(Error::Invalid("Runtime returned malformed Receipts"))?
                .iter()
                .map(|value| typed(Some(value), IdKind::Receipt))
                .collect::<Result<Vec<_>>>()?;
            let saved = spec
                .checkpoint
                .then(|| {
                    self.checkpoint(&requester, control.as_ref().expect("set above"), spec.nonce)
                })
                .transpose()?;
            let stop = self.invoke(
                &requester,
                control.as_ref().expect("set above"),
                "stop",
                Value::Null,
                &[],
                spec.nonce,
            )?;
            stopped = true;
            let mut ids = vec![receipt(installed.receipt)?, receipt(spawned.receipt)?];
            ids.extend(inner);
            ids.push(receipt(run.receipt)?);
            if let Some((_, receipt)) = &saved {
                ids.push(*receipt);
            }
            ids.push(receipt(stop.receipt)?);
            let receipts = ids
                .into_iter()
                .map(|id| {
                    self.kernel
                        .store()
                        .receipt(id)
                        .cloned()
                        .ok_or(Error::Invalid("Kernel Receipt Record is unavailable"))
                })
                .collect::<Result<_>>()?;
            Ok(SpawnResult {
                actor,
                value,
                receipts,
                checkpoint: saved.map(|(record, _)| record),
            })
        })();
        if !stopped
            && let (Some(handle), Ok(call)) = (control.as_ref(), task_call(spec.nonce, "stop"))
        {
            let _ = self
                .kernel
                .call(&requester, handle, "stop", Value::Null, &[], None, call);
        }
        let mut cleanup = Ok(());
        for handle in control.into_iter().chain(grants).chain([runtime]) {
            if let Err(error) = self.kernel.stop_handle(&requester, handle) {
                cleanup = Err(Error::external(error));
            }
        }
        for handle in roots {
            if let Err(error) = self.kernel.stop_handle(&self.actor, handle) {
                cleanup = Err(Error::external(error));
            }
        }
        match (run, cleanup) {
            (Ok(result), Ok(())) => Ok(result),
            (Ok(_), Err(error)) | (Err(error), _) => Err(error),
        }
    }

    fn checkpoint(
        &mut self,
        requester: &Actor,
        control: &Handle,
        nonce: [u8; 32],
    ) -> Result<(SignedRecord, Id)> {
        let saved = self.invoke(requester, control, "checkpoint", Value::Null, &[], nonce)?;
        let id = typed(saved.outcome.value(), IdKind::Content)?;
        Ok((
            self.kernel
                .store()
                .record(id)
                .ok_or(Error::Invalid("checkpoint Record was not committed"))?
                .clone(),
            receipt(saved.receipt)?,
        ))
    }

    fn invoke(
        &mut self,
        actor: &Actor,
        handle: &Handle,
        verb: &str,
        arguments: Value,
        attached: &[&Handle],
        nonce: [u8; 32],
    ) -> Result<CallResponse> {
        self.kernel
            .call(
                actor,
                handle,
                verb,
                arguments,
                attached,
                None,
                task_call(nonce, verb)?,
            )
            .map_err(Error::external)
    }
}

fn service(
    kernel: &mut Kernel,
    actor: &Actor,
    contract: Id,
    principal: Id,
    stage: &str,
    handler: impl AuthoredServiceHandler + 'static,
) -> Result<Handle> {
    Ok(kernel
        .create_authored_service(
            actor,
            contract,
            Value::Null,
            setup_call(principal, stage)?,
            Box::new(handler),
        )
        .map_err(Error::external)?
        .handle)
}

struct ComputeService;

impl AuthoredServiceHandler for ComputeService {
    fn accepts_logical_object_scope(&self, method: &str) -> bool {
        method == "submit"
    }

    fn call(
        &mut self,
        call: AuthoredServiceCall<'_>,
    ) -> std::result::Result<AuthoredServiceResult, ServiceError> {
        let backend = field(call.arguments, "backend")
            .and_then(Value::as_text)
            .ok_or(ServiceError::HandlerRejected)?;
        if call.method != "submit" || call.primary_selector() != Some(backend) {
            return Err(ServiceError::HandlerRejected);
        }
        let number = |name| {
            field(call.arguments, name)
                .and_then(Value::as_u64)
                .and_then(|value| u32::try_from(value).ok())
                .ok_or(ServiceError::HandlerRejected)
        };
        let output = compute::execute(
            backend,
            number("elements")?,
            number("rounds")?,
            number("seed")?,
        )
        .map_err(|_| ServiceError::HandlerRejected)?;
        Ok(AuthoredServiceResult::new(call.state.clone(), output))
    }
}

struct StorageService(PeerStore);

impl AuthoredServiceHandler for StorageService {
    fn accepts_logical_object_scope(&self, method: &str) -> bool {
        matches!(method, "read" | "get" | "put")
    }

    fn call(
        &mut self,
        call: AuthoredServiceCall<'_>,
    ) -> std::result::Result<AuthoredServiceResult, ServiceError> {
        let content = match call.method {
            "read" | "get" => typed(Some(call.arguments), IdKind::Content),
            "put" => typed(field(call.arguments, "content"), IdKind::Content),
            _ => return Err(ServiceError::HandlerRejected),
        }
        .map_err(|_| ServiceError::HandlerRejected)?;
        if call.primary_selector() != Some(&content.to_string()) {
            return Err(ServiceError::HandlerRejected);
        }
        let output = match call.method {
            "read" => Value::Bytes(
                self.0
                    .open_blob(content)
                    .map_err(|_| ServiceError::HandlerRejected)?,
            ),
            "get" => Value::Bytes(
                self.0
                    .encoded_blob(content)
                    .map_err(|_| ServiceError::HandlerRejected)?,
            ),
            "put" => {
                let name = field(call.arguments, "name")
                    .and_then(Value::as_text)
                    .filter(|name| !name.is_empty() && name.len() <= 255)
                    .ok_or(ServiceError::HandlerRejected)?;
                let bytes = field(call.arguments, "ciphertext")
                    .and_then(Value::as_bytes)
                    .ok_or(ServiceError::HandlerRejected)?;
                let status = self
                    .0
                    .put_blob(content, bytes)
                    .map_err(|_| ServiceError::HandlerRejected)?;
                map([
                    ("content", content.value()),
                    ("name", Value::text(name)),
                    (
                        "status",
                        Value::text(match status {
                            c9_min::provider::PutStatus::Stored => "stored",
                            c9_min::provider::PutStatus::AlreadyPresent => "already-present",
                            c9_min::provider::PutStatus::Repaired => "repaired",
                        }),
                    ),
                ])
            }
            _ => unreachable!(),
        };
        Ok(AuthoredServiceResult::new(call.state.clone(), output))
    }
}

fn compute_contract() -> Result<Contract> {
    Contract::new(
        "C9.World.Compute",
        [Method::new(
            "submit",
            Type::Record(vec![
                Field::required("backend", Type::Text { max: 8 }),
                Field::required("elements", Type::U64),
                Field::required("rounds", Type::U64),
                Field::required("seed", Type::U64),
            ]),
            Type::Record(vec![
                Field::required("backend", Type::Text { max: 8 }),
                Field::required("device", Type::Text { max: 1_024 }),
                Field::required("elements", Type::U64),
                Field::required("rounds", Type::U64),
                Field::required(
                    "digest",
                    Type::Id {
                        kind: Some(IdKind::Content),
                    },
                ),
                Field::required("duration_us", Type::U64),
            ]),
        )
        .effect(Effect::Compute)
        .consistency(Consistency::Immutable)
        .retry(Retry::CallId)
        .receipt(ReceiptPolicy::Required)],
    )
    .map_err(Error::external)
}

fn storage_contract() -> Result<Contract> {
    let content = Type::Id {
        kind: Some(IdKind::Content),
    };
    let bytes = Type::Bytes {
        max: MAX_BLOB + 1_024,
    };
    Contract::new(
        "C9.World.EncryptedContent",
        [
            Method::new("read", content.clone(), Type::Bytes { max: MAX_BLOB })
                .effect(Effect::Read)
                .retry(Retry::Idempotent),
            Method::new("get", content.clone(), bytes.clone())
                .effect(Effect::Read)
                .retry(Retry::Idempotent),
            Method::new(
                "put",
                Type::Record(vec![
                    Field::required("content", content.clone()),
                    Field::required("name", Type::Text { max: 255 }),
                    Field::required("ciphertext", bytes),
                ]),
                Type::Record(vec![
                    Field::required("content", content),
                    Field::required("name", Type::Text { max: 255 }),
                    Field::required("status", Type::Text { max: 32 }),
                ]),
            )
            .effect(Effect::Write)
            .consistency(Consistency::Causal)
            .retry(Retry::CallId)
            .receipt(ReceiptPolicy::Required),
        ],
    )
    .map_err(Error::external)
}

fn spawn_value(spec: &SpawnSpec, image: Id) -> Value {
    let budget = spec.budget;
    map([
        ("image", image.value()),
        ("entrypoint", Value::text(&spec.entrypoint)),
        ("arguments", spec.arguments.clone()),
        (
            "budget",
            map([
                ("fuel", Value::from(budget.fuel)),
                ("memory_bytes", Value::from(budget.memory_bytes)),
                ("calls", Value::from(budget.calls)),
                ("output_bytes", Value::from(budget.output_bytes)),
                ("storage_bytes", Value::from(budget.storage_bytes)),
                ("network_bytes", Value::from(budget.network_bytes)),
                ("energy_units", Value::from(budget.energy_units)),
                ("cost_units", Value::from(budget.cost_units)),
            ]),
        ),
        ("placement", Value::text("local")),
        ("determinism", Value::text("required")),
        ("nonce", Value::Bytes(spec.nonce.to_vec())),
        (
            "imports",
            Value::Array(
                spec.imports
                    .iter()
                    .map(|(name, _)| Value::text(name))
                    .collect(),
            ),
        ),
    ])
}

fn map<const N: usize>(fields: [(&str, Value); N]) -> Value {
    Value::Map(
        fields
            .into_iter()
            .map(|(name, value)| (Value::text(name), value))
            .collect(),
    )
}

fn field<'a>(value: &'a Value, name: &str) -> Option<&'a Value> {
    let Value::Map(fields) = value else {
        return None;
    };
    fields
        .iter()
        .find_map(|(key, value)| (key.as_text() == Some(name)).then_some(value))
}

fn required(value: Option<&Value>) -> Result<&Value> {
    value.ok_or(Error::Invalid("successful Kernel Call returned no value"))
}

fn typed(value: Option<&Value>, kind: IdKind) -> Result<Id> {
    Id::from_value(required(value)?, Some(kind)).map_err(Error::external)
}

fn content_id(id: Id) -> Result<()> {
    (id.kind() == IdKind::Content)
        .then_some(())
        .ok_or(Error::Invalid("storage capability requires a ContentID"))
}

fn receipt(value: Option<Id>) -> Result<Id> {
    value.ok_or(Error::Invalid(
        "consequential Kernel Call returned no Receipt",
    ))
}

fn task_call(nonce: [u8; 32], stage: &str) -> Result<CallId> {
    call("c9-world-spawn-call", Value::Bytes(nonce.to_vec()), stage)
}

fn setup_call(principal: Id, stage: &str) -> Result<CallId> {
    call("c9-world-spawn-setup", principal.value(), stage)
}

fn call(domain: &str, owner: Value, stage: &str) -> Result<CallId> {
    Ok(CallId::from_bytes(
        domain_hash(domain, 1, &Value::Array(vec![owner, Value::text(stage)]))
            .map_err(Error::external)?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use c9_min::runtime::{ImportSpec, Instruction, PortableImage};

    #[test]
    fn portable_compute_is_scoped_receipted_checkpointed_and_stopped() {
        let root = std::env::temp_dir().join(format!(
            "c9-spawn-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let peer = PeerStore::open(&root).unwrap();
        let identity = peer.mesh_identity().unwrap();
        drop(peer);
        let mut host = SpawnHost::open(&root, identity).unwrap();
        let capability = SpawnCapability::Compute {
            backend: "cpu".into(),
        };
        let image = PortableImage::new(
            "compute",
            [("main", 0)],
            [ImportSpec::new(
                "compute",
                capability_contract(&capability).unwrap(),
                ["submit"],
            )
            .unwrap()],
            None,
            vec![
                Instruction::Argument,
                Instruction::Call {
                    handle: "compute".into(),
                    verb: "submit".into(),
                    attached: vec![],
                    returned: vec![],
                },
                Instruction::Const(Value::from(1_u64)),
                Instruction::Get,
                Instruction::Const(Value::from(1_u64)),
                Instruction::Get,
                Instruction::Return,
            ],
        )
        .unwrap();
        let author = Identity::from_seed([77; 32]).unwrap();
        let result = host
            .spawn(SpawnSpec {
                principal: author.id(),
                image: image
                    .sign(&author, image_contract_id().unwrap(), [])
                    .unwrap(),
                entrypoint: "main".into(),
                arguments: map([
                    ("backend", Value::text("cpu")),
                    ("elements", Value::from(1_024_u64)),
                    ("rounds", Value::from(4_u64)),
                    ("seed", Value::from(7_u64)),
                ]),
                budget: Budget::new(10_000, 64 * 1024, 1, 4 * 1024),
                imports: vec![("compute".into(), capability)],
                nonce: [9; 32],
                checkpoint: true,
            })
            .unwrap();
        assert_eq!(
            field(&result.value, "backend").and_then(Value::as_text),
            Some("cpu")
        );
        assert_eq!(result.actor.kind(), IdKind::Actor);
        assert_eq!(result.receipts.len(), 6);
        result
            .receipts
            .iter()
            .try_for_each(SignedRecord::verify)
            .unwrap();
        result.checkpoint.unwrap().verify().unwrap();
        drop(host);
        std::fs::remove_dir_all(root).unwrap();
    }
}
