//! Signed, short-lived LAN presence. Discovery names hosts; it grants nothing.

use std::{
    collections::BTreeMap,
    net::{SocketAddr, UdpSocket},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use c9_min::{
    canonical::Value,
    id::{Id, IdKind},
    record::{Identity, RecordBody, SignedRecord},
};

use crate::{Error, Result};

pub const DISCOVERY_PORT: u16 = 49_049;
const ANNOUNCE_INTERVAL: Duration = Duration::from_millis(500);
const DEFAULT_RESOLVE_TIMEOUT: Duration = Duration::from_millis(900);
const PRESENCE_LIFETIME_SECONDS: u64 = 3;
const MAX_DISCOVERY_SECONDS: u64 = 30;
const MAX_PACKET_BYTES: usize = 4 * 1024;
const MAX_ENDPOINT_BYTES: usize = 255;
const MAX_OBJECTIVE_BYTES: usize = 512;
const MIN_HOST_PREFIX: usize = 8;
const MAX_UNIX_SECONDS: u64 = 253_402_300_799;

/// One verified, currently live host announcement. Possession grants no right.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Presence {
    pub principal: Id,
    pub session: Id,
    pub endpoint: String,
    pub objective: String,
    pub cpu_threads: u16,
    pub gpu_available: bool,
    pub planned_disconnect: Option<u64>,
}

impl Presence {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        principal: Id,
        session: Id,
        endpoint: impl Into<String>,
        objective: impl Into<String>,
        cpu_threads: usize,
        gpu_available: bool,
        planned_disconnect: Option<u64>,
    ) -> Result<Self> {
        let presence = Self {
            principal,
            session,
            endpoint: endpoint.into(),
            objective: objective.into(),
            cpu_threads: cpu_threads
                .try_into()
                .map_err(|_| Error::Invalid("invalid CPU thread count"))?,
            gpu_available,
            planned_disconnect,
        };
        presence.validate(unix_seconds()?)?;
        Ok(presence)
    }

    fn validate(&self, now: u64) -> Result<()> {
        if self.principal.kind() != IdKind::Principal || self.session.kind() != IdKind::Object {
            return Err(Error::Invalid("presence has invalid identity or World"));
        }
        validate_endpoint(&self.endpoint)?;
        validate_text(
            &self.objective,
            1,
            MAX_OBJECTIVE_BYTES,
            "invalid presence objective",
        )?;
        if self.cpu_threads == 0 {
            return Err(Error::Invalid("invalid CPU thread count"));
        }
        if self
            .planned_disconnect
            .is_some_and(|at| at < now || at > MAX_UNIX_SECONDS)
        {
            return Err(Error::Invalid("invalid planned disconnect time"));
        }
        Ok(())
    }
}

/// Repeatedly broadcasts one signed Presence until stopped or dropped.
pub struct Advertiser {
    presence: Arc<Mutex<Presence>>,
    stopped: Arc<AtomicBool>,
    wake: mpsc::Sender<()>,
    worker: Option<JoinHandle<Result<()>>>,
}

impl Advertiser {
    pub fn start(identity: Identity, presence: Presence) -> Result<Self> {
        Self::start_on(identity, presence, DISCOVERY_PORT, ANNOUNCE_INTERVAL)
    }

    pub fn update_draining(&self, planned_disconnect: Option<u64>) -> Result<()> {
        if self.stopped.load(Ordering::Acquire)
            || self.worker.as_ref().is_none_or(JoinHandle::is_finished)
        {
            return Err(Error::Invalid("presence advertiser is stopped"));
        }
        let mut presence = self
            .presence
            .lock()
            .map_err(|_| Error::Invalid("presence advertiser state is unavailable"))?;
        let previous = presence.planned_disconnect;
        presence.planned_disconnect = planned_disconnect;
        if let Err(error) = presence.validate(unix_seconds()?) {
            presence.planned_disconnect = previous;
            return Err(error);
        }
        drop(presence);
        self.wake
            .send(())
            .map_err(|_| Error::Invalid("presence advertiser is stopped"))
    }

    #[cfg(test)]
    fn stop(mut self) -> Result<()> {
        self.shutdown()
    }

    fn start_on(
        identity: Identity,
        presence: Presence,
        port: u16,
        interval: Duration,
    ) -> Result<Self> {
        presence.validate(unix_seconds()?)?;
        if identity.id() != presence.principal || port == 0 || interval.is_zero() {
            return Err(Error::Invalid(
                "presence advertiser identity or address is invalid",
            ));
        }
        signed_packet(&identity, &presence, unix_seconds()?)?;
        let socket = UdpSocket::bind(("0.0.0.0", 0))?;
        socket.set_broadcast(true)?;
        let presence = Arc::new(Mutex::new(presence));
        let stopped = Arc::new(AtomicBool::new(false));
        let (wake, awakened) = mpsc::channel();
        let worker_presence = Arc::clone(&presence);
        let worker_stopped = Arc::clone(&stopped);
        let worker = thread::spawn(move || {
            while !worker_stopped.load(Ordering::Acquire) {
                let current = worker_presence
                    .lock()
                    .map_err(|_| Error::Invalid("presence advertiser state is unavailable"))?
                    .clone();
                let packet = signed_packet(&identity, &current, unix_seconds()?)?;
                let _ = socket.send_to(&packet, SocketAddr::from(([255, 255, 255, 255], port)));
                socket.send_to(&packet, SocketAddr::from(([127, 0, 0, 1], port)))?;
                match awakened.recv_timeout(interval) {
                    Ok(()) | Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
            Ok(())
        });
        Ok(Self {
            presence,
            stopped,
            wake,
            worker: Some(worker),
        })
    }

    fn shutdown(&mut self) -> Result<()> {
        self.stopped.store(true, Ordering::Release);
        let _ = self.wake.send(());
        self.worker.take().map_or(Ok(()), |worker| {
            worker
                .join()
                .map_err(|_| Error::Invalid("presence advertiser panicked"))?
        })
    }
}

impl Drop for Advertiser {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

/// Listen for verified live announcements, deduplicated by PrincipalID.
pub fn discover(timeout: Duration) -> Result<Vec<Presence>> {
    discover_on(timeout, DISCOVERY_PORT)
}

/// Resolve one full PrincipalID or an unambiguous hexadecimal prefix.
pub fn resolve(host_id_or_prefix: &str) -> Result<Presence> {
    resolve_with_timeout(host_id_or_prefix, DEFAULT_RESOLVE_TIMEOUT)
}

pub fn resolve_with_timeout(host_id_or_prefix: &str, timeout: Duration) -> Result<Presence> {
    resolve_from(&discover(timeout)?, host_id_or_prefix)
}

pub fn resolve_from(presences: &[Presence], host_id_or_prefix: &str) -> Result<Presence> {
    let prefix = host_id_or_prefix
        .strip_prefix("principal:")
        .unwrap_or(host_id_or_prefix);
    if !(MIN_HOST_PREFIX..=64).contains(&prefix.len())
        || !prefix.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(Error::Invalid(
            "host ID needs at least 8 hexadecimal digits",
        ));
    }
    let prefix = prefix.to_ascii_lowercase();
    let mut matches = presences.iter().filter(|presence| {
        presence
            .principal
            .to_string()
            .strip_prefix("principal:")
            .is_some_and(|id| id.starts_with(&prefix))
    });
    let found = matches
        .next()
        .ok_or(Error::Invalid("no online host matches that ID"))?;
    if matches.next().is_some() {
        return Err(Error::Invalid("host ID prefix is ambiguous"));
    }
    Ok(found.clone())
}

fn discover_on(timeout: Duration, port: u16) -> Result<Vec<Presence>> {
    if timeout.is_zero() || timeout > Duration::from_secs(MAX_DISCOVERY_SECONDS) || port == 0 {
        return Err(Error::Invalid("discovery timeout or port is invalid"));
    }
    let socket = UdpSocket::bind(("0.0.0.0", port))?;
    let deadline = Instant::now() + timeout;
    let mut found = BTreeMap::new();
    let mut bytes = [0_u8; MAX_PACKET_BYTES + 1];
    while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
        socket.set_read_timeout(Some(remaining.min(Duration::from_millis(100))))?;
        match socket.recv_from(&mut bytes) {
            Ok((length, _)) => {
                if let Ok(presence) = decode_packet(&bytes[..length], unix_seconds()?) {
                    found.insert(presence.principal, presence);
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(found.into_values().collect())
}

fn signed_packet(identity: &Identity, presence: &Presence, now: u64) -> Result<Vec<u8>> {
    presence.validate(now)?;
    if identity.id() != presence.principal {
        return Err(Error::Invalid(
            "presence signer does not match its PrincipalID",
        ));
    }
    let valid_until = now
        .checked_add(PRESENCE_LIFETIME_SECONDS)
        .ok_or(Error::Invalid("presence lifetime overflow"))?;
    let payload = Value::Array(vec![
        Value::from(1_u32),
        presence.session.value(),
        Value::text(&presence.endpoint),
        Value::text(&presence.objective),
        Value::from(u32::from(presence.cpu_threads)),
        Value::from(presence.gpu_available),
        presence.planned_disconnect.map_or(Value::Null, Value::from),
        Value::from(valid_until),
    ]);
    let record = identity
        .sign(
            RecordBody::new(
                [],
                contract_id()?,
                identity.id(),
                "presence",
                payload,
                Value::Null,
            )
            .map_err(Error::external)?,
        )
        .map_err(Error::external)?;
    let packet = record.encode().map_err(Error::external)?;
    if packet.len() > MAX_PACKET_BYTES {
        return Err(Error::Invalid("presence packet is too large"));
    }
    Ok(packet)
}

fn decode_packet(packet: &[u8], now: u64) -> Result<Presence> {
    if packet.is_empty() || packet.len() > MAX_PACKET_BYTES {
        return Err(Error::Invalid("presence packet has invalid size"));
    }
    let record = SignedRecord::decode(packet).map_err(Error::external)?;
    record.verify().map_err(Error::external)?;
    let body = record.body();
    if body.contract() != contract_id()?
        || body.operation() != "presence"
        || !body.parents().is_empty()
        || body.result() != &Value::Null
        || body.author().kind() != IdKind::Principal
    {
        return Err(Error::Invalid("record is not a C9 presence"));
    }
    let fields = body
        .payload()
        .as_array()
        .filter(|fields| fields.len() == 8 && fields[0].as_u64() == Some(1))
        .ok_or(Error::Invalid("malformed presence"))?;
    let presence = Presence {
        principal: body.author(),
        session: Id::from_value(&fields[1], Some(IdKind::Object)).map_err(Error::external)?,
        endpoint: text(&fields[2], "malformed presence endpoint")?.to_owned(),
        objective: text(&fields[3], "malformed presence objective")?.to_owned(),
        cpu_threads: fields[4]
            .as_u64()
            .and_then(|value| u16::try_from(value).ok())
            .ok_or(Error::Invalid("malformed CPU thread count"))?,
        gpu_available: match fields[5] {
            Value::Bool(value) => value,
            _ => return Err(Error::Invalid("malformed GPU availability")),
        },
        planned_disconnect: optional_u64(&fields[6])?,
    };
    let valid_until = fields[7]
        .as_u64()
        .ok_or(Error::Invalid("malformed presence lifetime"))?;
    if valid_until < now || valid_until > now.saturating_add(PRESENCE_LIFETIME_SECONDS + 1) {
        return Err(Error::Invalid(
            "presence is expired or has an invalid lifetime",
        ));
    }
    presence.validate(now)?;
    Ok(presence)
}

fn contract_id() -> Result<Id> {
    Id::derive(
        IdKind::Contract,
        "c9-world-presence-contract",
        1,
        &Value::text("C9.World.Presence"),
    )
    .map_err(Error::external)
}

fn unix_seconds() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(Error::external)
}

fn validate_endpoint(endpoint: &str) -> Result<()> {
    validate_text(endpoint, 1, MAX_ENDPOINT_BYTES, "invalid presence endpoint")?;
    if endpoint.bytes().any(|byte| byte.is_ascii_whitespace()) {
        return Err(Error::Invalid("invalid presence endpoint"));
    }
    if endpoint
        .parse::<SocketAddr>()
        .is_ok_and(|address| address.port() != 0)
    {
        return Ok(());
    }
    let (host, port) = endpoint
        .rsplit_once(':')
        .ok_or(Error::Invalid("invalid presence endpoint"))?;
    let valid_host = !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'));
    let valid_port = port.parse::<u16>().is_ok_and(|port| port != 0);
    if !valid_host || !valid_port {
        return Err(Error::Invalid("invalid presence endpoint"));
    }
    Ok(())
}

fn validate_text(text: &str, minimum: usize, maximum: usize, message: &'static str) -> Result<()> {
    if !(minimum..=maximum).contains(&text.len()) || text.chars().any(char::is_control) {
        return Err(Error::Invalid(message));
    }
    Ok(())
}

fn text<'a>(value: &'a Value, message: &'static str) -> Result<&'a str> {
    value.as_text().ok_or(Error::Invalid(message))
}

fn optional_u64(value: &Value) -> Result<Option<u64>> {
    match value {
        Value::Null => Ok(None),
        value => value
            .as_u64()
            .map(Some)
            .ok_or(Error::Invalid("malformed planned disconnect time")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(seed: u8) -> (Identity, Presence) {
        let identity = Identity::from_seed([seed; 32]).unwrap();
        let session = Id::derive(
            IdKind::Object,
            "presence-test-world",
            1,
            &Value::from(u32::from(seed)),
        )
        .unwrap();
        let presence = Presence::new(
            identity.id(),
            session,
            "127.0.0.1:9049",
            "Build together",
            8,
            true,
            None,
        )
        .unwrap();
        (identity, presence)
    }

    #[test]
    fn signed_presence_round_trips_and_tampering_fails() {
        let (identity, presence) = fixture(1);
        let now = unix_seconds().unwrap();
        let packet = signed_packet(&identity, &presence, now).unwrap();
        assert_eq!(decode_packet(&packet, now).unwrap(), presence);

        let mut tampered = packet;
        *tampered.last_mut().unwrap() ^= 1;
        assert!(decode_packet(&tampered, now).is_err());

        let (other, _) = fixture(2);
        assert!(signed_packet(&other, &presence, now).is_err());
        assert!(
            decode_packet(
                &signed_packet(&identity, &presence, now).unwrap(),
                now + PRESENCE_LIFETIME_SECONDS + 1,
            )
            .is_err()
        );
    }

    #[test]
    fn bounds_and_host_resolution_are_strict() {
        let (identity, presence) = fixture(3);
        assert!(
            Presence::new(
                identity.id(),
                presence.session,
                "not an endpoint",
                "x",
                1,
                false,
                None,
            )
            .is_err()
        );
        assert!(
            Presence::new(
                identity.id(),
                presence.session,
                "127.0.0.1:1",
                "x".repeat(MAX_OBJECTIVE_BYTES + 1),
                1,
                false,
                None,
            )
            .is_err()
        );

        let id = presence.principal.to_string();
        assert_eq!(
            resolve_from(std::slice::from_ref(&presence), &id).unwrap(),
            presence
        );
        assert_eq!(
            resolve_from(std::slice::from_ref(&presence), &id["principal:".len()..20]).unwrap(),
            presence
        );
        assert!(resolve_from(&[presence], "1234").is_err());
    }

    #[test]
    fn advertiser_is_discovered_updates_draining_and_stops() {
        let probe = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let (identity, presence) = fixture(4);
        let principal = presence.principal;
        let advertiser =
            Advertiser::start_on(identity, presence, port, Duration::from_millis(20)).unwrap();

        let found = discover_on(Duration::from_millis(120), port).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].principal, principal);
        assert_eq!(found[0].planned_disconnect, None);

        let draining = unix_seconds().unwrap() + 300;
        advertiser.update_draining(Some(draining)).unwrap();
        let found = discover_on(Duration::from_millis(120), port).unwrap();
        assert_eq!(found[0].planned_disconnect, Some(draining));
        advertiser.stop().unwrap();
    }
}
