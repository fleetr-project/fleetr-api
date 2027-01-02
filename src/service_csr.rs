//! Service leaf issuance core (fleetr-api#159): authorize a Service
//! CSR from an agent identity and sign it with the built-in CA.
//!
//! This is child 6 of the Pod mTLS design (`docs/pod-mtls.md` in
//! fleetr-pki): a peer dialing `svc.<name>` verifies the Service
//! identity, so every endpoint Pod that terminates Service traffic
//! must hold a Service leaf for that name, generated from a key pair
//! on the Node it runs on. The issuance policy decided here, mirroring
//! the Pod CSR core ([`crate::pod_csr`], fleetr-api#153):
//!
//! - Only an agent identity may ask, and only on behalf of one named
//!   Pod incarnation (`metadata.create_revision`) bound to that
//!   agent's Node. Naming the incarnation, not just the Service, is
//!   what ties the leaf to a holder the server can re-check: a leaf
//!   minted for a deleted incarnation is recorded under it and can be
//!   revoked with it, and a stale claim is refused.
//! - The Pod must be designated an endpoint of the Service: it carries
//!   every label in the Service's (non-empty) selector. Readiness and
//!   a Pod IP are routing criteria ([`Service::endpoints_for`]), not
//!   identity criteria, and are deliberately not required: the leaf
//!   must exist before the Pod can serve `svc.<name>` and become
//!   ready, so requiring readiness would make issuance wait on the
//!   thing it enables. The selector is the operator's designation of
//!   which Pods may hold the Service identity.
//! - Leaf validity is one hour, clamped to the CA like Pod leaves
//!   ([`SERVICE_LEAF_VALIDITY`]); the agent renews at two thirds of
//!   the leaf's life for as long as the Pod incarnation stays an
//!   endpoint bound to its Node.
//! - At most [`MAX_UNEXPIRED_LEAVES_PER_SERVICE_ENDPOINT`] unexpired
//!   leaves per (Service, endpoint Pod incarnation). The cap unit is
//!   the holder, not the Service as a whole: every endpoint replica
//!   legitimately holds its own current leaf plus a renewal overlap,
//!   so a flat per-Service cap would refuse legitimate replicas once
//!   the replica count passed it, while a per-holder cap still bounds
//!   what a buggy or hostile agent can mint for one incarnation.
//! - The CSR's requested identity is ignored and the authorized
//!   `svc.<name>` identity stamped, exactly as
//!   [`Ca::sign_service_csr`] does. The issued serial is recorded per
//!   (Service, endpoint incarnation) so revocation can find it, with
//!   snapshot/restore as plain data like the Pod registry.
//!
//! The HTTP route is `POST /v1/Service/{name}/csr` (see
//! [`crate::http`]); RBAC (`service-csr` verb, [`crate::policy`])
//! decides who may ask, and this core re-checks the binding,
//! incarnation and selector at signing time, so neither layer alone
//! can mint a Service leaf for another Node's Pod or a Pod the
//! Service does not select.
//!
//! shortcut: the issued-serial registry lives on the issuing member
//! only, like the Pod registry. It can be snapshotted and restored
//! ([`ServiceCsrIssuer::snapshot`] / [`ServiceCsrIssuer::restore`]),
//! so a shell that persists the snapshot can carry it across a
//! restart, but it is not replicated between members and revocation
//! distribution to agents/Pods is a later child; the one-hour leaf
//! validity bounds what a lost registry can leave unrevoked. The
//! revoked set ([`ServiceCsrIssuer::revoke`] /
//! [`ServiceCsrIssuer::revoke_for`]) is not yet in the snapshot
//! either, so a restart loses it and the one-hour validity remains
//! the bound until the persistence follow-up. The integration host
//! installs an issuer when it has CA credentials (fleetr#308), so
//! Service leaves are issued for real traffic in that configuration.

use crate::types::{Pod, Service};
use fleetr_pki::{Ca, PodIdentity, ServiceIdentity, ServiceLeafCert};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

/// Service leaf validity: one hour, clamped to the CA's remaining
/// validity by [`Ca::sign_service_csr`], the same bound as Pod
/// leaves (`docs/pod-mtls.md`, "Lifetime and renewal"). The agent
/// renews at two thirds of the leaf's life; short validity is the
/// bound that makes revocation best-effort acceptable.
pub const SERVICE_LEAF_VALIDITY: Duration = Duration::from_secs(3600);

/// Most unexpired leaves one endpoint Pod incarnation may hold for
/// one Service at once. A normally renewing agent holds two or three
/// unexpired records per holder (the current leaf, its renewal at
/// two thirds of the life, and briefly the previous one), so 8 is a
/// small multiple of that overlap: ample headroom for retries and
/// clock skew, while a buggy agent spamming CSRs for its own Pod
/// cannot grow its registry entry without bound. Issuance resumes
/// once old leaves expire and are pruned. The cap is per holder, not
/// per Service: see the module docs for why a flat per-Service cap
/// would refuse legitimate endpoint replicas.
pub const MAX_UNEXPIRED_LEAVES_PER_SERVICE_ENDPOINT: usize = 8;

/// Whether `pod` is designated an endpoint of `service` for leaf
/// issuance: the Service selector is non-empty and the Pod carries
/// every selector label. An empty selector selects nothing here,
/// even though `all()` over it is vacuously true: an empty selector
/// is invalid on a stored Service, and treating it as "every Pod"
/// would let any bound Pod mint the Service identity if one ever
/// reached the issuer. Readiness and Pod IP are not consulted (see
/// the module docs).
pub(crate) fn is_service_endpoint(service: &Service, pod: &Pod) -> bool {
    !service.spec.selector.is_empty()
        && service
            .spec
            .selector
            .iter()
            .all(|(k, v)| pod.metadata.labels.get(k) == Some(v))
}

/// One Service leaf this issuer minted, recorded so revocation can
/// find the serials issued for a Service to one endpoint incarnation
/// (on Service deletion, Pod deletion, or reschedule).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedServiceLeaf {
    /// The leaf's serial; the name used to revoke it.
    pub serial: u128,
    /// The agent identity (Node name) the leaf was issued to.
    pub node: String,
    /// When the leaf expires; records are pruned once past this.
    pub not_after: SystemTime,
}

/// One revoked Service leaf: the serial, the Service it names, the
/// endpoint Pod incarnation it was issued to, and when it expires.
/// Records are pruned once expired, like issued records, so the
/// revoked set is bounded by leaf validity and cannot grow without
/// bound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokedServiceLeaf {
    /// The revoked leaf's serial.
    pub serial: u128,
    /// The Service the leaf names.
    pub service: ServiceIdentity,
    /// The endpoint Pod incarnation the leaf was issued to.
    pub pod: PodIdentity,
    /// When the leaf expires; the record is pruned once past this.
    pub not_after: SystemTime,
}

/// One registry record as plain data: the Service and endpoint Pod
/// incarnation the leaf was issued for, plus the issued leaf, for a
/// shell to persist and later hand back to
/// [`ServiceCsrIssuer::restore`]. No encoding is defined here; the
/// shell owns the on-disk format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedServiceLeafSnapshot {
    /// The Service the leaf names.
    pub service: ServiceIdentity,
    /// The endpoint Pod incarnation the leaf was issued to.
    pub pod: PodIdentity,
    /// The issued-leaf record itself.
    pub leaf: IssuedServiceLeaf,
}

/// Why restoring an issued-serial snapshot was refused. A refused
/// restore changes nothing: validation completes before any record
/// is installed, so there is no partial restore.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceRegistryRestoreError {
    /// The same serial appears twice, counting records the issuer
    /// already holds: a serial names one leaf, so a duplicate means
    /// the snapshot is corrupt or was already restored.
    DuplicateSerial { serial: u128 },
    /// One (Service, endpoint incarnation) pair would hold more than
    /// [`MAX_UNEXPIRED_LEAVES_PER_SERVICE_ENDPOINT`] unexpired
    /// leaves, counting records the issuer already holds.
    TooManyLeaves {
        service: ServiceIdentity,
        pod: PodIdentity,
        limit: usize,
    },
}

impl fmt::Display for ServiceRegistryRestoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ServiceRegistryRestoreError::DuplicateSerial { serial } => {
                write!(f, "duplicate issued-leaf serial {serial} in snapshot")
            }
            ServiceRegistryRestoreError::TooManyLeaves {
                service,
                pod,
                limit,
            } => write!(
                f,
                "snapshot would give endpoint {pod} of Service {service} more than \
                 the maximum of {limit} unexpired leaves"
            ),
        }
    }
}

impl std::error::Error for ServiceRegistryRestoreError {}

/// Why a Service CSR was not signed. The denial variants are refused
/// before any signing and issue nothing; the HTTP layer maps them to
/// 403 (404 for [`ServiceCsrError::ServiceNotFound`] and
/// [`ServiceCsrError::PodNotFound`]),
/// [`ServiceCsrError::BadCsr`] to 400,
/// [`ServiceCsrError::TooManyLeaves`] to 429, and
/// [`ServiceCsrError::Signing`] to 503.
#[derive(Debug)]
pub enum ServiceCsrError {
    /// The requester is not an agent identity. Only the agent of the
    /// Node an endpoint Pod is bound to may hold its Service leaf:
    /// not `admin`, not a Node-role (server member) identity,
    /// whatever RBAC granted.
    NotAgent,
    /// No such Service in the store the issuer checked against.
    ServiceNotFound,
    /// No such Pod in the store the issuer checked against.
    PodNotFound,
    /// The Pod is bound to another Node (`Some`), or not bound yet
    /// (`None`); either way the requester does not run it.
    WrongNode { bound: Option<String> },
    /// The claimed create revision is not the stored Pod's: the Pod
    /// was deleted and re-created (or the claim is otherwise stale),
    /// so the leaf would be recorded under an incarnation that no
    /// longer exists.
    StaleIncarnation { claimed: u64, current: u64 },
    /// The Pod is not designated an endpoint of the Service: it does
    /// not carry every selector label, or the selector is empty.
    NotEndpoint,
    /// The CSR itself is unacceptable: malformed, a bad
    /// proof-of-possession signature, or an unsupported key
    /// algorithm (see [`Ca::sign_service_csr`]).
    BadCsr(fleetr_pki::Error),
    /// The endpoint incarnation already holds
    /// [`MAX_UNEXPIRED_LEAVES_PER_SERVICE_ENDPOINT`] unexpired
    /// leaves for this Service. The requester is authorized, just
    /// too frequent, so this is not a denial (no denial-audit
    /// reason); retrying after old leaves expire can succeed.
    TooManyLeaves { limit: usize },
    /// Signing failed for a reason that is not the requester's
    /// fault, e.g. the CA has expired.
    Signing(fleetr_pki::Error),
}

impl ServiceCsrError {
    /// True for the authorization denials (not-agent, missing
    /// Service or Pod, wrong Node, stale incarnation, not an
    /// endpoint), as opposed to a bad CSR or a signing failure.
    pub fn is_denial(&self) -> bool {
        matches!(
            self,
            ServiceCsrError::NotAgent
                | ServiceCsrError::ServiceNotFound
                | ServiceCsrError::PodNotFound
                | ServiceCsrError::WrongNode { .. }
                | ServiceCsrError::StaleIncarnation { .. }
                | ServiceCsrError::NotEndpoint
        )
    }

    /// The stable denial-audit reason text for a denial, `None` for
    /// a bad CSR or signing failure. A missing Service or Pod is a
    /// denial for [`ServiceCsrError::is_denial`] but has no audit
    /// reason: the HTTP layer answers it 404, unaudited, like a
    /// missing Pod on the Pod CSR route.
    pub fn denial_reason(&self) -> Option<&'static str> {
        match self {
            ServiceCsrError::NotAgent => Some("non-agent identity"),
            ServiceCsrError::WrongNode { .. } => Some("pod bound to another node"),
            ServiceCsrError::StaleIncarnation { .. } => Some("stale pod incarnation"),
            ServiceCsrError::NotEndpoint => Some("pod is not a service endpoint"),
            ServiceCsrError::ServiceNotFound
            | ServiceCsrError::PodNotFound
            | ServiceCsrError::BadCsr(_)
            | ServiceCsrError::TooManyLeaves { .. }
            | ServiceCsrError::Signing(_) => None,
        }
    }
}

impl fmt::Display for ServiceCsrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ServiceCsrError::NotAgent => {
                write!(f, "only an agent identity may request a Service leaf")
            }
            ServiceCsrError::ServiceNotFound => write!(f, "no such Service"),
            ServiceCsrError::PodNotFound => write!(f, "no such Pod"),
            ServiceCsrError::WrongNode { bound: Some(node) } => {
                write!(f, "Pod is bound to Node {node:?}, not the requesting agent")
            }
            ServiceCsrError::WrongNode { bound: None } => {
                write!(f, "Pod is not bound to a Node yet")
            }
            ServiceCsrError::StaleIncarnation { claimed, current } => write!(
                f,
                "claimed create revision {claimed} is not the Pod's current \
                 incarnation (create revision {current})"
            ),
            ServiceCsrError::NotEndpoint => {
                write!(f, "Pod is not an endpoint of the Service")
            }
            ServiceCsrError::TooManyLeaves { limit } => write!(
                f,
                "endpoint incarnation already holds the maximum of {limit} unexpired \
                 leaves for this Service; retry after old leaves expire"
            ),
            ServiceCsrError::BadCsr(e) => write!(f, "bad certificate signing request: {e}"),
            ServiceCsrError::Signing(e) => write!(f, "signing the Service leaf failed: {e}"),
        }
    }
}

impl std::error::Error for ServiceCsrError {}

type RegistryKey = (ServiceIdentity, PodIdentity);

/// The Service CSR issuer one API member holds: the CA plus the
/// registry of serials it has issued, per (Service, endpoint Pod
/// incarnation). Sans-IO apart from the CA signing itself: the
/// caller supplies the stored Service and Pod, the requester's
/// identity and role, and the clock.
pub struct ServiceCsrIssuer {
    ca: Ca,
    issued: Mutex<BTreeMap<RegistryKey, Vec<IssuedServiceLeaf>>>,
    revoked: Mutex<Vec<RevokedServiceLeaf>>,
}

impl ServiceCsrIssuer {
    pub fn new(ca: Ca) -> ServiceCsrIssuer {
        ServiceCsrIssuer {
            ca,
            issued: Mutex::new(BTreeMap::new()),
            revoked: Mutex::new(Vec::new()),
        }
    }

    /// Authorize and sign one Service CSR (DER-encoded PKCS#10).
    ///
    /// `requester` is the authenticated certificate identity and
    /// `is_agent` whether it acts with the agent role; `service` is
    /// the stored Service the CSR names (`None` when it does not
    /// exist), `pod` the stored endpoint Pod the agent claims to run
    /// (`None` when it does not exist), and
    /// `claimed_create_revision` that Pod's claimed incarnation.
    /// Every denial is decided before signing and records nothing: a
    /// non-agent identity, a missing Service or Pod, a Pod bound to
    /// another Node (or unbound), a stale incarnation claim, and a
    /// Pod the Service selector does not designate are all refused.
    /// On success the leaf names exactly `svc.<service name>`
    /// whatever the CSR requested, is valid for
    /// [`SERVICE_LEAF_VALIDITY`] from `now` (clamped to the CA),
    /// and its serial is recorded under the (Service, endpoint
    /// incarnation) pair before the leaf is returned.
    ///
    /// Expired registry records are pruned on every call, so the
    /// registry holds only leaves that could still be presented. At
    /// most [`MAX_UNEXPIRED_LEAVES_PER_SERVICE_ENDPOINT`] unexpired
    /// leaves are held per (Service, endpoint incarnation): the cap
    /// is checked after pruning and after the authorization denials
    /// (so a wrong-Node request still gets its denial, not the cap
    /// error) and before signing, and a refused request records
    /// nothing. The registry lock is held across the cap check,
    /// signing, and recording, so parallel requests for one holder
    /// cannot all observe room under the cap before any of them
    /// records and mint past it; signing is a local operation, so
    /// serializing issuance on the lock costs no I/O wait.
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        &self,
        requester: &str,
        is_agent: bool,
        service: Option<&Service>,
        pod: Option<&Pod>,
        claimed_create_revision: u64,
        csr_der: &[u8],
        now: SystemTime,
    ) -> Result<ServiceLeafCert, ServiceCsrError> {
        self.prune(now);
        if !is_agent || requester.is_empty() {
            return Err(ServiceCsrError::NotAgent);
        }
        let Some(service) = service else {
            return Err(ServiceCsrError::ServiceNotFound);
        };
        let Some(pod) = pod else {
            return Err(ServiceCsrError::PodNotFound);
        };
        if pod.spec.node_name.as_deref() != Some(requester) {
            return Err(ServiceCsrError::WrongNode {
                bound: pod.spec.node_name.clone(),
            });
        }
        let current = pod.metadata.create_revision;
        if claimed_create_revision != current {
            return Err(ServiceCsrError::StaleIncarnation {
                claimed: claimed_create_revision,
                current,
            });
        }
        if !is_service_endpoint(service, pod) {
            return Err(ServiceCsrError::NotEndpoint);
        }
        let identity = ServiceIdentity::new(service.metadata.name.clone())
            .map_err(ServiceCsrError::Signing)?;
        let holder = PodIdentity::new(pod.metadata.name.clone(), current)
            .map_err(ServiceCsrError::Signing)?;
        // Hold the registry lock across the cap check, signing, and
        // recording: check-and-record must be atomic with respect to
        // other issuances, or parallel requests can all pass the cap
        // check before any of them records. Prune again under the
        // lock so the count is exact for this call's `now` even if a
        // concurrent call pruned against an earlier clock.
        let mut issued = self.issued.lock().unwrap_or_else(|e| e.into_inner());
        prune_expired(&mut issued, now);
        let key = (identity.clone(), holder);
        let held = issued.get(&key).map_or(0, Vec::len);
        if held >= MAX_UNEXPIRED_LEAVES_PER_SERVICE_ENDPOINT {
            return Err(ServiceCsrError::TooManyLeaves {
                limit: MAX_UNEXPIRED_LEAVES_PER_SERVICE_ENDPOINT,
            });
        }
        let leaf = self
            .ca
            .sign_service_csr(csr_der, &identity, now, SERVICE_LEAF_VALIDITY)
            .map_err(|e| match e {
                fleetr_pki::Error::BadCsr
                | fleetr_pki::Error::BadCsrSignature
                | fleetr_pki::Error::UnsupportedCsrKey => ServiceCsrError::BadCsr(e),
                e => ServiceCsrError::Signing(e),
            })?;
        issued.entry(key).or_default().push(IssuedServiceLeaf {
            serial: leaf.serial,
            node: requester.to_string(),
            not_after: leaf.not_after,
        });
        Ok(leaf)
    }

    /// Every serial recorded for one Service, across its endpoint
    /// incarnations, in (endpoint, issuance) order: what revocation
    /// revokes when the Service is deleted. Expired records are
    /// pruned on [`ServiceCsrIssuer::issue`], not here, so this may
    /// still list a just-expired leaf until the next issuance.
    pub fn issued_serials(&self, service: &ServiceIdentity) -> Vec<u128> {
        self.issued
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|((svc, _), _)| svc == service)
            .flat_map(|(_, leaves)| leaves.iter().map(|leaf| leaf.serial))
            .collect()
    }

    /// The serials recorded for one (Service, endpoint incarnation)
    /// pair, in issuance order: what revocation revokes when that
    /// incarnation is deleted or rescheduled.
    pub fn issued_serials_for(&self, service: &ServiceIdentity, pod: &PodIdentity) -> Vec<u128> {
        self.issued_for(service, pod)
            .into_iter()
            .map(|leaf| leaf.serial)
            .collect()
    }

    /// The full records for one (Service, endpoint incarnation)
    /// pair, in issuance order.
    pub fn issued_for(
        &self,
        service: &ServiceIdentity,
        pod: &PodIdentity,
    ) -> Vec<IssuedServiceLeaf> {
        self.issued
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(service.clone(), pod.clone()))
            .cloned()
            .unwrap_or_default()
    }

    /// Revoke every unexpired leaf issued for one Service, across
    /// its endpoint incarnations: move those issued records into
    /// the revoked set and return the revoked serials in (endpoint,
    /// issuance) order. Expired records are pruned first and are
    /// not returned (an expired leaf needs no revocation). Revoking
    /// an unknown or already-revoked Service is a no-op returning
    /// empty, never an error. A revoked serial stays revoked even
    /// if the same identity is issued a fresh leaf afterwards; the
    /// fresh leaf's serial is not revoked.
    pub fn revoke(&self, service: &ServiceIdentity, now: SystemTime) -> Vec<u128> {
        let records = {
            let mut issued = self.issued.lock().unwrap_or_else(|e| e.into_inner());
            prune_expired(&mut issued, now);
            let keys: Vec<RegistryKey> = issued
                .keys()
                .filter(|(svc, _)| svc == service)
                .cloned()
                .collect();
            keys.into_iter()
                .flat_map(|key| {
                    issued
                        .remove(&key)
                        .unwrap_or_default()
                        .into_iter()
                        .map(move |leaf| (key.clone(), leaf))
                })
                .collect::<Vec<_>>()
        };
        self.record_revoked(records, now)
    }

    /// Revoke every unexpired leaf issued for one (Service,
    /// endpoint Pod incarnation) pair, without touching other
    /// endpoints of the same Service, and return the revoked
    /// serials in issuance order. Expired records are pruned first
    /// and are not returned. Revoking an unknown or
    /// already-revoked pair is a no-op returning empty, never an
    /// error, and a revoked serial stays revoked across a fresh
    /// issuance for the same pair.
    pub fn revoke_for(
        &self,
        service: &ServiceIdentity,
        pod: &PodIdentity,
        now: SystemTime,
    ) -> Vec<u128> {
        let key = (service.clone(), pod.clone());
        let records = {
            let mut issued = self.issued.lock().unwrap_or_else(|e| e.into_inner());
            prune_expired(&mut issued, now);
            issued
                .remove(&key)
                .unwrap_or_default()
                .into_iter()
                .map(|leaf| (key.clone(), leaf))
                .collect::<Vec<_>>()
        };
        self.record_revoked(records, now)
    }

    /// Move removed issued records into the revoked set (pruning
    /// expired revoked records first) and return their serials.
    fn record_revoked(
        &self,
        records: Vec<(RegistryKey, IssuedServiceLeaf)>,
        now: SystemTime,
    ) -> Vec<u128> {
        let serials: Vec<u128> = records.iter().map(|(_, leaf)| leaf.serial).collect();
        let mut revoked = self.revoked.lock().unwrap_or_else(|e| e.into_inner());
        prune_revoked(&mut revoked, now);
        revoked.extend(
            records
                .into_iter()
                .map(|((service, pod), leaf)| RevokedServiceLeaf {
                    serial: leaf.serial,
                    service,
                    pod,
                    not_after: leaf.not_after,
                }),
        );
        serials
    }

    /// Every unexpired revoked record, in revocation order (the
    /// order [`ServiceCsrIssuer::revoke`] /
    /// [`ServiceCsrIssuer::revoke_for`] returned them within one
    /// call): what revocation distribution distributes. Expired
    /// records are pruned on access.
    pub fn revoked(&self, now: SystemTime) -> Vec<RevokedServiceLeaf> {
        let mut revoked = self.revoked.lock().unwrap_or_else(|e| e.into_inner());
        prune_revoked(&mut revoked, now);
        revoked.clone()
    }

    /// The serials of every unexpired revoked leaf, in the same
    /// order as [`ServiceCsrIssuer::revoked`]. Expired records are
    /// pruned on access.
    pub fn revoked_serials(&self, now: SystemTime) -> Vec<u128> {
        self.revoked(now)
            .into_iter()
            .map(|leaf| leaf.serial)
            .collect()
    }

    /// Whether `serial` names an unexpired revoked leaf. Expired
    /// records are pruned on access, so an expired revoked leaf
    /// reports `false`: it can no longer be presented anyway.
    pub fn is_revoked(&self, serial: u128, now: SystemTime) -> bool {
        let mut revoked = self.revoked.lock().unwrap_or_else(|e| e.into_inner());
        prune_revoked(&mut revoked, now);
        revoked.iter().any(|leaf| leaf.serial == serial)
    }

    /// Every unexpired registry record as plain data, grouped by
    /// (Service, endpoint incarnation) in that order, issuance
    /// order within one, for the shell to persist. Expired records
    /// are pruned first, so the snapshot never carries a leaf that
    /// can no longer be presented. The revoked set is not part of
    /// the snapshot (see the module docs).
    pub fn snapshot(&self, now: SystemTime) -> Vec<IssuedServiceLeafSnapshot> {
        let mut issued = self.issued.lock().unwrap_or_else(|e| e.into_inner());
        prune_expired(&mut issued, now);
        issued
            .iter()
            .flat_map(|((service, pod), leaves)| {
                leaves.iter().map(|leaf| IssuedServiceLeafSnapshot {
                    service: service.clone(),
                    pod: pod.clone(),
                    leaf: leaf.clone(),
                })
            })
            .collect()
    }

    /// Install snapshot records into this issuer's registry, e.g.
    /// into a fresh issuer after a restart, so revocation lookup
    /// and the per-holder unexpired-leaf cap keep working on the
    /// restored records.
    ///
    /// Records already expired at `now` are pruned (not restored,
    /// and not counted by the checks below). The rest is validated
    /// as a whole before anything is installed: a duplicate serial
    /// (within the snapshot or against a record already held) or a
    /// holder that would exceed
    /// [`MAX_UNEXPIRED_LEAVES_PER_SERVICE_ENDPOINT`] unexpired
    /// leaves refuses the whole restore with no partial state.
    /// Restored records keep their snapshot order within a holder.
    pub fn restore(
        &self,
        snapshot: Vec<IssuedServiceLeafSnapshot>,
        now: SystemTime,
    ) -> Result<(), ServiceRegistryRestoreError> {
        let mut issued = self.issued.lock().unwrap_or_else(|e| e.into_inner());
        prune_expired(&mut issued, now);
        // A revoked serial counts as held: restoring it as issued
        // would resurrect a revoked leaf in the registry.
        let revoked_serials = {
            let mut revoked = self.revoked.lock().unwrap_or_else(|e| e.into_inner());
            prune_revoked(&mut revoked, now);
            revoked.iter().map(|leaf| leaf.serial).collect::<Vec<_>>()
        };
        let mut serials: BTreeSet<u128> = issued
            .values()
            .flat_map(|leaves| leaves.iter().map(|leaf| leaf.serial))
            .chain(revoked_serials)
            .collect();
        let mut counts: BTreeMap<RegistryKey, usize> = issued
            .iter()
            .map(|(key, leaves)| (key.clone(), leaves.len()))
            .collect();
        let mut live = Vec::new();
        for record in snapshot {
            if record.leaf.not_after <= now {
                continue;
            }
            if !serials.insert(record.leaf.serial) {
                return Err(ServiceRegistryRestoreError::DuplicateSerial {
                    serial: record.leaf.serial,
                });
            }
            let key = (record.service.clone(), record.pod.clone());
            let count = counts.entry(key).or_default();
            *count += 1;
            if *count > MAX_UNEXPIRED_LEAVES_PER_SERVICE_ENDPOINT {
                return Err(ServiceRegistryRestoreError::TooManyLeaves {
                    service: record.service,
                    pod: record.pod,
                    limit: MAX_UNEXPIRED_LEAVES_PER_SERVICE_ENDPOINT,
                });
            }
            live.push(record);
        }
        for record in live {
            issued
                .entry((record.service, record.pod))
                .or_default()
                .push(record.leaf);
        }
        Ok(())
    }

    /// Drop every record whose leaf has expired by `now` (a leaf is
    /// expired at its `not_after`), and holders left with none.
    fn prune(&self, now: SystemTime) {
        {
            let mut issued = self.issued.lock().unwrap_or_else(|e| e.into_inner());
            prune_expired(&mut issued, now);
        }
        let mut revoked = self.revoked.lock().unwrap_or_else(|e| e.into_inner());
        prune_revoked(&mut revoked, now);
    }
}

/// Drop every revoked record whose leaf has expired by `now` from
/// an already-locked revoked set.
fn prune_revoked(revoked: &mut Vec<RevokedServiceLeaf>, now: SystemTime) {
    revoked.retain(|leaf| leaf.not_after > now);
}

/// Drop every record whose leaf has expired by `now`, and holders
/// left with none, from an already-locked registry.
fn prune_expired(issued: &mut BTreeMap<RegistryKey, Vec<IssuedServiceLeaf>>, now: SystemTime) {
    issued.retain(|_, leaves| {
        leaves.retain(|leaf| leaf.not_after > now);
        !leaves.is_empty()
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ObjectMeta, PodSpec, ServiceSpec};
    use fleetr_pki::Trust;
    use std::collections::BTreeMap;

    const DAY: Duration = Duration::from_secs(24 * 3600);

    fn t0() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000)
    }

    fn service(name: &str, selector: &[(&str, &str)]) -> Service {
        Service {
            metadata: ObjectMeta {
                name: name.into(),
                ..Default::default()
            },
            spec: ServiceSpec {
                selector: selector
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    fn pod(
        name: &str,
        node_name: Option<&str>,
        create_revision: u64,
        labels: &[(&str, &str)],
    ) -> Pod {
        Pod {
            metadata: ObjectMeta {
                name: name.into(),
                create_revision,
                labels: labels
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect::<BTreeMap<_, _>>(),
                ..Default::default()
            },
            spec: PodSpec {
                node_name: node_name.map(str::to_string),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    fn web_service() -> Service {
        service("web", &[("app", "web")])
    }

    fn web_pod() -> Pod {
        pod("web-0", Some("agent-a"), 42, &[("app", "web")])
    }

    /// A CSR for a fresh key requesting `cn` (and it as the only
    /// SAN): whatever identity it asks for must be ignored.
    fn csr(cn: &str) -> Vec<u8> {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec![cn.to_string()]).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        params
            .serialize_request(&key)
            .unwrap()
            .der()
            .as_ref()
            .to_vec()
    }

    fn issuer() -> (ServiceCsrIssuer, Trust) {
        let ca = Ca::generate("fleetr-ca", t0(), DAY).unwrap();
        let trust = Trust::new(&[ca.cert().clone()]).unwrap();
        (ServiceCsrIssuer::new(ca), trust)
    }

    #[test]
    fn issued_leaf_verifies_as_authorized_service_identity_and_serial_is_recorded() {
        let (issuer, trust) = issuer();
        let svc = web_service();
        let endpoint = web_pod();
        let identity = ServiceIdentity::new("web").unwrap();
        let holder = PodIdentity::new("web-0", 42).unwrap();
        // The CSR asks for another Service's identity; the leaf must
        // name the authorized Service, not the requested one. The
        // endpoint is neither ready nor addressed yet: issuance is
        // by selector designation, before readiness (module docs).
        assert!(!endpoint.status.ready && endpoint.status.pod_ip.is_none());
        let leaf = issuer
            .issue(
                "agent-a",
                true,
                Some(&svc),
                Some(&endpoint),
                42,
                &csr("svc.evil"),
                t0(),
            )
            .unwrap();
        assert_eq!(leaf.identity, identity);
        assert_eq!(leaf.not_after, t0() + SERVICE_LEAF_VALIDITY);
        assert_eq!(
            fleetr_pki::service_identity_of(&leaf.cert).unwrap(),
            identity
        );
        assert_eq!(
            trust.verify_service_client(&leaf.cert, t0()).unwrap(),
            identity
        );
        trust
            .verify_service_server(&leaf.cert, &identity, t0())
            .unwrap();
        // Not the requested identity, and not a Pod or node/agent
        // leaf.
        let evil = ServiceIdentity::new("evil").unwrap();
        assert!(trust
            .verify_service_server(&leaf.cert, &evil, t0())
            .is_err());
        assert!(trust.verify_pod_client(&leaf.cert, t0()).is_err());
        assert!(trust.verify_client(&leaf.cert, t0()).is_err());
        // The recorded serial is the leaf's, under its holder, and
        // in the Service-wide revocation list.
        assert_eq!(
            issuer.issued_serials_for(&identity, &holder),
            vec![leaf.serial]
        );
        assert_eq!(issuer.issued_serials(&identity), vec![leaf.serial]);
        let records = issuer.issued_for(&identity, &holder);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].node, "agent-a");
        assert_eq!(records[0].not_after, leaf.not_after);
        // A second endpoint replica on another Node holds its own
        // leaf for the same Service; both serials stay revocable.
        let replica = pod("web-1", Some("agent-b"), 43, &[("app", "web")]);
        let replica_leaf = issuer
            .issue(
                "agent-b",
                true,
                Some(&svc),
                Some(&replica),
                43,
                &csr("svc.web"),
                t0(),
            )
            .unwrap();
        assert_ne!(replica_leaf.serial, leaf.serial);
        assert_eq!(
            issuer.issued_serials(&identity),
            vec![leaf.serial, replica_leaf.serial]
        );
    }

    #[test]
    fn unauthorized_callers_and_non_endpoints_are_denied_and_issue_nothing() {
        let (issuer, _trust) = issuer();
        let svc = web_service();
        let endpoint = web_pod();
        let identity = ServiceIdentity::new("web").unwrap();
        let request = csr("svc.web");
        let attempt = |requester: &str,
                       is_agent: bool,
                       service: Option<&Service>,
                       pod: Option<&Pod>,
                       claimed: u64| {
            issuer.issue(requester, is_agent, service, pod, claimed, &request, t0())
        };
        // Bound to another Node.
        let err = attempt("agent-b", true, Some(&svc), Some(&endpoint), 42).unwrap_err();
        assert!(
            matches!(&err, ServiceCsrError::WrongNode { bound: Some(node) } if node == "agent-a"),
            "{err:?}"
        );
        // Unbound: no agent runs it yet.
        let unbound = pod("web-0", None, 42, &[("app", "web")]);
        let err = attempt("agent-a", true, Some(&svc), Some(&unbound), 42).unwrap_err();
        assert!(
            matches!(err, ServiceCsrError::WrongNode { bound: None }),
            "{err:?}"
        );
        // Stale incarnation claim.
        let err = attempt("agent-a", true, Some(&svc), Some(&endpoint), 41).unwrap_err();
        assert!(
            matches!(
                err,
                ServiceCsrError::StaleIncarnation {
                    claimed: 41,
                    current: 42
                }
            ),
            "{err:?}"
        );
        // Not designated an endpoint: wrong label value, a missing
        // selector label, and a Pod of another Service's selector.
        for labels in [&[("app", "db")][..], &[("tier", "frontend")][..], &[][..]] {
            let other = pod("web-0", Some("agent-a"), 42, labels);
            let err = attempt("agent-a", true, Some(&svc), Some(&other), 42).unwrap_err();
            assert!(
                matches!(err, ServiceCsrError::NotEndpoint),
                "{labels:?}: {err:?}"
            );
            assert_eq!(err.denial_reason(), Some("pod is not a service endpoint"));
        }
        // An empty selector designates nothing, even a Pod carrying
        // every label the real Service selects on.
        let empty = service("web", &[]);
        let err = attempt("agent-a", true, Some(&empty), Some(&endpoint), 42).unwrap_err();
        assert!(matches!(err, ServiceCsrError::NotEndpoint), "{err:?}");
        // Non-agent identities, even naming the bound Node, and an
        // empty identity claiming to be an agent.
        for (requester, is_agent) in [("admin", false), ("node-1", false), ("", true)] {
            let err = attempt(requester, is_agent, Some(&svc), Some(&endpoint), 42).unwrap_err();
            assert!(
                matches!(err, ServiceCsrError::NotAgent),
                "{requester}: {err:?}"
            );
            assert!(err.is_denial());
        }
        // Missing Service and missing Pod.
        let err = attempt("agent-a", true, None, Some(&endpoint), 42).unwrap_err();
        assert!(matches!(err, ServiceCsrError::ServiceNotFound), "{err:?}");
        assert_eq!(err.denial_reason(), None);
        let err = attempt("agent-a", true, Some(&svc), None, 42).unwrap_err();
        assert!(matches!(err, ServiceCsrError::PodNotFound), "{err:?}");
        assert_eq!(err.denial_reason(), None);
        // Nothing was issued or recorded by any denial.
        assert!(issuer.issued_serials(&identity).is_empty());
    }

    #[test]
    fn bad_csr_is_refused_and_records_nothing() {
        let (issuer, _trust) = issuer();
        let svc = web_service();
        let endpoint = web_pod();
        let identity = ServiceIdentity::new("web").unwrap();
        for bad in [Vec::new(), b"not a csr".to_vec()] {
            let err = issuer
                .issue("agent-a", true, Some(&svc), Some(&endpoint), 42, &bad, t0())
                .unwrap_err();
            assert!(matches!(err, ServiceCsrError::BadCsr(_)), "{err:?}");
            assert!(!err.is_denial());
        }
        assert!(issuer.issued_serials(&identity).is_empty());
    }

    #[test]
    fn unexpired_leaf_cap_is_per_holder_and_resumes_after_expiry() {
        let (issuer, _trust) = issuer();
        let svc = web_service();
        let endpoint = web_pod();
        let identity = ServiceIdentity::new("web").unwrap();
        let holder = PodIdentity::new("web-0", 42).unwrap();
        let request = csr("svc.web");
        // Issuing up to the cap succeeds; every leaf is recorded.
        let mut serials = Vec::new();
        for _ in 0..MAX_UNEXPIRED_LEAVES_PER_SERVICE_ENDPOINT {
            let leaf = issuer
                .issue(
                    "agent-a",
                    true,
                    Some(&svc),
                    Some(&endpoint),
                    42,
                    &request,
                    t0(),
                )
                .unwrap();
            serials.push(leaf.serial);
        }
        assert_eq!(issuer.issued_serials_for(&identity, &holder), serials);
        // The next request for the same holder is refused with the
        // cap error, is not a denial, and mints/records nothing.
        let err = issuer
            .issue(
                "agent-a",
                true,
                Some(&svc),
                Some(&endpoint),
                42,
                &request,
                t0(),
            )
            .unwrap_err();
        assert!(
            matches!(
                err,
                ServiceCsrError::TooManyLeaves {
                    limit: MAX_UNEXPIRED_LEAVES_PER_SERVICE_ENDPOINT
                }
            ),
            "{err:?}"
        );
        assert!(!err.is_denial());
        assert_eq!(err.denial_reason(), None);
        assert_eq!(issuer.issued_serials_for(&identity, &holder), serials);
        // A wrong-Node request at the cap still gets its denial, not
        // the cap error: authorization runs first.
        let err = issuer
            .issue(
                "agent-b",
                true,
                Some(&svc),
                Some(&endpoint),
                42,
                &request,
                t0(),
            )
            .unwrap_err();
        assert!(
            matches!(&err, ServiceCsrError::WrongNode { bound: Some(node) } if node == "agent-a"),
            "{err:?}"
        );
        // A non-endpoint request at the cap likewise gets its
        // denial: the same incarnation, but no longer carrying the
        // selector label, is refused as not an endpoint rather than
        // for the cap.
        let relabeled = pod("web-0", Some("agent-a"), 42, &[("app", "db")]);
        let err = issuer
            .issue(
                "agent-a",
                true,
                Some(&svc),
                Some(&relabeled),
                42,
                &request,
                t0(),
            )
            .unwrap_err();
        assert!(matches!(err, ServiceCsrError::NotEndpoint), "{err:?}");
        // The cap is checked before signing: a malformed CSR at the
        // cap gets the cap error, not BadCsr. If the check moved
        // after signing, signing this CSR would fail first and this
        // assertion would see BadCsr instead.
        let err = issuer
            .issue(
                "agent-a",
                true,
                Some(&svc),
                Some(&endpoint),
                42,
                b"not a csr",
                t0(),
            )
            .unwrap_err();
        assert!(
            matches!(
                err,
                ServiceCsrError::TooManyLeaves {
                    limit: MAX_UNEXPIRED_LEAVES_PER_SERVICE_ENDPOINT
                }
            ),
            "{err:?}"
        );
        assert_eq!(issuer.issued_serials_for(&identity, &holder), serials);
        // Another endpoint replica of the same Service is under its
        // own cap and can still issue: the cap is per holder, so
        // replica count alone never refuses a legitimate endpoint.
        let replica = pod("web-1", Some("agent-b"), 43, &[("app", "web")]);
        issuer
            .issue(
                "agent-b",
                true,
                Some(&svc),
                Some(&replica),
                43,
                &request,
                t0(),
            )
            .unwrap();
        // Once the held leaves expire, pruning frees the cap and
        // issuance succeeds again, recording only the new leaf.
        let later = t0() + SERVICE_LEAF_VALIDITY;
        let leaf = issuer
            .issue(
                "agent-a",
                true,
                Some(&svc),
                Some(&endpoint),
                42,
                &request,
                later,
            )
            .unwrap();
        assert_eq!(
            issuer.issued_serials_for(&identity, &holder),
            vec![leaf.serial]
        );
    }

    #[test]
    fn parallel_issuance_never_exceeds_the_unexpired_leaf_cap() {
        use std::sync::{Arc, Barrier};
        let (issuer, _trust) = issuer();
        let issuer = Arc::new(issuer);
        let svc = web_service();
        let endpoint = web_pod();
        let identity = ServiceIdentity::new("web").unwrap();
        let holder = PodIdentity::new("web-0", 42).unwrap();
        let request = csr("svc.web");
        // Release many parallel requests for one holder at once: the
        // cap check and the recording must be atomic with respect to
        // other issuances, or parallel spam mints past the cap even
        // though sequential spam cannot.
        const THREADS: usize = 64;
        let barrier = Arc::new(Barrier::new(THREADS));
        let handles: Vec<_> = (0..THREADS)
            .map(|_| {
                let issuer = Arc::clone(&issuer);
                let barrier = Arc::clone(&barrier);
                let svc = svc.clone();
                let endpoint = endpoint.clone();
                let request = request.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    issuer.issue(
                        "agent-a",
                        true,
                        Some(&svc),
                        Some(&endpoint),
                        42,
                        &request,
                        t0(),
                    )
                })
            })
            .collect();
        let mut serials = Vec::new();
        let mut refused = 0;
        for handle in handles {
            match handle.join().unwrap() {
                Ok(leaf) => serials.push(leaf.serial),
                Err(ServiceCsrError::TooManyLeaves { limit }) => {
                    assert_eq!(limit, MAX_UNEXPIRED_LEAVES_PER_SERVICE_ENDPOINT);
                    refused += 1;
                }
                Err(err) => panic!("unexpected error: {err:?}"),
            }
        }
        assert_eq!(serials.len(), MAX_UNEXPIRED_LEAVES_PER_SERVICE_ENDPOINT);
        assert_eq!(refused, THREADS - MAX_UNEXPIRED_LEAVES_PER_SERVICE_ENDPOINT);
        // Every minted leaf is recorded exactly once, and nothing
        // past the cap was recorded.
        let mut recorded = issuer.issued_serials_for(&identity, &holder);
        assert_eq!(recorded.len(), MAX_UNEXPIRED_LEAVES_PER_SERVICE_ENDPOINT);
        serials.sort_unstable();
        recorded.sort_unstable();
        assert_eq!(recorded, serials);
    }

    fn record(
        service: &ServiceIdentity,
        pod: &PodIdentity,
        serial: u128,
        not_after: SystemTime,
    ) -> IssuedServiceLeafSnapshot {
        IssuedServiceLeafSnapshot {
            service: service.clone(),
            pod: pod.clone(),
            leaf: IssuedServiceLeaf {
                serial,
                node: "agent-a".into(),
                not_after,
            },
        }
    }

    #[test]
    fn snapshot_restore_preserves_revocation_lookup_and_the_cap() {
        let (original, _trust) = issuer();
        let svc = web_service();
        let endpoint = web_pod();
        let identity = ServiceIdentity::new("web").unwrap();
        let holder = PodIdentity::new("web-0", 42).unwrap();
        let replica = pod("web-1", Some("agent-b"), 43, &[("app", "web")]);
        let replica_holder = PodIdentity::new("web-1", 43).unwrap();
        let request = csr("svc.web");
        // Fill one holder to the cap and record one leaf for another
        // replica, then snapshot as a shell persisting it would.
        let mut serials = Vec::new();
        for _ in 0..MAX_UNEXPIRED_LEAVES_PER_SERVICE_ENDPOINT {
            serials.push(
                original
                    .issue(
                        "agent-a",
                        true,
                        Some(&svc),
                        Some(&endpoint),
                        42,
                        &request,
                        t0(),
                    )
                    .unwrap()
                    .serial,
            );
        }
        let replica_leaf = original
            .issue(
                "agent-b",
                true,
                Some(&svc),
                Some(&replica),
                43,
                &request,
                t0(),
            )
            .unwrap();
        let snapshot = original.snapshot(t0());
        assert_eq!(
            snapshot.len(),
            MAX_UNEXPIRED_LEAVES_PER_SERVICE_ENDPOINT + 1
        );

        // Restore into a fresh issuer (a restart): revocation lookup
        // returns the same serials per holder and per Service,
        // records intact.
        let (restored, _trust) = issuer();
        restored.restore(snapshot, t0()).unwrap();
        assert_eq!(restored.issued_serials_for(&identity, &holder), serials);
        assert_eq!(
            restored.issued_serials_for(&identity, &replica_holder),
            vec![replica_leaf.serial]
        );
        assert_eq!(
            restored.issued_for(&identity, &holder),
            original.issued_for(&identity, &holder)
        );
        let mut all = serials.clone();
        all.push(replica_leaf.serial);
        assert_eq!(restored.issued_serials(&identity), all);
        // The cap still refuses a ninth unexpired leaf for the
        // restored holder, and records nothing.
        let err = restored
            .issue(
                "agent-a",
                true,
                Some(&svc),
                Some(&endpoint),
                42,
                &request,
                t0(),
            )
            .unwrap_err();
        assert!(
            matches!(
                err,
                ServiceCsrError::TooManyLeaves {
                    limit: MAX_UNEXPIRED_LEAVES_PER_SERVICE_ENDPOINT
                }
            ),
            "{err:?}"
        );
        assert_eq!(restored.issued_serials_for(&identity, &holder), serials);
        // The other replica is under its own cap and can issue.
        restored
            .issue(
                "agent-b",
                true,
                Some(&svc),
                Some(&replica),
                43,
                &request,
                t0(),
            )
            .unwrap();
        assert_eq!(
            restored
                .issued_serials_for(&identity, &replica_holder)
                .len(),
            2
        );
    }

    #[test]
    fn restore_prunes_expired_records_and_snapshot_omits_them() {
        let identity = ServiceIdentity::new("web").unwrap();
        let holder = PodIdentity::new("web-0", 42).unwrap();
        let (issuer, _trust) = issuer();
        // One expired record (expired exactly at `now` counts) and
        // one live: only the live one is restored, and a duplicate
        // serial shared with the expired record does not refuse the
        // restore because pruning happens first.
        issuer
            .restore(
                vec![
                    record(&identity, &holder, 1, t0()),
                    record(&identity, &holder, 1, t0() + SERVICE_LEAF_VALIDITY),
                    record(&identity, &holder, 2, t0() - Duration::from_secs(1)),
                ],
                t0(),
            )
            .unwrap();
        assert_eq!(issuer.issued_serials(&identity), vec![1]);
        // A snapshot taken after the live record expires is empty,
        // and the registry itself was pruned.
        assert!(issuer.snapshot(t0() + SERVICE_LEAF_VALIDITY).is_empty());
        assert!(issuer.issued_serials(&identity).is_empty());
    }

    #[test]
    fn restore_rejects_duplicate_serials_and_over_cap_with_no_partial_state() {
        let identity = ServiceIdentity::new("web").unwrap();
        let holder = PodIdentity::new("web-0", 42).unwrap();
        let other = PodIdentity::new("db-0", 7).unwrap();
        let live = t0() + SERVICE_LEAF_VALIDITY;
        let (issuer, _trust) = issuer();
        issuer
            .restore(vec![record(&identity, &other, 100, live)], t0())
            .unwrap();

        // Duplicate within the snapshot, across holders: the valid
        // records around it must not be installed either.
        let err = issuer
            .restore(
                vec![
                    record(&identity, &holder, 1, live),
                    record(&identity, &other, 1, live),
                    record(&identity, &holder, 2, live),
                ],
                t0(),
            )
            .unwrap_err();
        assert_eq!(
            err,
            ServiceRegistryRestoreError::DuplicateSerial { serial: 1 },
            "{err}"
        );
        assert!(issuer.issued_serials_for(&identity, &holder).is_empty());
        assert_eq!(issuer.issued_serials_for(&identity, &other), vec![100]);

        // Duplicate against a record already held (restoring the
        // same snapshot twice) is likewise refused whole.
        let err = issuer
            .restore(vec![record(&identity, &holder, 100, live)], t0())
            .unwrap_err();
        assert_eq!(
            err,
            ServiceRegistryRestoreError::DuplicateSerial { serial: 100 }
        );
        assert!(issuer.issued_serials_for(&identity, &holder).is_empty());

        // Over the per-holder cap: refused whole, nothing installed
        // for that holder.
        let over_cap: Vec<_> = (0..=MAX_UNEXPIRED_LEAVES_PER_SERVICE_ENDPOINT as u128)
            .map(|serial| record(&identity, &holder, serial, live))
            .collect();
        let err = issuer.restore(over_cap, t0()).unwrap_err();
        assert_eq!(
            err,
            ServiceRegistryRestoreError::TooManyLeaves {
                service: identity.clone(),
                pod: holder.clone(),
                limit: MAX_UNEXPIRED_LEAVES_PER_SERVICE_ENDPOINT,
            }
        );
        assert!(issuer.issued_serials_for(&identity, &holder).is_empty());
        assert_eq!(issuer.issued_serials_for(&identity, &other), vec![100]);

        // The cap also counts records already held: `other` holds
        // one live leaf, so restoring a further cap's worth for it
        // would exceed the cap even though the snapshot alone is
        // exactly at it. Refused whole; the held record stays.
        let at_cap: Vec<_> = (0..MAX_UNEXPIRED_LEAVES_PER_SERVICE_ENDPOINT as u128)
            .map(|serial| record(&identity, &other, 200 + serial, live))
            .collect();
        let err = issuer.restore(at_cap, t0()).unwrap_err();
        assert_eq!(
            err,
            ServiceRegistryRestoreError::TooManyLeaves {
                service: identity.clone(),
                pod: other.clone(),
                limit: MAX_UNEXPIRED_LEAVES_PER_SERVICE_ENDPOINT,
            }
        );
        assert_eq!(issuer.issued_serials_for(&identity, &other), vec![100]);
    }

    #[test]
    fn revoke_for_pair_leaves_other_endpoints_and_reissue_is_not_revoked() {
        let (issuer, _trust) = issuer();
        let svc = web_service();
        let endpoint = web_pod();
        let identity = ServiceIdentity::new("web").unwrap();
        let holder = PodIdentity::new("web-0", 42).unwrap();
        let replica = pod("web-1", Some("agent-b"), 43, &[("app", "web")]);
        let replica_holder = PodIdentity::new("web-1", 43).unwrap();
        let request = csr("svc.web");
        let first = issuer
            .issue(
                "agent-a",
                true,
                Some(&svc),
                Some(&endpoint),
                42,
                &request,
                t0(),
            )
            .unwrap();
        let second = issuer
            .issue(
                "agent-a",
                true,
                Some(&svc),
                Some(&endpoint),
                42,
                &request,
                t0() + Duration::from_secs(60),
            )
            .unwrap();
        let replica_leaf = issuer
            .issue(
                "agent-b",
                true,
                Some(&svc),
                Some(&replica),
                43,
                &request,
                t0(),
            )
            .unwrap();

        // Pair revoke returns exactly that holder's live serials in
        // issuance order and records them: a revoke that only
        // deleted the issued records would leave
        // is_revoked/revoked_serials empty here. The other endpoint
        // of the same Service stays live.
        let now = t0() + Duration::from_secs(120);
        assert_eq!(
            issuer.revoke_for(&identity, &holder, now),
            vec![first.serial, second.serial]
        );
        assert!(issuer.issued_serials_for(&identity, &holder).is_empty());
        assert_eq!(
            issuer.issued_serials_for(&identity, &replica_holder),
            vec![replica_leaf.serial]
        );
        assert_eq!(issuer.issued_serials(&identity), vec![replica_leaf.serial]);
        assert!(issuer.is_revoked(first.serial, now));
        assert!(issuer.is_revoked(second.serial, now));
        assert!(!issuer.is_revoked(replica_leaf.serial, now));
        let records = issuer.revoked(now);
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].service, identity);
        assert_eq!(records[0].pod, holder);
        assert_eq!(records[0].not_after, first.not_after);

        // Double pair revoke and revoking an unknown pair are empty
        // no-ops, and the revoked set does not grow.
        assert!(issuer.revoke_for(&identity, &holder, now).is_empty());
        let unknown = PodIdentity::new("nope-0", 1).unwrap();
        assert!(issuer.revoke_for(&identity, &unknown, now).is_empty());
        assert_eq!(issuer.revoked_serials(now).len(), 2);

        // Re-issuing for the same pair mints a fresh leaf that is
        // not revoked, while the old serials stay revoked.
        let fresh = issuer
            .issue(
                "agent-a",
                true,
                Some(&svc),
                Some(&endpoint),
                42,
                &request,
                now,
            )
            .unwrap();
        assert!(!issuer.is_revoked(fresh.serial, now));
        assert!(issuer.is_revoked(first.serial, now));

        // Revoking the whole Service then takes every remaining
        // endpoint's leaves, in (endpoint, issuance) order.
        assert_eq!(
            issuer.revoke(&identity, now),
            vec![fresh.serial, replica_leaf.serial]
        );
        assert!(issuer.issued_serials(&identity).is_empty());
        assert!(issuer.is_revoked(fresh.serial, now));
        assert!(issuer.is_revoked(replica_leaf.serial, now));
        assert_eq!(issuer.revoked_serials(now).len(), 4);
        // Double Service revoke and an unknown Service are empty.
        assert!(issuer.revoke(&identity, now).is_empty());
        let unknown_service = ServiceIdentity::new("nope").unwrap();
        assert!(issuer.revoke(&unknown_service, now).is_empty());
        assert_eq!(issuer.revoked_serials(now).len(), 4);
    }

    #[test]
    fn revoke_prunes_expired_records_and_revoked_set_expires() {
        let (issuer, _trust) = issuer();
        let svc = web_service();
        let endpoint = web_pod();
        let identity = ServiceIdentity::new("web").unwrap();
        let request = csr("svc.web");
        let early = issuer
            .issue(
                "agent-a",
                true,
                Some(&svc),
                Some(&endpoint),
                42,
                &request,
                t0(),
            )
            .unwrap();
        let late = issuer
            .issue(
                "agent-a",
                true,
                Some(&svc),
                Some(&endpoint),
                42,
                &request,
                t0() + Duration::from_secs(1800),
            )
            .unwrap();
        // At the early leaf's expiry only the late leaf is live:
        // revoke returns it alone and the expired serial is neither
        // returned nor recorded as revoked.
        let at_expiry = t0() + SERVICE_LEAF_VALIDITY;
        assert_eq!(issuer.revoke(&identity, at_expiry), vec![late.serial]);
        assert!(!issuer.is_revoked(early.serial, at_expiry));
        assert!(issuer.is_revoked(late.serial, at_expiry));
        // Once the revoked leaf itself expires, the record is pruned
        // on access: the set cannot grow without bound.
        let after = late.not_after;
        assert!(issuer.revoked_serials(after).is_empty());
        assert!(!issuer.is_revoked(late.serial, after));
        assert!(issuer.revoked(after).is_empty());
    }
}
