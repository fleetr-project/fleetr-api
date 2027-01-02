//! Pod leaf issuance core (fleetr-api#153): authorize a Pod CSR from an
//! agent identity and sign it with the built-in CA.
//!
//! This is child 3 of the Pod mTLS design (`docs/pod-mtls.md` in
//! fleetr-pki): the agent generates the Pod's key pair on the Node the
//! Pod is bound to and sends a CSR; this core checks the Pod exists, is
//! bound to the requesting Node, and is still the incarnation the agent
//! claims (`metadata.create_revision`), then signs via
//! [`Ca::sign_pod_csr`], which ignores whatever identity the CSR
//! requested and stamps the authorized [`PodIdentity`]. The issued
//! serial is recorded per Pod incarnation so revocation can find it.
//! The HTTP route is `POST /v1/Pod/{name}/csr` (see [`crate::http`]);
//! RBAC (`pod-csr` verb, [`crate::policy`]) decides who may ask, and
//! this core re-checks the binding and incarnation at signing time, so
//! neither layer alone can mint a leaf for another Node's Pod.
//!
//! shortcut: the issued-serial registry lives on the issuing member
//! only. It can be snapshotted and restored as plain data
//! ([`PodCsrIssuer::snapshot`] / [`PodCsrIssuer::restore`]), so a
//! shell that persists the snapshot can carry it across a restart,
//! but it is not replicated between members and revocation
//! distribution to agents/Pods is a later child; the one-hour leaf
//! validity ([`POD_LEAF_VALIDITY`]) bounds what a lost registry can
//! leave unrevoked. The revoked set ([`PodCsrIssuer::revoke`]) is
//! not yet in the snapshot either, so a restart loses it and the
//! one-hour validity remains the bound until the persistence
//! follow-up. The integration host installs an issuer when it has
//! CA credentials (fleetr#306), so Pod leaves are issued for real
//! traffic in that configuration.

use crate::types::Pod;
use fleetr_pki::{Ca, PodIdentity, PodLeafCert};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

/// Pod leaf validity: one hour, clamped to the CA's remaining validity
/// by [`Ca::sign_pod_csr`] (`docs/pod-mtls.md`, "Lifetime and
/// renewal"). The agent renews at two thirds of the leaf's life; short
/// validity is the bound that makes revocation best-effort acceptable.
pub const POD_LEAF_VALIDITY: Duration = Duration::from_secs(3600);

/// Most unexpired leaves one Pod incarnation may hold at once. A
/// normally renewing agent holds two or three unexpired records (the
/// current leaf, its renewal at two thirds of the life, and briefly
/// the previous one), so 8 is a small multiple of that overlap: ample
/// headroom for retries and clock skew, while a buggy agent spamming
/// CSRs for its own Pod cannot grow its registry entry without bound.
/// Issuance resumes once old leaves expire and are pruned.
pub const MAX_UNEXPIRED_LEAVES_PER_INCARNATION: usize = 8;

/// One leaf this issuer minted, recorded so revocation can find the
/// serials issued for a Pod incarnation (on Pod deletion, or for the
/// old Node's leaf on reschedule).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedPodLeaf {
    /// The leaf's serial; the name used to revoke it.
    pub serial: u128,
    /// The agent identity (Node name) the leaf was issued to.
    pub node: String,
    /// When the leaf expires; records are pruned once past this.
    pub not_after: SystemTime,
}

/// One revoked Pod leaf: the serial, the Pod incarnation it was
/// issued for, and when it expires. Records are pruned once expired,
/// like issued records, so the revoked set is bounded by leaf
/// validity and cannot grow without bound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokedPodLeaf {
    /// The revoked leaf's serial.
    pub serial: u128,
    /// The Pod incarnation the leaf was issued for.
    pub identity: PodIdentity,
    /// When the leaf expires; the record is pruned once past this.
    pub not_after: SystemTime,
}

/// One registry record as plain data: the Pod incarnation key plus
/// the issued leaf, for a shell to persist and later hand back to
/// [`PodCsrIssuer::restore`]. No encoding is defined here; the shell
/// owns the on-disk format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedLeafSnapshot {
    /// The Pod incarnation the leaf was issued for.
    pub identity: PodIdentity,
    /// The issued-leaf record itself.
    pub leaf: IssuedPodLeaf,
}

/// Why restoring an issued-serial snapshot was refused. A refused
/// restore changes nothing: validation completes before any record
/// is installed, so there is no partial restore.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryRestoreError {
    /// The same serial appears twice, counting records the issuer
    /// already holds: a serial names one leaf, so a duplicate means
    /// the snapshot is corrupt or was already restored.
    DuplicateSerial { serial: u128 },
    /// One incarnation would hold more than
    /// [`MAX_UNEXPIRED_LEAVES_PER_INCARNATION`] unexpired leaves,
    /// counting records the issuer already holds.
    TooManyLeaves { identity: PodIdentity, limit: usize },
}

impl fmt::Display for RegistryRestoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RegistryRestoreError::DuplicateSerial { serial } => {
                write!(f, "duplicate issued-leaf serial {serial} in snapshot")
            }
            RegistryRestoreError::TooManyLeaves { identity, limit } => write!(
                f,
                "snapshot would give Pod incarnation {identity} more than \
                 the maximum of {limit} unexpired leaves"
            ),
        }
    }
}

impl std::error::Error for RegistryRestoreError {}

/// Why a Pod CSR was not signed. The denial variants are refused
/// before any signing and issue nothing; the HTTP layer maps them to
/// 403 (404 for [`PodCsrError::PodNotFound`]), [`PodCsrError::BadCsr`]
/// to 400, [`PodCsrError::TooManyLeaves`] to 429, and
/// [`PodCsrError::Signing`] to 503.
#[derive(Debug)]
pub enum PodCsrError {
    /// The requester is not an agent identity. Only the agent of the
    /// Node a Pod is bound to may hold its leaf: not `admin`, not a
    /// Node-role (server member) identity, whatever RBAC granted.
    NotAgent,
    /// No such Pod in the store the issuer checked against.
    PodNotFound,
    /// The Pod is bound to another Node (`Some`), or not bound yet
    /// (`None`); either way the requester does not run it.
    WrongNode { bound: Option<String> },
    /// The claimed create revision is not the stored Pod's: the Pod
    /// was deleted and re-created (or the claim is otherwise stale),
    /// so a leaf would name an incarnation that no longer exists.
    StaleIncarnation { claimed: u64, current: u64 },
    /// The CSR itself is unacceptable: malformed, a bad
    /// proof-of-possession signature, or an unsupported key algorithm
    /// (see [`Ca::sign_pod_csr`]).
    BadCsr(fleetr_pki::Error),
    /// The incarnation already holds
    /// [`MAX_UNEXPIRED_LEAVES_PER_INCARNATION`] unexpired leaves.
    /// The requester is authorized, just too frequent, so this is not
    /// a denial (no denial-audit reason); retrying after old leaves
    /// expire can succeed.
    TooManyLeaves { limit: usize },
    /// Signing failed for a reason that is not the requester's fault,
    /// e.g. the CA has expired.
    Signing(fleetr_pki::Error),
}

impl PodCsrError {
    /// True for the authorization denials (not-agent, missing Pod,
    /// wrong Node, stale incarnation), as opposed to a bad CSR or a
    /// signing failure.
    pub fn is_denial(&self) -> bool {
        matches!(
            self,
            PodCsrError::NotAgent
                | PodCsrError::PodNotFound
                | PodCsrError::WrongNode { .. }
                | PodCsrError::StaleIncarnation { .. }
        )
    }

    /// The stable denial-audit reason text for a denial, `None` for a
    /// bad CSR or signing failure.
    pub fn denial_reason(&self) -> Option<&'static str> {
        match self {
            PodCsrError::NotAgent => Some("non-agent identity"),
            PodCsrError::PodNotFound => Some("pod not found"),
            PodCsrError::WrongNode { .. } => Some("pod bound to another node"),
            PodCsrError::StaleIncarnation { .. } => Some("stale pod incarnation"),
            PodCsrError::BadCsr(_)
            | PodCsrError::TooManyLeaves { .. }
            | PodCsrError::Signing(_) => None,
        }
    }
}

impl fmt::Display for PodCsrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PodCsrError::NotAgent => {
                write!(f, "only an agent identity may request a Pod leaf")
            }
            PodCsrError::PodNotFound => write!(f, "no such Pod"),
            PodCsrError::WrongNode { bound: Some(node) } => {
                write!(f, "Pod is bound to Node {node:?}, not the requesting agent")
            }
            PodCsrError::WrongNode { bound: None } => {
                write!(f, "Pod is not bound to a Node yet")
            }
            PodCsrError::StaleIncarnation { claimed, current } => write!(
                f,
                "claimed create revision {claimed} is not the Pod's current \
                 incarnation (create revision {current})"
            ),
            PodCsrError::TooManyLeaves { limit } => write!(
                f,
                "Pod incarnation already holds the maximum of {limit} unexpired leaves; \
                 retry after old leaves expire"
            ),
            PodCsrError::BadCsr(e) => write!(f, "bad certificate signing request: {e}"),
            PodCsrError::Signing(e) => write!(f, "signing the Pod leaf failed: {e}"),
        }
    }
}

impl std::error::Error for PodCsrError {}

/// The Pod CSR issuer one API member holds: the CA plus the registry
/// of serials it has issued, per Pod incarnation. Sans-IO apart from
/// the CA signing itself: the caller supplies the stored Pod, the
/// requester's identity and role, and the clock.
pub struct PodCsrIssuer {
    ca: Ca,
    issued: Mutex<BTreeMap<PodIdentity, Vec<IssuedPodLeaf>>>,
    revoked: Mutex<Vec<RevokedPodLeaf>>,
}

impl PodCsrIssuer {
    pub fn new(ca: Ca) -> PodCsrIssuer {
        PodCsrIssuer {
            ca,
            issued: Mutex::new(BTreeMap::new()),
            revoked: Mutex::new(Vec::new()),
        }
    }

    /// Authorize and sign one Pod CSR (DER-encoded PKCS#10).
    ///
    /// `requester` is the authenticated certificate identity and
    /// `is_agent` whether it acts with the agent role; `pod` is the
    /// stored Pod the CSR names (`None` when it does not exist) and
    /// `claimed_create_revision` the incarnation the agent claims to
    /// run. Every denial is decided before signing and records
    /// nothing: a non-agent identity, a missing Pod, a Pod bound to
    /// another Node (or unbound), and a stale incarnation claim are
    /// all refused. On success the leaf names exactly
    /// `pod.<name>.r<create_revision>` whatever the CSR requested, is
    /// valid for [`POD_LEAF_VALIDITY`] from `now` (clamped to the
    /// CA), and its serial is recorded under that incarnation before
    /// the leaf is returned.
    ///
    /// Expired registry records are pruned on every call, so the
    /// registry holds only leaves that could still be presented. At
    /// most [`MAX_UNEXPIRED_LEAVES_PER_INCARNATION`] unexpired leaves
    /// are held per incarnation: the cap is checked after pruning and
    /// after the authorization denials (so a wrong-Node request still
    /// gets its denial, not the cap error) and before signing, and a
    /// refused request records nothing. The registry lock is held
    /// across the cap check, signing, and recording, so parallel
    /// requests for one incarnation cannot all observe room under
    /// the cap before any of them records and mint past it; signing
    /// is a local operation, so serializing issuance on the lock
    /// costs no I/O wait.
    pub fn issue(
        &self,
        requester: &str,
        is_agent: bool,
        pod: Option<&Pod>,
        claimed_create_revision: u64,
        csr_der: &[u8],
        now: SystemTime,
    ) -> Result<PodLeafCert, PodCsrError> {
        self.prune(now);
        if !is_agent || requester.is_empty() {
            return Err(PodCsrError::NotAgent);
        }
        let Some(pod) = pod else {
            return Err(PodCsrError::PodNotFound);
        };
        if pod.spec.node_name.as_deref() != Some(requester) {
            return Err(PodCsrError::WrongNode {
                bound: pod.spec.node_name.clone(),
            });
        }
        let current = pod.metadata.create_revision;
        if claimed_create_revision != current {
            return Err(PodCsrError::StaleIncarnation {
                claimed: claimed_create_revision,
                current,
            });
        }
        let identity =
            PodIdentity::new(pod.metadata.name.clone(), current).map_err(PodCsrError::Signing)?;
        // Hold the registry lock across the cap check, signing, and
        // recording: check-and-record must be atomic with respect to
        // other issuances, or parallel requests can all pass the cap
        // check before any of them records. Prune again under the
        // lock so the count is exact for this call's `now` even if a
        // concurrent call pruned against an earlier clock.
        let mut issued = self.issued.lock().unwrap_or_else(|e| e.into_inner());
        prune_expired(&mut issued, now);
        let held = issued.get(&identity).map_or(0, Vec::len);
        if held >= MAX_UNEXPIRED_LEAVES_PER_INCARNATION {
            return Err(PodCsrError::TooManyLeaves {
                limit: MAX_UNEXPIRED_LEAVES_PER_INCARNATION,
            });
        }
        let leaf = self
            .ca
            .sign_pod_csr(csr_der, &identity, now, POD_LEAF_VALIDITY)
            .map_err(|e| match e {
                fleetr_pki::Error::BadCsr
                | fleetr_pki::Error::BadCsrSignature
                | fleetr_pki::Error::UnsupportedCsrKey => PodCsrError::BadCsr(e),
                e => PodCsrError::Signing(e),
            })?;
        issued.entry(identity).or_default().push(IssuedPodLeaf {
            serial: leaf.serial,
            node: requester.to_string(),
            not_after: leaf.not_after,
        });
        Ok(leaf)
    }

    /// The serials recorded for one Pod incarnation, in issuance
    /// order: what revocation revokes when that incarnation is
    /// deleted or rescheduled. Expired records are pruned on
    /// [`PodCsrIssuer::issue`], not here, so this may still list a
    /// just-expired leaf until the next issuance.
    pub fn issued_serials(&self, identity: &PodIdentity) -> Vec<u128> {
        self.issued(identity)
            .into_iter()
            .map(|leaf| leaf.serial)
            .collect()
    }

    /// The full records for one Pod incarnation, in issuance order.
    pub fn issued(&self, identity: &PodIdentity) -> Vec<IssuedPodLeaf> {
        self.issued
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(identity)
            .cloned()
            .unwrap_or_default()
    }

    /// Revoke every unexpired leaf issued for one Pod incarnation:
    /// move its issued records into the revoked set and return the
    /// revoked serials in issuance order. Expired records are pruned
    /// first and are not returned (an expired leaf needs no
    /// revocation). Revoking an unknown or already-revoked
    /// incarnation is a no-op returning empty, never an error. A
    /// revoked serial stays revoked even if the same identity is
    /// issued a fresh leaf afterwards (the reschedule/recreate
    /// path); the fresh leaf's serial is not revoked.
    pub fn revoke(&self, identity: &PodIdentity, now: SystemTime) -> Vec<u128> {
        let leaves = {
            let mut issued = self.issued.lock().unwrap_or_else(|e| e.into_inner());
            prune_expired(&mut issued, now);
            issued.remove(identity).unwrap_or_default()
        };
        let serials: Vec<u128> = leaves.iter().map(|leaf| leaf.serial).collect();
        let mut revoked = self.revoked.lock().unwrap_or_else(|e| e.into_inner());
        prune_revoked(&mut revoked, now);
        revoked.extend(leaves.into_iter().map(|leaf| RevokedPodLeaf {
            serial: leaf.serial,
            identity: identity.clone(),
            not_after: leaf.not_after,
        }));
        serials
    }

    /// Every unexpired revoked record, in revocation order (issuance
    /// order within one revoke): what revocation distribution
    /// distributes. Expired records are pruned on access.
    pub fn revoked(&self, now: SystemTime) -> Vec<RevokedPodLeaf> {
        let mut revoked = self.revoked.lock().unwrap_or_else(|e| e.into_inner());
        prune_revoked(&mut revoked, now);
        revoked.clone()
    }

    /// The serials of every unexpired revoked leaf, in the same
    /// order as [`PodCsrIssuer::revoked`]. Expired records are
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
    /// incarnation (in incarnation order, issuance order within
    /// one), for the shell to persist. Expired records are pruned
    /// first, so the snapshot never carries a leaf that can no
    /// longer be presented. The revoked set is not part of the
    /// snapshot (see the module docs).
    pub fn snapshot(&self, now: SystemTime) -> Vec<IssuedLeafSnapshot> {
        let mut issued = self.issued.lock().unwrap_or_else(|e| e.into_inner());
        prune_expired(&mut issued, now);
        issued
            .iter()
            .flat_map(|(identity, leaves)| {
                leaves.iter().map(|leaf| IssuedLeafSnapshot {
                    identity: identity.clone(),
                    leaf: leaf.clone(),
                })
            })
            .collect()
    }

    /// Install snapshot records into this issuer's registry, e.g.
    /// into a fresh issuer after a restart, so revocation lookup by
    /// incarnation and the per-incarnation unexpired-leaf cap keep
    /// working on the restored records.
    ///
    /// Records already expired at `now` are pruned (not restored,
    /// and not counted by the checks below). The rest is validated
    /// as a whole before anything is installed: a duplicate serial
    /// (within the snapshot or against a record already held) or an
    /// incarnation that would exceed
    /// [`MAX_UNEXPIRED_LEAVES_PER_INCARNATION`] unexpired leaves
    /// refuses the whole restore with no partial state. Restored
    /// records keep their snapshot order within an incarnation.
    pub fn restore(
        &self,
        snapshot: Vec<IssuedLeafSnapshot>,
        now: SystemTime,
    ) -> Result<(), RegistryRestoreError> {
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
        let mut counts: BTreeMap<PodIdentity, usize> = issued
            .iter()
            .map(|(identity, leaves)| (identity.clone(), leaves.len()))
            .collect();
        let mut live = Vec::new();
        for record in snapshot {
            if record.leaf.not_after <= now {
                continue;
            }
            if !serials.insert(record.leaf.serial) {
                return Err(RegistryRestoreError::DuplicateSerial {
                    serial: record.leaf.serial,
                });
            }
            let count = counts.entry(record.identity.clone()).or_default();
            *count += 1;
            if *count > MAX_UNEXPIRED_LEAVES_PER_INCARNATION {
                return Err(RegistryRestoreError::TooManyLeaves {
                    identity: record.identity,
                    limit: MAX_UNEXPIRED_LEAVES_PER_INCARNATION,
                });
            }
            live.push(record);
        }
        for record in live {
            issued.entry(record.identity).or_default().push(record.leaf);
        }
        Ok(())
    }

    /// Drop every record whose leaf has expired by `now` (a leaf is
    /// expired at its `not_after`), and identities left with none.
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
fn prune_revoked(revoked: &mut Vec<RevokedPodLeaf>, now: SystemTime) {
    revoked.retain(|leaf| leaf.not_after > now);
}

/// Drop every record whose leaf has expired by `now`, and identities
/// left with none, from an already-locked registry.
fn prune_expired(issued: &mut BTreeMap<PodIdentity, Vec<IssuedPodLeaf>>, now: SystemTime) {
    issued.retain(|_, leaves| {
        leaves.retain(|leaf| leaf.not_after > now);
        !leaves.is_empty()
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ObjectMeta, PodSpec};
    use fleetr_pki::Trust;

    const DAY: Duration = Duration::from_secs(24 * 3600);

    fn t0() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000)
    }

    fn pod(name: &str, node_name: Option<&str>, create_revision: u64) -> Pod {
        Pod {
            metadata: ObjectMeta {
                name: name.into(),
                create_revision,
                ..Default::default()
            },
            spec: PodSpec {
                node_name: node_name.map(str::to_string),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    /// A CSR for a fresh key requesting `cn` (and it as the only SAN):
    /// whatever identity it asks for must be ignored.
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

    fn issuer() -> (PodCsrIssuer, Trust) {
        let ca = Ca::generate("fleetr-ca", t0(), DAY).unwrap();
        let trust = Trust::new(&[ca.cert().clone()]).unwrap();
        (PodCsrIssuer::new(ca), trust)
    }

    #[test]
    fn issued_leaf_verifies_as_authorized_pod_identity_and_serial_is_recorded() {
        let (issuer, trust) = issuer();
        let pod = pod("web-0", Some("agent-a"), 42);
        // The CSR asks for another Pod's identity; the leaf must name
        // the authorized incarnation, not the requested one.
        let leaf = issuer
            .issue("agent-a", true, Some(&pod), 42, &csr("pod.evil.r1"), t0())
            .unwrap();
        let identity = PodIdentity::new("web-0", 42).unwrap();
        assert_eq!(leaf.identity, identity);
        assert_eq!(leaf.not_after, t0() + POD_LEAF_VALIDITY);
        assert_eq!(fleetr_pki::pod_identity_of(&leaf.cert).unwrap(), identity);
        assert_eq!(trust.verify_pod_client(&leaf.cert, t0()).unwrap(), identity);
        trust
            .verify_pod_server(&leaf.cert, &identity, t0())
            .unwrap();
        // Not the requested identity, and not a node/agent leaf.
        let evil = PodIdentity::new("evil", 1).unwrap();
        assert!(trust.verify_pod_server(&leaf.cert, &evil, t0()).is_err());
        assert!(trust.verify_client(&leaf.cert, t0()).is_err());
        // The recorded serial is the leaf's, under its incarnation.
        assert_eq!(issuer.issued_serials(&identity), vec![leaf.serial]);
        let records = issuer.issued(&identity);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].node, "agent-a");
        assert_eq!(records[0].not_after, leaf.not_after);
        // A renewal mints and records a second serial for the same
        // incarnation; both stay revocable.
        let renewed = issuer
            .issue(
                "agent-a",
                true,
                Some(&pod),
                42,
                &csr("pod.web-0.r42"),
                t0() + Duration::from_secs(2400),
            )
            .unwrap();
        assert_ne!(renewed.serial, leaf.serial);
        assert_eq!(
            issuer.issued_serials(&identity),
            vec![leaf.serial, renewed.serial]
        );
    }

    #[test]
    fn wrong_node_stale_incarnation_and_non_agent_are_denied_and_issue_nothing() {
        let (issuer, _trust) = issuer();
        let bound = pod("web-0", Some("agent-a"), 42);
        let identity = PodIdentity::new("web-0", 42).unwrap();
        let request = csr("pod.web-0.r42");
        // Bound to another Node.
        let err = issuer
            .issue("agent-b", true, Some(&bound), 42, &request, t0())
            .unwrap_err();
        assert!(
            matches!(&err, PodCsrError::WrongNode { bound: Some(node) } if node == "agent-a"),
            "{err:?}"
        );
        // Unbound: no agent runs it yet.
        let unbound = pod("web-0", None, 42);
        let err = issuer
            .issue("agent-a", true, Some(&unbound), 42, &request, t0())
            .unwrap_err();
        assert!(
            matches!(err, PodCsrError::WrongNode { bound: None }),
            "{err:?}"
        );
        // Stale incarnation: the claim names the previous incarnation
        // of the same Pod name.
        let err = issuer
            .issue("agent-a", true, Some(&bound), 41, &request, t0())
            .unwrap_err();
        assert!(
            matches!(
                err,
                PodCsrError::StaleIncarnation {
                    claimed: 41,
                    current: 42
                }
            ),
            "{err:?}"
        );
        // Non-agent identities, even naming the bound Node, and an
        // empty identity claiming to be an agent.
        for (requester, is_agent) in [("admin", false), ("node-1", false), ("", true)] {
            let err = issuer
                .issue(requester, is_agent, Some(&bound), 42, &request, t0())
                .unwrap_err();
            assert!(matches!(err, PodCsrError::NotAgent), "{requester}: {err:?}");
            assert!(err.is_denial());
        }
        // Missing Pod.
        let err = issuer
            .issue("agent-a", true, None, 42, &request, t0())
            .unwrap_err();
        assert!(matches!(err, PodCsrError::PodNotFound), "{err:?}");
        // Nothing was issued or recorded by any denial.
        assert!(issuer.issued_serials(&identity).is_empty());
        assert!(issuer.issued(&identity).is_empty());
    }

    #[test]
    fn bad_csr_is_refused_and_records_nothing() {
        let (issuer, _trust) = issuer();
        let pod = pod("web-0", Some("agent-a"), 42);
        let identity = PodIdentity::new("web-0", 42).unwrap();
        for bad in [Vec::new(), b"not a csr".to_vec()] {
            let err = issuer
                .issue("agent-a", true, Some(&pod), 42, &bad, t0())
                .unwrap_err();
            assert!(matches!(err, PodCsrError::BadCsr(_)), "{err:?}");
            assert!(!err.is_denial());
        }
        assert!(issuer.issued_serials(&identity).is_empty());
    }

    #[test]
    fn unexpired_leaf_cap_refuses_before_signing_and_resumes_after_expiry() {
        let (issuer, _trust) = issuer();
        let pod = pod("web-0", Some("agent-a"), 42);
        let identity = PodIdentity::new("web-0", 42).unwrap();
        let request = csr("pod.web-0.r42");
        // Issuing up to the cap succeeds; every leaf is recorded.
        let mut serials = Vec::new();
        for _ in 0..MAX_UNEXPIRED_LEAVES_PER_INCARNATION {
            let leaf = issuer
                .issue("agent-a", true, Some(&pod), 42, &request, t0())
                .unwrap();
            serials.push(leaf.serial);
        }
        assert_eq!(issuer.issued_serials(&identity), serials);
        // The next request is refused with the cap error, is not a
        // denial, and mints/records nothing.
        let err = issuer
            .issue("agent-a", true, Some(&pod), 42, &request, t0())
            .unwrap_err();
        assert!(
            matches!(
                err,
                PodCsrError::TooManyLeaves {
                    limit: MAX_UNEXPIRED_LEAVES_PER_INCARNATION
                }
            ),
            "{err:?}"
        );
        assert!(!err.is_denial());
        assert_eq!(err.denial_reason(), None);
        assert_eq!(issuer.issued_serials(&identity), serials);
        // A wrong-Node request at the cap still gets its denial, not
        // the cap error: authorization runs first.
        let err = issuer
            .issue("agent-b", true, Some(&pod), 42, &request, t0())
            .unwrap_err();
        assert!(
            matches!(&err, PodCsrError::WrongNode { bound: Some(node) } if node == "agent-a"),
            "{err:?}"
        );
        assert_eq!(issuer.issued_serials(&identity), serials);
        // Once the held leaves expire, pruning frees the cap and
        // issuance succeeds again, recording only the new leaf.
        let later = t0() + POD_LEAF_VALIDITY;
        let leaf = issuer
            .issue("agent-a", true, Some(&pod), 42, &request, later)
            .unwrap();
        assert_eq!(issuer.issued_serials(&identity), vec![leaf.serial]);
    }

    #[test]
    fn parallel_issuance_never_exceeds_the_unexpired_leaf_cap() {
        use std::sync::{Arc, Barrier};
        let (issuer, _trust) = issuer();
        let issuer = Arc::new(issuer);
        let pod = pod("web-0", Some("agent-a"), 42);
        let identity = PodIdentity::new("web-0", 42).unwrap();
        let request = csr("pod.web-0.r42");
        // Release many parallel requests for one incarnation at once:
        // the cap check and the recording must be atomic with respect
        // to other issuances, or parallel spam mints past the cap
        // even though sequential spam cannot.
        const THREADS: usize = 64;
        let barrier = Arc::new(Barrier::new(THREADS));
        let handles: Vec<_> = (0..THREADS)
            .map(|_| {
                let issuer = Arc::clone(&issuer);
                let barrier = Arc::clone(&barrier);
                let pod = pod.clone();
                let request = request.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    issuer.issue("agent-a", true, Some(&pod), 42, &request, t0())
                })
            })
            .collect();
        let mut serials = Vec::new();
        let mut refused = 0;
        for handle in handles {
            match handle.join().unwrap() {
                Ok(leaf) => serials.push(leaf.serial),
                Err(PodCsrError::TooManyLeaves { limit }) => {
                    assert_eq!(limit, MAX_UNEXPIRED_LEAVES_PER_INCARNATION);
                    refused += 1;
                }
                Err(err) => panic!("unexpected error: {err:?}"),
            }
        }
        assert_eq!(serials.len(), MAX_UNEXPIRED_LEAVES_PER_INCARNATION);
        assert_eq!(refused, THREADS - MAX_UNEXPIRED_LEAVES_PER_INCARNATION);
        // Every minted leaf is recorded exactly once, and nothing
        // past the cap was recorded.
        let mut recorded = issuer.issued_serials(&identity);
        assert_eq!(recorded.len(), MAX_UNEXPIRED_LEAVES_PER_INCARNATION);
        serials.sort_unstable();
        recorded.sort_unstable();
        assert_eq!(recorded, serials);
    }

    #[test]
    fn expired_records_are_pruned_on_issue() {
        let (issuer, _trust) = issuer();
        let pod = pod("web-0", Some("agent-a"), 42);
        let identity = PodIdentity::new("web-0", 42).unwrap();
        let first = issuer
            .issue("agent-a", true, Some(&pod), 42, &csr("pod.web-0.r42"), t0())
            .unwrap();
        // Two hours later the first leaf is expired; issuing again
        // prunes its record, leaving only the live serial to revoke.
        let later = t0() + Duration::from_secs(2 * 3600);
        let second = issuer
            .issue(
                "agent-a",
                true,
                Some(&pod),
                42,
                &csr("pod.web-0.r42"),
                later,
            )
            .unwrap();
        assert_eq!(issuer.issued_serials(&identity), vec![second.serial]);
        assert_ne!(first.serial, second.serial);
    }

    fn record(identity: &PodIdentity, serial: u128, not_after: SystemTime) -> IssuedLeafSnapshot {
        IssuedLeafSnapshot {
            identity: identity.clone(),
            leaf: IssuedPodLeaf {
                serial,
                node: "agent-a".into(),
                not_after,
            },
        }
    }

    #[test]
    fn snapshot_restore_preserves_revocation_lookup_and_the_cap() {
        let (original, _trust) = issuer();
        let web_pod = pod("web-0", Some("agent-a"), 42);
        let identity = PodIdentity::new("web-0", 42).unwrap();
        let other_pod = pod("db-0", Some("agent-a"), 7);
        let other = PodIdentity::new("db-0", 7).unwrap();
        let request = csr("pod.web-0.r42");
        // Fill one incarnation to the cap and record one leaf for
        // another, then snapshot as a shell persisting it would.
        let mut serials = Vec::new();
        for _ in 0..MAX_UNEXPIRED_LEAVES_PER_INCARNATION {
            serials.push(
                original
                    .issue("agent-a", true, Some(&web_pod), 42, &request, t0())
                    .unwrap()
                    .serial,
            );
        }
        let other_leaf = original
            .issue("agent-a", true, Some(&other_pod), 7, &request, t0())
            .unwrap();
        let snapshot = original.snapshot(t0());
        assert_eq!(snapshot.len(), MAX_UNEXPIRED_LEAVES_PER_INCARNATION + 1);

        // Restore into a fresh issuer (a restart): revocation lookup
        // returns the same serials per incarnation, records intact.
        let (restored, _trust) = issuer();
        restored.restore(snapshot, t0()).unwrap();
        assert_eq!(restored.issued_serials(&identity), serials);
        assert_eq!(restored.issued_serials(&other), vec![other_leaf.serial]);
        assert_eq!(restored.issued(&identity), original.issued(&identity));
        // The cap still refuses a ninth unexpired leaf for the
        // restored incarnation, and records nothing.
        let err = restored
            .issue("agent-a", true, Some(&web_pod), 42, &request, t0())
            .unwrap_err();
        assert!(
            matches!(
                err,
                PodCsrError::TooManyLeaves {
                    limit: MAX_UNEXPIRED_LEAVES_PER_INCARNATION
                }
            ),
            "{err:?}"
        );
        assert_eq!(restored.issued_serials(&identity), serials);
        // The other incarnation is under its own cap and can issue.
        restored
            .issue("agent-a", true, Some(&other_pod), 7, &request, t0())
            .unwrap();
        assert_eq!(restored.issued_serials(&other).len(), 2);
    }

    #[test]
    fn restore_prunes_expired_records_and_snapshot_omits_them() {
        let identity = PodIdentity::new("web-0", 42).unwrap();
        let (issuer, _trust) = issuer();
        // One expired record (expired exactly at `now` counts) and
        // one live: only the live one is restored, and a duplicate
        // serial shared with the expired record does not refuse the
        // restore because pruning happens first.
        issuer
            .restore(
                vec![
                    record(&identity, 1, t0()),
                    record(&identity, 1, t0() + POD_LEAF_VALIDITY),
                    record(&identity, 2, t0() - Duration::from_secs(1)),
                ],
                t0(),
            )
            .unwrap();
        assert_eq!(issuer.issued_serials(&identity), vec![1]);
        // A snapshot taken after the live record expires is empty,
        // and the registry itself was pruned.
        assert!(issuer.snapshot(t0() + POD_LEAF_VALIDITY).is_empty());
        assert!(issuer.issued_serials(&identity).is_empty());
    }

    #[test]
    fn restore_rejects_duplicate_serials_and_over_cap_with_no_partial_state() {
        let identity = PodIdentity::new("web-0", 42).unwrap();
        let other = PodIdentity::new("db-0", 7).unwrap();
        let live = t0() + POD_LEAF_VALIDITY;
        let (issuer, _trust) = issuer();
        issuer
            .restore(vec![record(&other, 100, live)], t0())
            .unwrap();

        // Duplicate within the snapshot, across incarnations: the
        // valid records around it must not be installed either.
        let err = issuer
            .restore(
                vec![
                    record(&identity, 1, live),
                    record(&other, 1, live),
                    record(&identity, 2, live),
                ],
                t0(),
            )
            .unwrap_err();
        assert_eq!(
            err,
            RegistryRestoreError::DuplicateSerial { serial: 1 },
            "{err}"
        );
        assert!(issuer.issued_serials(&identity).is_empty());
        assert_eq!(issuer.issued_serials(&other), vec![100]);

        // Duplicate against a record already held (restoring the
        // same snapshot twice) is likewise refused whole.
        let err = issuer
            .restore(vec![record(&identity, 100, live)], t0())
            .unwrap_err();
        assert_eq!(err, RegistryRestoreError::DuplicateSerial { serial: 100 });
        assert!(issuer.issued_serials(&identity).is_empty());

        // Over the per-incarnation cap: refused whole, nothing
        // installed for that incarnation.
        let over_cap: Vec<_> = (0..=MAX_UNEXPIRED_LEAVES_PER_INCARNATION as u128)
            .map(|serial| record(&identity, serial, live))
            .collect();
        let err = issuer.restore(over_cap, t0()).unwrap_err();
        assert_eq!(
            err,
            RegistryRestoreError::TooManyLeaves {
                identity: identity.clone(),
                limit: MAX_UNEXPIRED_LEAVES_PER_INCARNATION,
            }
        );
        assert!(issuer.issued_serials(&identity).is_empty());
        assert_eq!(issuer.issued_serials(&other), vec![100]);
    }

    #[test]
    fn revoke_records_live_serials_and_reissue_is_not_revoked() {
        let (issuer, _trust) = issuer();
        let web = pod("web-0", Some("agent-a"), 42);
        let identity = PodIdentity::new("web-0", 42).unwrap();
        let db = pod("db-0", Some("agent-a"), 7);
        let other = PodIdentity::new("db-0", 7).unwrap();
        let request = csr("pod.web-0.r42");
        let first = issuer
            .issue("agent-a", true, Some(&web), 42, &request, t0())
            .unwrap();
        let second = issuer
            .issue(
                "agent-a",
                true,
                Some(&web),
                42,
                &request,
                t0() + Duration::from_secs(60),
            )
            .unwrap();
        let other_leaf = issuer
            .issue("agent-a", true, Some(&db), 7, &request, t0())
            .unwrap();

        // Revoke returns exactly the live serials in issuance order
        // and records them: a revoke that only deleted the issued
        // records would leave is_revoked/revoked_serials empty here.
        let now = t0() + Duration::from_secs(120);
        assert_eq!(
            issuer.revoke(&identity, now),
            vec![first.serial, second.serial]
        );
        assert!(issuer.issued_serials(&identity).is_empty());
        assert!(issuer.is_revoked(first.serial, now));
        assert!(issuer.is_revoked(second.serial, now));
        assert!(!issuer.is_revoked(other_leaf.serial, now));
        assert_eq!(
            issuer.revoked_serials(now),
            vec![first.serial, second.serial]
        );
        let records = issuer.revoked(now);
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].identity, identity);
        assert_eq!(records[0].not_after, first.not_after);
        assert_eq!(records[1].not_after, second.not_after);
        // The other incarnation is untouched.
        assert_eq!(issuer.issued_serials(&other), vec![other_leaf.serial]);

        // Double revoke and revoking an unknown incarnation are
        // empty no-ops, and the revoked set does not grow.
        assert!(issuer.revoke(&identity, now).is_empty());
        let unknown = PodIdentity::new("nope-0", 1).unwrap();
        assert!(issuer.revoke(&unknown, now).is_empty());
        assert_eq!(issuer.revoked_serials(now).len(), 2);

        // Re-issuing for the same identity (recreate path) mints a
        // fresh leaf that is not revoked, while the old serials
        // stay revoked.
        let fresh = issuer
            .issue("agent-a", true, Some(&web), 42, &request, now)
            .unwrap();
        assert!(!issuer.is_revoked(fresh.serial, now));
        assert!(issuer.is_revoked(first.serial, now));
        assert_eq!(issuer.issued_serials(&identity), vec![fresh.serial]);
        assert_eq!(
            issuer.revoked_serials(now),
            vec![first.serial, second.serial]
        );
    }

    #[test]
    fn revoke_prunes_expired_records_and_revoked_set_expires() {
        let (issuer, _trust) = issuer();
        let web = pod("web-0", Some("agent-a"), 42);
        let identity = PodIdentity::new("web-0", 42).unwrap();
        let request = csr("pod.web-0.r42");
        let early = issuer
            .issue("agent-a", true, Some(&web), 42, &request, t0())
            .unwrap();
        let late = issuer
            .issue(
                "agent-a",
                true,
                Some(&web),
                42,
                &request,
                t0() + Duration::from_secs(1800),
            )
            .unwrap();
        // At the early leaf's expiry only the late leaf is live:
        // revoke returns it alone and the expired serial is neither
        // returned nor recorded as revoked.
        let at_expiry = t0() + POD_LEAF_VALIDITY;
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
