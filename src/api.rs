//! Transport-independent API layer over the MVCC store.
//!
//! Sans-IO: every method is a pure call on in-memory state; transports (HTTP, Raft
//! forwarding) wrap it later. Objects are stored as canonical JSON under `Kind/name`.
//! An object's `resourceVersion` is the store revision of its last write, and every
//! write is a store CAS on that revision (optimistic concurrency). Its
//! `createRevision` is the store revision that created this incarnation of the
//! object: read-only, kept across updates, and larger after a delete and re-create
//! under the same name. Its `uid` names that incarnation (`Kind/name@createRevision`,
//! see `ObjectMeta::uid`): also read-only and kept across updates, and different
//! after a delete and re-create, so consumers can key state by incarnation instead
//! of by name. All three are filled from the store on reads and stored as 0/empty.
//!
//! Events are derived from the store's own history, not from a log kept here: each
//! write revision has an audit record (key, operation, actor, reason) and the value at
//! that revision. So a watch is correct on any node that applies the same store
//! commands, whether or not its `Api` made the writes (see [`Api::from_store`]). A watch
//! is a cursor: it replays history after its start revision, then follows new writes on
//! each [`Api::poll`]. A cursor that falls behind the compacted revision gets
//! [`Error::TooOld`] and must re-list.
//!
//! # Field ownership
//!
//! Every object has a client-owned part (`spec`, labels, `dependsOn`, `owner`), a
//! controller- or agent-owned part (`status`) and server-owned fields. A plain write
//! cannot cross those lines:
//!
//! | Kind | spec (client) | status (agent/controller) | server-owned |
//! |------|---------------|---------------------------|--------------|
//! | Node | `spec` | `status.{ready,logAddress}` | `resourceVersion`, `createRevision`, `uid`, `status.podCidr` (Admin/Node-role status writes only) |
//! | Pod | `spec`, except `nodeName` | `status.{phase,ready,podIp}` | `resourceVersion`, `createRevision`, `uid`, `spec.nodeName` (only through [`Api::bind`]) |
//! | Deployment | `spec`, except `selector` after create | `status` (replica counts, scale-to-zero state, `rollback`) | `resourceVersion`, `createRevision`, `uid` |
//! | Service | `spec` | `status.endpoints` | `resourceVersion`, `createRevision`, `uid`, `status.clusterIp` (Admin/Node-role status writes only) |
//! | Volume | `spec` | `status.{ready,replicas}` | `resourceVersion`, `createRevision`, `uid` |
//! | Ingress, Lease, VolumeClaim, Role, Binding | `spec` | none (spec-only) | `resourceVersion`, `createRevision`, `uid` |
//!
//! * **Create** discards any submitted `status` (it is reset to its default). It does not
//!   fail, so a manifest that round-trips a status from `get` still applies.
//! * **Update** ([`Api::update`], `PUT /v1/{Kind}/{name}`) stores the submitted spec and
//!   metadata and carries over the stored `status`; a submitted status is ignored.
//!   `metadata.owner`, a Pod's `spec.nodeName` and a Deployment's `spec.selector` must equal
//!   the stored values, else the write fails with [`Error::Invalid`] (`Reason::Immutable`).
//!   [`validate_update`] runs that same check without writing, for dry-run callers.
//! * **Status update** ([`Api::update_status`], `PUT /v1/{Kind}/{name}/status`) stores the
//!   submitted `status` onto the stored object and keeps its spec and metadata; the
//!   submitted spec is ignored. Spec-only kinds fail with [`Error::Rejected`]. A
//!   server-owned status field (a Node's `status.podCidr` or a Service's `status.clusterIp`, the
//!   addresses the controller allocated) is the exception: unless the caller may set server-owned fields —
//!   over HTTP only Admin/Node-role identities may, so an agent cannot forge or erase
//!   its own slice or a cluster IP — the stored value is carried over and the submitted one silently
//!   ignored, like `createRevision` and `uid` on writes.
//! * Both update paths keep the CAS rule: `resourceVersion` must be the stored version, and
//!   the carried-over fields are those of exactly that version.
//!
//! Who may call the status path is decided by the HTTP layer's role matrix; this layer
//! only takes the resulting `may_set_server_owned` flag on the crate-internal update
//! path. The public in-process [`Api::update`]/[`Api::update_status`] pass `true`:
//! in-process callers are trusted, as with authorization generally.

use crate::policy::{
    seeded_policy, DenialRecord, Policy, PolicyBinding, PolicyRole, PolicySnapshot,
    MAX_POLICY_OBJECTS,
};
use crate::types::{
    from_json, to_canonical_json, Binding, Deployment, Ingress, Kind, Lease, Node, ObjectMeta, Pod,
    Reason, Role, Service, ValidationError, Volume, VolumeClaim,
};
use fleetr_store::{
    AuditOp, AuditQuery, AuditRecord, AuditSegment, AuditedStore, Command, DenialAudit,
    Error as StoreError, MemAudit, Revision, Store, TxnOp,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};

/// A stored resource type.
pub trait Resource: Serialize + DeserializeOwned + Clone {
    const KIND: Kind;
    /// Whether the kind has a `status` separate from its spec (see the module docs).
    const HAS_STATUS: bool;
    fn meta(&self) -> &ObjectMeta;
    fn meta_mut(&mut self) -> &mut ObjectMeta;
    fn check(&self) -> Result<(), Vec<ValidationError>>;
    /// Reset `status` to its default; no-op for spec-only kinds.
    fn reset_status(&mut self);
    /// Replace `status` with `other`'s; no-op for spec-only kinds.
    fn take_status_from(&mut self, other: &Self);
    /// Restore the server-owned status fields (a Node's `status.podCidr`, a
    /// Service's `status.clusterIp`) from
    /// `stored`, discarding whatever a status write submitted for them. Only a
    /// caller that may set server-owned fields skips this; see the module docs.
    fn carry_server_owned_status(&mut self, _stored: &Self) {}
    /// Fields other than `metadata.owner` that an update may not change from `stored`.
    fn immutable_changes(&self, stored: &Self) -> Vec<ValidationError>;
}

fn immutable(path: &str) -> ValidationError {
    ValidationError {
        path: path.to_string(),
        reason: Reason::Immutable,
    }
}

macro_rules! resource {
    (@status $s:ident, reset, true) => {
        $s.status = Default::default()
    };
    (@status $s:ident, reset, false) => {};
    (@status $s:ident, take $o:ident, true) => {
        $s.status = $o.status.clone()
    };
    (@status $s:ident, take $o:ident, false) => {};
    ($t:ty, $k:expr, $has_status:tt, |$new:ident, $old:ident| $imm:expr,
     |$cnew:ident, $cold:ident| $carry:expr) => {
        impl Resource for $t {
            const KIND: Kind = $k;
            const HAS_STATUS: bool = $has_status;
            fn meta(&self) -> &ObjectMeta {
                &self.metadata
            }
            fn meta_mut(&mut self) -> &mut ObjectMeta {
                &mut self.metadata
            }
            fn check(&self) -> Result<(), Vec<ValidationError>> {
                self.validate()
            }
            fn reset_status(&mut self) {
                resource!(@status self, reset, $has_status);
            }
            fn take_status_from(&mut self, _other: &Self) {
                resource!(@status self, take _other, $has_status);
            }
            fn immutable_changes(&self, stored: &Self) -> Vec<ValidationError> {
                let ($new, $old) = (self, stored);
                $imm
            }
            fn carry_server_owned_status(&mut self, stored: &Self) {
                let ($cnew, $cold) = (self, stored);
                $carry
            }
        }
    };
}
resource!(Node, Kind::Node, true, |_n, _o| Vec::new(), |n, o| {
    n.status.pod_cidr = o.status.pod_cidr.clone()
});
resource!(
    Pod,
    Kind::Pod,
    true,
    |n, o| {
        if n.spec.node_name != o.spec.node_name {
            vec![immutable("spec.nodeName")]
        } else {
            Vec::new()
        }
    },
    |_n, _o| {}
);
resource!(
    Deployment,
    Kind::Deployment,
    true,
    |n, o| {
        if n.spec.selector != o.spec.selector {
            vec![immutable("spec.selector")]
        } else {
            Vec::new()
        }
    },
    |_n, _o| {}
);
resource!(Service, Kind::Service, true, |_n, _o| Vec::new(), |n, o| {
    n.status.cluster_ip = o.status.cluster_ip.clone()
});
resource!(
    Ingress,
    Kind::Ingress,
    false,
    |_n, _o| Vec::new(),
    |_n, _o| {}
);
resource!(Lease, Kind::Lease, false, |_n, _o| Vec::new(), |_n, _o| {});
resource!(Volume, Kind::Volume, true, |_n, _o| Vec::new(), |_n, _o| {});
resource!(
    VolumeClaim,
    Kind::VolumeClaim,
    false,
    |_n, _o| Vec::new(),
    |_n, _o| {}
);
resource!(Role, Kind::Role, false, |_n, _o| Vec::new(), |_n, _o| {});
resource!(
    Binding,
    Kind::Binding,
    false,
    |_n, _o| Vec::new(),
    |_n, _o| {}
);

impl Role {
    /// The policy payload of this stored Role.
    pub fn to_policy_role(&self) -> PolicyRole {
        PolicyRole {
            name: self.metadata.name.clone(),
            rules: self.spec.rules.clone(),
        }
    }
}

impl Binding {
    /// The policy payload of this stored Binding.
    pub fn to_policy_binding(&self) -> PolicyBinding {
        PolicyBinding {
            name: self.metadata.name.clone(),
            subject: self.spec.subject.clone(),
            roles: self.spec.roles.clone(),
        }
    }
}

/// The seeded default policy (docs/rbac.md §5) as stored objects: Roles
/// `node` and `agent`, Bindings `node` (the `node-*` pattern subject only
/// seeding may create) and `agent-a`. `admin` needs no object (built-in
/// `cluster-admin`). Written exactly once, atomically, on a fresh store
/// by [`Api::seed_policy`] (local) or the cluster leader's seeding
/// proposal; never resurrected after an operator edits or deletes them.
pub fn seeded_objects() -> (Vec<Role>, Vec<Binding>) {
    let policy = seeded_policy();
    let roles = policy
        .roles
        .into_iter()
        .map(|r| Role {
            metadata: ObjectMeta {
                name: r.name,
                ..Default::default()
            },
            spec: crate::types::RoleSpec { rules: r.rules },
        })
        .collect();
    let bindings = policy
        .bindings
        .into_iter()
        .map(|b| Binding {
            metadata: ObjectMeta {
                name: b.name,
                ..Default::default()
            },
            spec: crate::types::BindingSpec {
                subject: b.subject,
                roles: b.roles,
            },
        })
        .collect();
    (roles, bindings)
}

/// The store transaction that seeds a fresh store: every seeded object as
/// a create (`expected_mod_rev` 0), so the seed lands atomically in one
/// revision or not at all. Shared by [`Api::seed_policy`] and the cluster
/// leader's seeding proposal, so both store identical bytes. This is the
/// one system write that may create the pattern-subject Binding; it
/// bypasses [`Binding::validate`] on purpose.
pub(crate) fn seed_ops() -> Vec<TxnOp> {
    let (roles, bindings) = seeded_objects();
    let mut ops = Vec::new();
    for role in &roles {
        ops.push(TxnOp {
            key: key(Kind::Role, &role.metadata.name),
            expected_mod_rev: 0,
            value: Some(to_canonical_json(role).into_bytes()),
        });
    }
    for binding in &bindings {
        ops.push(TxnOp {
            key: key(Kind::Binding, &binding.metadata.name),
            expected_mod_rev: 0,
            value: Some(to_canonical_json(binding).into_bytes()),
        });
    }
    ops
}

/// Which part of an object an update writes (see the module docs on field ownership).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UpdateKind {
    Spec,
    Status,
}

/// The object an update of kind `how` stores, given the `stored` object at the version the
/// caller's `resourceVersion` names and the submitted `new`. On a status update,
/// `may_set_server_owned` says whether the caller may write server-owned status fields
/// (a Node's `status.podCidr`, a Service's `status.clusterIp`); when it may not, the stored values are carried over and
/// the submitted ones silently ignored. A spec update always carries the whole stored
/// status, so the flag does not matter there.
pub(crate) fn merge_update<T: Resource>(
    how: UpdateKind,
    stored: &T,
    mut new: T,
    may_set_server_owned: bool,
) -> Result<T, Error> {
    match how {
        UpdateKind::Spec => {
            let mut errs = new.immutable_changes(stored);
            if new.meta().owner != stored.meta().owner {
                errs.push(immutable("metadata.owner"));
            }
            if !errs.is_empty() {
                return Err(Error::Invalid(errs));
            }
            new.take_status_from(stored);
            Ok(new)
        }
        UpdateKind::Status => {
            if !T::HAS_STATUS {
                return Err(Error::Rejected(format!("{:?} has no status", T::KIND)));
            }
            let mut out = stored.clone();
            out.take_status_from(&new);
            if !may_set_server_owned {
                out.carry_server_owned_status(stored);
            }
            Ok(out)
        }
    }
}

/// Check an update of `stored` to `new` against the immutable-field rules
/// [`Api::update`] enforces (`metadata.owner` on every kind, a Pod's
/// `spec.nodeName`, a Deployment's `spec.selector`; see the module docs),
/// without writing anything. This is the dry-run counterpart of the merge
/// path: it runs the same code, so the [`Error::Invalid`] it returns is
/// exactly the one `Api::update` would produce for the same pair, and
/// clients never need to mirror the rules. It checks nothing else: the
/// object's own validation, the `resourceVersion` CAS and the audit actor
/// are separate checks ([`Resource::check`], the write itself,
/// [`check_audit`]).
pub fn validate_update<T: Resource>(stored: &T, new: &T) -> Result<(), Error> {
    merge_update(UpdateKind::Spec, stored, new.clone(), true).map(|_| ())
}

/// The stored bytes a replicated write of `kind` may land as, re-merged at
/// the leader (fleetr-api#141): the origin's merge is advisory, exactly
/// like its RBAC check, so a member that skips it cannot forge or erase a
/// status, rewrite a spec through the status route, or change an
/// immutable field. `how` is `None` for a create (expected version 0),
/// whose submitted status is reset; `Some` carries the stored bytes at
/// the version the write replaces. Server-owned status fields are left
/// as submitted here: the leader's stripping pass runs after this and
/// decides them, so the two passes compose. A write the origin already
/// merged honestly comes out byte-identical, which keeps the duplicate
/// check by value working.
pub(crate) fn remerge_stored_value(
    kind: Kind,
    how: Option<UpdateKind>,
    stored: Option<&[u8]>,
    submitted: &[u8],
) -> Result<Vec<u8>, Error> {
    fn one<T: Resource>(
        how: Option<UpdateKind>,
        stored: Option<&[u8]>,
        submitted: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let text =
            std::str::from_utf8(submitted).map_err(|e| Error::Rejected(format!("value: {e}")))?;
        let mut new: T = from_json(text).map_err(|e| Error::Rejected(format!("value: {e}")))?;
        let merged = match how {
            None => {
                new.reset_status();
                new
            }
            Some(how) => {
                let stored = stored.expect("an update re-merge carries the stored value");
                let text =
                    std::str::from_utf8(stored).map_err(|e| Error::Corrupt(e.to_string()))?;
                let old: T = from_json(text).map_err(|e| Error::Corrupt(e.to_string()))?;
                merge_update(how, &old, new, true)?
            }
        };
        Ok(to_canonical_json(&merged).into_bytes())
    }
    match kind {
        Kind::Node => one::<Node>(how, stored, submitted),
        Kind::Pod => one::<Pod>(how, stored, submitted),
        Kind::Deployment => one::<Deployment>(how, stored, submitted),
        Kind::Service => one::<Service>(how, stored, submitted),
        Kind::Ingress => one::<Ingress>(how, stored, submitted),
        Kind::Lease => one::<Lease>(how, stored, submitted),
        Kind::Volume => one::<Volume>(how, stored, submitted),
        Kind::VolumeClaim => one::<VolumeClaim>(how, stored, submitted),
        Kind::Role => one::<Role>(how, stored, submitted),
        Kind::Binding => one::<Binding>(how, stored, submitted),
    }
}

/// Who made a write and why. Stored with the write's event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Audit {
    pub actor: String,
    pub reason: Option<String>,
}

impl Audit {
    pub fn new(actor: &str, reason: Option<&str>) -> Self {
        Self {
            actor: actor.to_string(),
            reason: reason.map(str::to_string),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EventType {
    Put,
    Delete,
    /// An RBAC denial recorded in audit (fleetr#139). Audit queries surface
    /// these; watch polls never deliver them (no object changed).
    Denied,
}

/// What a [`EventType::Denied`] event refused (docs/rbac.md section 4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DenialInfo {
    pub verb: String,
    pub kind: Option<String>,
    pub name: Option<String>,
    pub reason: String,
    pub policy_revision: Option<Revision>,
    pub count: u64,
}

impl From<&DenialAudit> for DenialInfo {
    fn from(d: &DenialAudit) -> Self {
        DenialInfo {
            verb: d.verb.clone(),
            kind: d.kind.clone(),
            name: d.name.clone(),
            reason: d.reason.clone(),
            policy_revision: d.policy_revision,
            count: d.count,
        }
    }
}

/// One write, as seen by watchers; audit queries also surface denial
/// records as [`EventType::Denied`] events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub rev: Revision,
    /// The object's kind; `None` only for a kindless denial (`plan`,
    /// `audit`, `metrics`, watch-all), which acted on no kind.
    pub kind: Option<Kind>,
    pub name: String,
    pub event_type: EventType,
    /// Canonical JSON with `resourceVersion == rev` and the object's
    /// `createRevision` and `uid`; `None` for deletes and denials.
    pub object: Option<String>,
    pub audit: Audit,
    /// Set exactly for [`EventType::Denied`].
    #[serde(default)]
    pub denial: Option<DenialInfo>,
}

/// One audit record as an [`Event`] for audit queries: writes and denial
/// records alike (fleetr#139). `None` for a record whose key is not a
/// `Kind/name` this layer wrote (and not a denial).
pub fn audit_event(rec: &AuditRecord) -> Option<Event> {
    if let Some(denial) = &rec.denial {
        return Some(Event {
            rev: rec.revision,
            kind: denial
                .kind
                .as_deref()
                .and_then(|k| serde_json::from_value(serde_json::Value::String(k.into())).ok()),
            name: denial.name.clone().unwrap_or_default(),
            event_type: EventType::Denied,
            object: None,
            audit: Audit {
                actor: rec.actor.clone(),
                reason: rec.reason.clone(),
            },
            denial: Some(DenialInfo::from(denial)),
        });
    }
    let (kind, name) = split_key(&rec.key)?;
    Some(Event {
        rev: rec.revision,
        kind: Some(kind),
        name,
        event_type: match rec.op {
            AuditOp::Delete => EventType::Delete,
            AuditOp::Put | AuditOp::Denied => EventType::Put,
        },
        object: None,
        audit: Audit {
            actor: rec.actor.clone(),
            reason: rec.reason.clone(),
        },
        denial: None,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Error {
    NotFound,
    AlreadyExists,
    /// resourceVersion mismatch; `actual` is the stored object's current version.
    Conflict {
        actual: Revision,
    },
    Invalid(Vec<ValidationError>),
    /// Audit metadata must name an actor.
    MissingActor,
    /// The revision was compacted away; re-list at or after `compacted`.
    TooOld {
        compacted: Revision,
    },
    FutureRevision {
        current: Revision,
    },
    /// A write was retried and the history that would show whether the first copy applied
    /// was MVCC-compacted away. It may or may not have applied: re-read the object.
    OutcomeUnknown,
    /// The cluster did not confirm the write in time, or too many writes were already
    /// waiting. Like [`Error::OutcomeUnknown`] it does not say the write failed: a copy
    /// already sent to the leader may still commit. Re-read the object before retrying. (A
    /// submit refused because too many writes were pending also returns this, although
    /// that write definitely did not apply.) A linearizable read the leader never
    /// answered in time, or refused because too many reads were pending, also returns
    /// this; it carries no revision, so retry the read.
    Expired,
    /// A stored value failed to parse (a bug, never expected).
    Corrupt(String),
    /// The leader refused a forwarded write as malformed (bad key, unparsable value,
    /// name/key mismatch, nonzero stored version). Distinct from a CAS conflict: retrying
    /// the same bytes can never succeed.
    Rejected(String),
    /// Archiving audit records to the host's segment failed; the write or compaction was
    /// not applied. Only a file-backed segment can fail this way.
    Io(String),
    /// RBAC denied the write at the leader (fleetr-api#79); the message is
    /// the design doc's stable 403 shape. The HTTP layer maps it back to
    /// `ClientError::Forbidden`, so a forwarded denial looks exactly like a
    /// local one.
    Forbidden(String),
}

impl From<StoreError> for Error {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::Compacted { compacted } => Error::TooOld { compacted },
            StoreError::FutureRevision { current } => Error::FutureRevision { current },
            StoreError::CasConflict { actual } => Error::Conflict { actual },
            // A malformed transaction, not a retryable conflict: the caller
            // must merge the duplicate ops, so surface it as invalid input
            // (HTTP 422 via `Error::Invalid`), naming the duplicated key.
            StoreError::DuplicateKey { key } => Error::Invalid(vec![ValidationError {
                path: "txn".to_string(),
                reason: Reason::Duplicate(String::from_utf8_lossy(&key).into_owned()),
            }]),
        }
    }
}

/// A watch cursor: events after `last` are still to be delivered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Watch {
    pub kind: Option<Kind>,
    /// Last revision delivered (or the start revision).
    pub last: Revision,
}

/// The local (non-replicated) API over an [`AuditedStore`]: audit records of compacted
/// revisions are archived to the segment `A` ([`MemAudit`] by default; a host may pass a
/// `fleetr_store::FileAudit` to keep them across restarts), so [`Api::audit`] answers the
/// same before and after compaction, as the replicated path does.
pub struct Api<A: AuditSegment = MemAudit> {
    store: AuditedStore<A>,
    /// Wall-clock ms stamped on the next writes (see [`Api::set_time`]).
    now_ms: u64,
}

impl<A: AuditSegment> std::fmt::Debug for Api<A> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Api")
            .field("current_revision", &self.current_revision())
            .field("compacted_revision", &self.compacted_revision())
            .field("archived_audit_records", &self.store.segment().len())
            .finish()
    }
}

impl Default for Api<MemAudit> {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) fn key(kind: Kind, name: &str) -> Vec<u8> {
    format!("{kind:?}/{name}").into_bytes()
}

/// Split `Kind/name` back into its parts; `None` for any other key shape.
pub(crate) fn split_key(k: &[u8]) -> Option<(Kind, String)> {
    let s = std::str::from_utf8(k).ok()?;
    let (kind, name) = s.split_once('/')?;
    let kind = [
        Kind::Node,
        Kind::Pod,
        Kind::Deployment,
        Kind::Service,
        Kind::Ingress,
        Kind::Lease,
        Kind::Volume,
        Kind::VolumeClaim,
        Kind::Role,
        Kind::Binding,
    ]
    .into_iter()
    .find(|k| format!("{k:?}") == kind)?;
    Some((kind, name.to_string()))
}

/// Canonical JSON of the stored `value` with `resourceVersion` set to `rev`,
/// `createRevision` set to `create_rev` and `uid` filled from it.
fn canonical_at(
    kind: Kind,
    value: &[u8],
    rev: Revision,
    create_rev: Revision,
) -> Result<String, Error> {
    Ok(match kind {
        Kind::Node => to_canonical_json(&decode::<Node>(value, rev, create_rev)?),
        Kind::Pod => to_canonical_json(&decode::<Pod>(value, rev, create_rev)?),
        Kind::Deployment => to_canonical_json(&decode::<Deployment>(value, rev, create_rev)?),
        Kind::Service => to_canonical_json(&decode::<Service>(value, rev, create_rev)?),
        Kind::Ingress => to_canonical_json(&decode::<Ingress>(value, rev, create_rev)?),
        Kind::Lease => to_canonical_json(&decode::<Lease>(value, rev, create_rev)?),
        Kind::Volume => to_canonical_json(&decode::<Volume>(value, rev, create_rev)?),
        Kind::VolumeClaim => to_canonical_json(&decode::<VolumeClaim>(value, rev, create_rev)?),
        Kind::Role => to_canonical_json(&decode::<Role>(value, rev, create_rev)?),
        Kind::Binding => to_canonical_json(&decode::<Binding>(value, rev, create_rev)?),
    })
}

fn decode<T: Resource>(value: &[u8], rev: Revision, create_rev: Revision) -> Result<T, Error> {
    let s = std::str::from_utf8(value).map_err(|e| Error::Corrupt(e.to_string()))?;
    let mut obj: T = from_json(s).map_err(|e| Error::Corrupt(e.to_string()))?;
    obj.meta_mut().resource_version = rev;
    obj.meta_mut().create_revision = create_rev;
    obj.meta_mut().fill_uid(T::KIND);
    Ok(obj)
}

impl Api<MemAudit> {
    pub fn new() -> Self {
        Self::with_audit_segment(MemAudit::default())
    }

    /// An Api over an existing store, for example a replica's store that applies
    /// committed commands directly. Watches and audit read the store's history; audit
    /// records of revisions compacted before this Api took over are not in its (empty)
    /// segment, so pass them with [`Api::from_parts`] if the host kept them.
    pub fn from_store(store: Store) -> Self {
        Self::from_parts(store, MemAudit::default())
    }
}

impl<A: AuditSegment> Api<A> {
    /// An empty Api archiving audit records of compacted revisions to `segment`.
    pub fn with_audit_segment(segment: A) -> Self {
        Self {
            store: AuditedStore::new(segment),
            now_ms: 0,
        }
    }

    /// Reassemble after a restart from a persisted store and its audit segment.
    pub fn from_parts(store: Store, segment: A) -> Self {
        Self {
            store: AuditedStore::from_parts(store, segment),
            now_ms: 0,
        }
    }

    /// Hand back the store and segment, e.g. to persist or reopen them.
    pub fn into_parts(self) -> (Store, A) {
        self.store.into_parts()
    }

    /// The audit segment holding records of compacted revisions.
    pub fn segment(&self) -> &A {
        self.store.segment()
    }

    /// The underlying store.
    pub fn store(&self) -> &Store {
        self.store.store()
    }

    pub fn current_revision(&self) -> Revision {
        self.store.current_revision()
    }

    pub fn compacted_revision(&self) -> Revision {
        self.store.compacted_revision()
    }

    /// Set the wall-clock time (ms since the Unix epoch) stamped on following writes; the
    /// host reads its clock, so the Api stays sans-IO. Enables [`Api::revision_at_time`].
    pub fn set_time(&mut self, now_ms: u64) {
        self.now_ms = now_ms;
    }

    /// Audit records of the writes matching `q`, in revision order, including records of
    /// compacted revisions archived to the segment.
    pub fn audit(&self, q: &AuditQuery) -> Result<Vec<AuditRecord>, Error> {
        self.store.audit(q).map_err(|e| Error::Io(e.to_string()))
    }

    /// Audit records after `from` (all of them when `None`) as events,
    /// denial records included (fleetr#139). `from` is a cursor, as in a
    /// watch: records at or below it are not returned.
    pub fn audit_events(&self, from: Option<Revision>) -> Result<Vec<Event>, Error> {
        let q = AuditQuery {
            revisions: from.map_or(0, |r| r.saturating_add(1))..=Revision::MAX,
            ..AuditQuery::default()
        };
        Ok(self.audit(&q)?.iter().filter_map(audit_event).collect())
    }

    /// Record a coalesced RBAC denial as a dedicated audit record
    /// (fleetr#139), stamped with the host time. A system write: not itself
    /// subject to RBAC, and it changes no object. The caller coalesces and
    /// caps (see [`crate::policy::DenialCoalescer`]) and must not record
    /// into a fresh store (revision 0), whose seeding depends on never
    /// having been written.
    pub fn record_denial(&mut self, record: &DenialRecord) -> Result<Revision, Error> {
        Ok(self
            .store
            .apply(Command::Stamped {
                at_ms: self.now_ms,
                cmd: Box::new(Command::Denial {
                    actor: record.identity.clone(),
                    denial: DenialAudit {
                        verb: record.verb.as_str().to_string(),
                        kind: record.kind.map(|k| k.as_str().to_string()),
                        name: record.name.clone(),
                        reason: record.reason.clone(),
                        policy_revision: record.policy_revision,
                        count: record.count,
                    },
                }),
            })
            .map_err(|e| Error::Io(e.to_string()))??)
    }

    /// Create a new object; fails with `AlreadyExists` if the name is taken. A submitted
    /// `status` is discarded (reset to its default).
    pub fn create<T: Resource>(&mut self, mut obj: T, audit: Audit) -> Result<T, Error> {
        obj.reset_status();
        self.write(obj, 0, audit).map_err(|e| match e {
            Error::Conflict { .. } => Error::AlreadyExists,
            e => e,
        })
    }

    /// Replace an object's spec; `obj.metadata.resourceVersion` must equal the stored
    /// version. The stored status is kept and immutable fields must not change (module docs).
    pub fn update<T: Resource>(&mut self, obj: T, audit: Audit) -> Result<T, Error> {
        // In-process callers are trusted (module docs), so server-owned status
        // fields may be set; the HTTP layer passes the caller's role instead.
        self.update_as(UpdateKind::Spec, obj, audit, true)
    }

    /// Replace an object's status, keeping its stored spec and metadata. Same CAS rule as
    /// [`Api::update`]; spec-only kinds fail with [`Error::Rejected`]. In-process callers
    /// are trusted, so this may set server-owned status fields (a Node's
    /// `status.podCidr`, a Service's `status.clusterIp`); the HTTP layer
    /// restricts that to Admin/Node-role identities.
    pub fn update_status<T: Resource>(&mut self, obj: T, audit: Audit) -> Result<T, Error> {
        self.update_as(UpdateKind::Status, obj, audit, true)
    }

    pub(crate) fn update_as<T: Resource>(
        &mut self,
        how: UpdateKind,
        mut obj: T,
        audit: Audit,
        may_set_server_owned: bool,
    ) -> Result<T, Error> {
        let expected = obj.meta().resource_version;
        if expected == 0 {
            // 0 would mean "must not exist" to the store; an update needs an existing object.
            let actual = self.mod_rev(T::KIND, &obj.meta().name)?;
            return Err(Error::Conflict { actual });
        }
        // The replicated path merges at the origin (http.rs) and again at
        // the leader before proposing (cluster.rs), so a misbehaving
        // member cannot forge a status by skipping the origin merge.
        let stored = self.store().get(&key(T::KIND, &obj.meta().name), None)?;
        if let Some(kv) = stored {
            // A stale `expected` is left to the store's CAS, which reports the conflict.
            if kv.mod_rev == expected {
                let old: T = decode(&kv.value, kv.mod_rev, kv.create_rev)?;
                obj = merge_update(how, &old, obj, may_set_server_owned)?;
            }
        }
        self.write(obj, expected, audit).map_err(|e| match e {
            Error::Conflict { actual: 0 } => Error::NotFound,
            e => e,
        })
    }

    /// Delete an object, optionally only if it is still at `expected` version.
    pub fn delete<T: Resource>(
        &mut self,
        name: &str,
        expected: Option<Revision>,
        audit: Audit,
    ) -> Result<Revision, Error> {
        check_audit(&audit)?;
        let actual = self.mod_rev(T::KIND, name)?;
        let expected = expected.unwrap_or(actual);
        if expected != actual {
            return Err(Error::Conflict { actual });
        }
        let rev = self.apply_write(
            Command::Cas {
                key: key(T::KIND, name),
                expected_mod_rev: expected,
                value: None,
            },
            &audit,
        )?;
        Ok(rev)
    }

    /// Bind Pod `pod_name` to Node `node_name` atomically.
    ///
    /// The caller passes the versions it saw in its snapshot. One store `Txn` checks both
    /// the Pod's and the Node's version, sets `spec.nodeName` on the Pod and rewrites the
    /// Node unchanged so its version moves. A second bind from the same snapshot therefore
    /// fails with [`Error::Conflict`] on the Node, even for a different Pod, and a failed
    /// bind writes nothing. Both objects land in one revision, so a watcher sees the Pod
    /// and the Node events together.
    ///
    /// Design choice (hypothesis: simpler than a generic multi-object CAS API): a
    /// dedicated operation needs no new public write type, and the store's `Txn` already
    /// carries the atomicity. Verify by reading `bind_*` tests in `tests/api.rs`.
    ///
    /// `Conflict.actual` is the version of the object that mismatched (Pod checked first).
    /// A Pod that already has a `nodeName` is a `Conflict` on the Pod's current version.
    pub fn bind(
        &mut self,
        pod_name: &str,
        expected_pod: Revision,
        node_name: &str,
        expected_node: Revision,
        audit: Audit,
    ) -> Result<Pod, Error> {
        check_audit(&audit)?;
        let (mut pod, ops) =
            self.reader()
                .bind_ops(pod_name, expected_pod, node_name, expected_node, None)?;
        let rev = self.apply_write(Command::Txn { ops: ops.to_vec() }, &audit)?;
        pod.metadata.resource_version = rev;
        Ok(pod)
    }

    pub fn reader(&self) -> Reader<'_> {
        Reader::with_archived(self.store(), self.store.segment())
    }

    /// The policy snapshot built from the stored `Role`/`Binding` objects
    /// at the current revision (see [`Reader::policy_snapshot`]).
    pub fn policy_snapshot(&self) -> Result<PolicySnapshot, Error> {
        self.reader().policy_snapshot(None)
    }

    /// Seed the default Roles/Bindings (docs/rbac.md §5) if this store is
    /// fresh: revision 0, never written. Returns whether the seed landed.
    /// Exactly once and never resurrected: a store that has ever been
    /// written — including one whose seeded policy an operator deleted,
    /// and a pre-RBAC store with objects but no policy — is not seeded,
    /// on any restart; upgrading such a cluster is `admin` applying the
    /// seeded manifests by hand. The seed is one atomic transaction, so
    /// there is no partial-seed state. The audit actor is the system
    /// identity the host seeds as (conventionally `admin`).
    pub fn seed_policy(&mut self, audit: Audit) -> Result<bool, Error> {
        check_audit(&audit)?;
        if self.current_revision() != 0 {
            return Ok(false);
        }
        self.apply_write(Command::Txn { ops: seed_ops() }, &audit)?;
        Ok(true)
    }

    /// The revision that was current at wall-clock time `at_ms` (0 before the first write).
    pub fn revision_at_time(&self, at_ms: u64) -> Result<Revision, Error> {
        self.reader().revision_at_time(at_ms)
    }

    /// Read one object at `at` (latest when `None`).
    pub fn get<T: Resource>(&self, name: &str, at: Option<Revision>) -> Result<T, Error> {
        self.reader().get(name, at)
    }

    /// See [`Reader::list`].
    pub fn list<T: Resource>(&self, at: Option<Revision>) -> Result<(Vec<T>, Revision), Error> {
        self.reader().list(at)
    }

    /// Start a watch that delivers every write after `from_rev` (of `kind`, or all kinds).
    pub fn watch(&self, kind: Option<Kind>, from_rev: Revision) -> Result<Watch, Error> {
        self.reader().watch(kind, from_rev)
    }

    /// Deliver events after the cursor and advance it to the current revision.
    /// Denial audit records (fleetr#139) advance the revision without an
    /// event, so an all-kinds watch can see revision gaps where denials
    /// landed, as a kind-filtered watch already does.
    pub fn poll(&self, w: &mut Watch) -> Result<Vec<Event>, Error> {
        self.reader().poll(w)
    }

    /// Drop history before `rev`: reads and watches from older revisions get `TooOld`.
    pub fn compact(&mut self, rev: Revision) -> Result<(), Error> {
        // Through the AuditedStore, so records of the revisions this drops are archived
        // to the segment first; an IO error there leaves the store untouched.
        self.store
            .apply(Command::Compact { rev })
            .map_err(|e| Error::Io(e.to_string()))??;
        Ok(())
    }

    /// Current version of an object; `NotFound` if absent.
    fn mod_rev(&self, kind: Kind, name: &str) -> Result<Revision, Error> {
        Ok(self
            .store()
            .get(&key(kind, name), None)?
            .ok_or(Error::NotFound)?
            .mod_rev)
    }

    fn write<T: Resource>(
        &mut self,
        mut obj: T,
        expected: Revision,
        audit: Audit,
    ) -> Result<T, Error> {
        check_audit(&audit)?;
        obj.check().map_err(Error::Invalid)?;
        let name = obj.meta().name.clone();
        // The incarnation's create revision: this write's revision on create, the
        // stored one on update. A submitted value is never trusted.
        let stored_create_rev = if expected == 0 {
            None
        } else {
            self.store()
                .get(&key(T::KIND, &name), None)?
                .map(|kv| kv.create_rev)
        };
        // Stored with version 0 so the bytes do not depend on the revision they land at.
        obj.meta_mut().resource_version = 0;
        obj.meta_mut().create_revision = 0;
        obj.meta_mut().uid.clear();
        let rev = self.apply_write(
            Command::Cas {
                key: key(T::KIND, &name),
                expected_mod_rev: expected,
                value: Some(to_canonical_json(&obj).into_bytes()),
            },
            &audit,
        )?;
        obj.meta_mut().resource_version = rev;
        obj.meta_mut().create_revision = stored_create_rev.unwrap_or(rev);
        obj.meta_mut().fill_uid(T::KIND);
        Ok(obj)
    }

    /// Apply a write stamped with the host time and the audit metadata.
    fn apply_write(&mut self, cmd: Command, audit: &Audit) -> Result<Revision, Error> {
        Ok(self
            .store
            .apply(Command::Audited {
                actor: audit.actor.clone(),
                reason: audit.reason.clone(),
                cmd: Box::new(Command::Stamped {
                    at_ms: self.now_ms,
                    cmd: Box::new(cmd),
                }),
            })
            .map_err(|e| Error::Io(e.to_string()))??)
    }
}

/// Read-only access to a store: point reads, lists, time travel and watches. [`Api`] wraps
/// its own store in one; a replicated member's store is read through [`Reader::new`].
#[derive(Clone, Copy)]
pub struct Reader<'a> {
    store: &'a Store,
    /// The host's audit segment holding records of compacted revisions (`None` when
    /// the host keeps none, as on a replicated member read through [`Reader::new`]).
    /// Queried with a revision range narrowed to the archived window, so a
    /// file-backed segment reads only the frames that can match.
    archived: Option<&'a dyn AuditSegment>,
}

impl<'a> Reader<'a> {
    pub fn new(store: &'a Store) -> Self {
        Reader {
            store,
            archived: None,
        }
    }

    /// A Reader that also answers audit queries from `segment`, the host's audit
    /// segment holding records of compacted revisions.
    pub fn with_archived(store: &'a Store, segment: &'a dyn AuditSegment) -> Self {
        Reader {
            store,
            archived: Some(segment),
        }
    }

    /// Audit records matching `q` in revision order, archived records included.
    /// The segment is queried only for the archived part of `q`'s revision range
    /// (below the compacted revision; live records answer the rest), so the
    /// whole segment is never materialized for a bounded query.
    pub fn audit(&self, q: &AuditQuery) -> Result<Vec<AuditRecord>, Error> {
        let compacted = self.store.compacted_revision();
        let archived = match self.archived {
            Some(segment) if compacted > 0 && *q.revisions.start() < compacted => {
                let narrowed = AuditQuery {
                    revisions: *q.revisions.start()..=(*q.revisions.end()).min(compacted - 1),
                    ..q.clone()
                };
                segment
                    .query(&narrowed)
                    .map_err(|e| Error::Io(e.to_string()))?
            }
            _ => Vec::new(),
        };
        Ok(self.store.audit(&archived, q))
    }

    /// The two Txn ops of a bind of Pod `pod_name` to Node `node_name` and the bound Pod
    /// (its `resourceVersion` still 0, its `createRevision` and `uid` the stored
    /// ones), checked
    /// against the objects read at `at`. Shared by
    /// the local [`Api::bind`] and the replicated origin, which then submits the same ops
    /// as one CAS transaction, so the stored result is identical in both modes.
    pub(crate) fn bind_ops(
        &self,
        pod_name: &str,
        expected_pod: Revision,
        node_name: &str,
        expected_node: Revision,
        at: Option<Revision>,
    ) -> Result<(Pod, [TxnOp; 2]), Error> {
        let pod_key = key(Kind::Pod, pod_name);
        let node_key = key(Kind::Node, node_name);
        let pod_kv = self.store.get(&pod_key, at)?.ok_or(Error::NotFound)?;
        let node_kv = self.store.get(&node_key, at)?.ok_or(Error::NotFound)?;
        let mut pod: Pod = decode(&pod_kv.value, pod_kv.mod_rev, pod_kv.create_rev)?;
        if pod_kv.mod_rev != expected_pod || pod.spec.node_name.is_some() {
            return Err(Error::Conflict {
                actual: pod_kv.mod_rev,
            });
        }
        if node_kv.mod_rev != expected_node {
            return Err(Error::Conflict {
                actual: node_kv.mod_rev,
            });
        }
        pod.spec.node_name = Some(node_name.to_string());
        pod.check().map_err(Error::Invalid)?;
        let create_revision = pod.metadata.create_revision;
        let uid = std::mem::take(&mut pod.metadata.uid);
        pod.metadata.resource_version = 0;
        pod.metadata.create_revision = 0;
        let ops = [
            TxnOp {
                key: pod_key,
                expected_mod_rev: expected_pod,
                value: Some(to_canonical_json(&pod).into_bytes()),
            },
            TxnOp {
                key: node_key,
                expected_mod_rev: expected_node,
                // Same bytes: the write only moves the Node's version.
                value: Some(node_kv.value.clone()),
            },
        ];
        pod.metadata.create_revision = create_revision;
        pod.metadata.uid = uid;
        Ok((pod, ops))
    }

    /// The revision that was current at wall-clock time `at_ms` (0 before the first write).
    pub fn revision_at_time(&self, at_ms: u64) -> Result<Revision, Error> {
        Ok(self.store.revision_at_time(at_ms)?)
    }

    /// Read one object at `at` (latest when `None`).
    pub fn get<T: Resource>(&self, name: &str, at: Option<Revision>) -> Result<T, Error> {
        let kv = self
            .store
            .get(&key(T::KIND, name), at)?
            .ok_or(Error::NotFound)?;
        decode(&kv.value, kv.mod_rev, kv.create_rev)
    }

    /// All objects of `T`'s kind at `at` (latest when `None`), in name order, plus the
    /// revision they were read at (start a watch from it to follow changes).
    pub fn list<T: Resource>(&self, at: Option<Revision>) -> Result<(Vec<T>, Revision), Error> {
        let rev = at.unwrap_or(self.store.current_revision());
        let start = key(T::KIND, "");
        let mut end = start.clone();
        // `Kind/` -> `Kind0`: the first key after every `Kind/...` key.
        *end.last_mut().expect("prefix is non-empty") += 1;
        let objs = self
            .store
            .range(&start, &end, Some(rev))?
            .iter()
            .map(|kv| decode(&kv.value, kv.mod_rev, kv.create_rev))
            .collect::<Result<_, _>>()?;
        Ok((objs, rev))
    }

    /// The policy snapshot built from the stored `Role`/`Binding` objects
    /// at `at` (latest when `None`), tagged with the revision it was read
    /// at. An empty policy is a ready snapshot (default-deny except
    /// `admin`), not [`PolicySnapshot::Unready`]. More than
    /// [`MAX_POLICY_OBJECTS`] of either kind is [`Error::Corrupt`]:
    /// silently truncating policy could drop a revocation, so the caller
    /// fails closed (unready) and `admin` repairs by deleting objects.
    pub fn policy_snapshot(&self, at: Option<Revision>) -> Result<PolicySnapshot, Error> {
        let (roles, revision) = self.list::<Role>(at)?;
        let (bindings, _) = self.list::<Binding>(Some(revision))?;
        if roles.len() > MAX_POLICY_OBJECTS || bindings.len() > MAX_POLICY_OBJECTS {
            return Err(Error::Corrupt(format!(
                "policy has {} roles and {} bindings, over the {MAX_POLICY_OBJECTS} cap",
                roles.len(),
                bindings.len()
            )));
        }
        Ok(PolicySnapshot::Ready {
            revision,
            policy: Policy {
                roles: roles.iter().map(Role::to_policy_role).collect(),
                bindings: bindings.iter().map(Binding::to_policy_binding).collect(),
            },
        })
    }

    /// Start a watch that delivers every write after `from_rev` (of `kind`, or all kinds).
    pub fn watch(&self, kind: Option<Kind>, from_rev: Revision) -> Result<Watch, Error> {
        self.check_watch_rev(from_rev)?;
        Ok(Watch {
            kind,
            last: from_rev,
        })
    }

    /// Deliver events after the cursor and advance it to the current revision.
    /// Denial audit records (fleetr#139) advance the revision without an
    /// event, so an all-kinds watch can see revision gaps where denials
    /// landed, as a kind-filtered watch already does.
    pub fn poll(&self, w: &mut Watch) -> Result<Vec<Event>, Error> {
        self.check_watch_rev(w.last)?;
        let prefix = w.kind.map_or_else(Vec::new, |k| key(k, ""));
        let query = AuditQuery {
            key_prefix: prefix,
            // `w.last >= compacted`, so every record after it is still live.
            revisions: w.last.saturating_add(1)..=self.store.current_revision(),
            ..AuditQuery::default()
        };
        let mut out = Vec::new();
        for rec in self.store.audit(&[], &query) {
            // Denial records changed no object; audit queries surface them,
            // watch polls do not.
            if rec.op == AuditOp::Denied {
                continue;
            }
            // Keys not written through this layer (no `Kind/name` shape) are not resources.
            let Some((kind, name)) = split_key(&rec.key) else {
                continue;
            };
            let (event_type, object) = match rec.op {
                AuditOp::Denied => unreachable!("skipped above"),
                AuditOp::Delete => (EventType::Delete, None),
                AuditOp::Put => {
                    let kv = self
                        .store
                        .get(&rec.key, Some(rec.revision))?
                        .ok_or_else(|| {
                            Error::Corrupt(format!("no value at rev {}", rec.revision))
                        })?;
                    (
                        EventType::Put,
                        Some(canonical_at(kind, &kv.value, rec.revision, kv.create_rev)?),
                    )
                }
            };
            out.push(Event {
                rev: rec.revision,
                kind: Some(kind),
                name,
                event_type,
                object,
                audit: Audit {
                    actor: rec.actor,
                    reason: rec.reason,
                },
                denial: None,
            });
        }
        w.last = self.store.current_revision();
        Ok(out)
    }

    fn check_watch_rev(&self, rev: Revision) -> Result<(), Error> {
        if rev < self.store.compacted_revision() {
            return Err(Error::TooOld {
                compacted: self.store.compacted_revision(),
            });
        }
        if rev > self.store.current_revision() {
            return Err(Error::FutureRevision {
                current: self.store.current_revision(),
            });
        }
        Ok(())
    }
}

/// Check that `value` is the canonical stored form of the `name` object of kind `T`:
/// parses, passes `check()`, carries `name`, and has `resourceVersion` and
/// `createRevision` 0 and an empty `uid` (all three are filled from the store on
/// reads, never stored).
fn check_stored<T: Resource>(name: &str, value: &[u8]) -> Result<(), Error> {
    let s = std::str::from_utf8(value).map_err(|e| Error::Rejected(format!("value: {e}")))?;
    let obj: T = from_json(s).map_err(|e| Error::Rejected(format!("value: {e}")))?;
    obj.check().map_err(Error::Invalid)?;
    if obj.meta().name != name {
        return Err(Error::Rejected(format!(
            "metadata.name {:?} does not match key name {name:?}",
            obj.meta().name
        )));
    }
    if obj.meta().resource_version != 0 {
        return Err(Error::Rejected(
            "stored resourceVersion must be 0".to_string(),
        ));
    }
    if obj.meta().create_revision != 0 {
        return Err(Error::Rejected(
            "stored createRevision must be 0".to_string(),
        ));
    }
    if !obj.meta().uid.is_empty() {
        return Err(Error::Rejected("stored uid must be empty".to_string()));
    }
    Ok(())
}

/// Validate a write's key and value the way [`crate::cluster::Write::put`] would have at
/// the origin. `value: None` (a delete) only needs a well-formed key.
pub(crate) fn check_write(key: &[u8], value: Option<&[u8]>) -> Result<(), Error> {
    let (kind, name) = split_key(key)
        .ok_or_else(|| Error::Rejected("key is not Kind/name of a known kind".to_string()))?;
    let Some(value) = value else {
        return Ok(());
    };
    match kind {
        Kind::Node => check_stored::<Node>(&name, value),
        Kind::Pod => check_stored::<Pod>(&name, value),
        Kind::Deployment => check_stored::<Deployment>(&name, value),
        Kind::Service => check_stored::<Service>(&name, value),
        Kind::Ingress => check_stored::<Ingress>(&name, value),
        Kind::Lease => check_stored::<Lease>(&name, value),
        Kind::Volume => check_stored::<Volume>(&name, value),
        Kind::VolumeClaim => check_stored::<VolumeClaim>(&name, value),
        Kind::Role => check_stored::<Role>(&name, value),
        Kind::Binding => check_stored::<Binding>(&name, value),
    }
}

/// The audit check every write runs first: the actor must be non-empty
/// (after trimming), else [`Error::MissingActor`]. Exported so dry-run
/// callers refuse exactly what a real write would, without mirroring the
/// rule.
pub fn check_audit(a: &Audit) -> Result<(), Error> {
    if a.actor.trim().is_empty() {
        return Err(Error::MissingActor);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_key_maps_to_invalid_not_conflict() {
        let e = Error::from(StoreError::DuplicateKey {
            key: b"Pod/web".to_vec(),
        });
        assert_eq!(
            e,
            Error::Invalid(vec![ValidationError {
                path: "txn".to_string(),
                reason: Reason::Duplicate("Pod/web".to_string()),
            }])
        );
    }
}
