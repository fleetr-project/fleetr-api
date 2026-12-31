//! One API member of a replicated cluster: follower-to-leader write forwarding and
//! linearizable reads.
//!
//! Sans-IO: a [`Member`] wraps a store [`Replica`] and is driven by the host with
//! [`Member::tick`] and [`Member::receive`]; it returns [`Envelope`]s to send and the
//! client requests that completed. It opens no sockets and reads no clock.
//!
//! Writes. A client submits a [`Write`] at any member (the origin). The origin sends it to
//! the leader it knows (or proposes it itself when it is the leader) and re-sends it every
//! [`RETRY_TICKS`] ticks to whoever is leader then, until a result comes back. So a write
//! may be proposed more than once, for example when the leader crashes after replicating
//! it but before replying.
//!
//! Expiry. The origin does not retry forever. A write that has no result
//! [`WRITE_EXPIRY_TICKS`] ticks after [`Member::submit`] is dropped from the pending set
//! and completed with [`Error::Expired`]; at most [`MAX_PENDING_WRITES`] writes wait at
//! once, and a submit beyond that completes at once with the same error. The guarantee is
//! deliberately weak, like [`Error::OutcomeUnknown`]: `Expired` means "outcome unknown,
//! re-read the object", not "definitely not applied". A copy that was already forwarded
//! (or proposed by a leader) before the deadline can still commit afterwards. CAS bounds
//! the damage: a client that re-reads and retries with the version it saw either finds
//! its write applied or fails the CAS if the version moved. A write that was never sent
//! (no leader the whole time) or that overflowed the cap cannot apply later.
//!
//! Exactly-once application. Every write is a store CAS on the version it replaces, so
//! `(key, expected version)` is the write's idempotency key: once one copy applies, the
//! key's version moves and every other copy fails its CAS. A copy that fails is checked
//! against the store history: if the write that replaced `expected` carries the same
//! value, actor and reason, it was this write and its revision is returned instead of the
//! conflict. A proposal whose log index was taken over by another leader is resolved the
//! same way, or left to the origin's retry.
//!
//! A bind ([`Write::bind`]) is the one two-key write: a store `Txn` that CAS-checks a Pod
//! and a Node and rewrites both in one revision. Its idempotency key is the pair of
//! `(key, expected version)`; the duplicate check requires both keys to have moved from
//! their expected versions at the same revision with the write's values, so a lookalike
//! single-key write of the Pod is not mistaken for it.
//!
//! Field ownership is re-checked at the leader, like RBAC: before proposing, the leader
//! re-merges a value-carrying write against the stored object at the version it replaces
//! (a create's status is reset, a spec write carries the stored status, a status write
//! carries the stored spec and metadata, immutable fields are rejected), then strips
//! server-owned status fields the writer may not set. The origin's merge is therefore
//! advisory; a member that skips it cannot forge or erase another object's status. An
//! honestly merged write re-merges byte-identically, so duplicate detection is unchanged.
//! A bind is re-merged the same way: the leader rebuilds it from the stored objects
//! (the stored Pod with only `spec.nodeName` set to the bound Node, the stored Node
//! bytes unchanged), so a crafted bind cannot smuggle a forged Pod spec/status or a
//! server-owned Node field past the single-key checks, and a bind that would create
//! either key is rejected instead of landing its submitted values. A write whose
//! expected version no longer matches is left as submitted for the CAS and duplicate
//! check to resolve. A write the leader cannot judge yet is deferred instead of
//! proposed: one naming a version past the leader's applied revision, or any write
//! before the leader has committed an entry of its own term (its log may hold
//! unapplied prior-term entries), is dropped without a reply and the origin's retry
//! re-presents it once the leader has caught up (fleetr-api#143). The claimed RBAC
//! verb must also match the write's shape (value vs delete, create vs update vs
//! status vs bind), so holding one verb cannot authorize a different operation
//! submitted under that claim (fleetr-api#144).
//!
//! shortcut: only CAS writes are idempotent; a blind write (Put without a precondition)
//! would need a replicated dedupe table keyed by a client request id in fleetr-store. All
//! API writes are CAS today, so none is needed yet.
//!
//! Linearizable reads. [`Member::read`] asks the leader for a ReadIndex (Raft confirms
//! leadership with a quorum first), waits until the local store has applied that index,
//! and returns the store revision it may read at. A deposed or partitioned leader cannot
//! gather the quorum, so it cannot serve a stale linearizable read. Reads expire like
//! writes: one the leader never answers is dropped [`READ_EXPIRY_TICKS`] ticks after
//! [`Member::read`] and completed with [`Error::Expired`], at most
//! [`MAX_PENDING_READS`] wait at once, and a late leader answer for an expired read is
//! ignored. Expiry never yields a revision, so it can never be mistaken for a completed
//! read; the client simply retries.
//!
//! Denial audit. A coalesced denial record is retained by its origin member until the
//! leader acknowledges it as applied (or a bounded retry budget expires): it is
//! re-forwarded when the known leader changes and every [`RETRY_TICKS`] ticks otherwise,
//! so a leader that steps down before proposing it does not lose it. Each record carries
//! a stable origin id; the leader dedupes on it and acks a duplicate instead of proposing
//! it again, and before a re-forward the origin checks its own audit log for the record
//! (an earlier copy may have committed under a previous leader whose ack never arrived).
//! A duplicate re-forwarded to a *new* leader, which holds no dedupe entry for it, is
//! likewise acked from that leader's audit log (bounded by the origin's queue-time
//! revision floor carried in the forward), so a retried record is recorded once.
//! Retention is bounded by [`DENIAL_CAP_PER_WINDOW`]; overflow and budget expiry
//! are dropped and counted in [`Member::denial_dropped`].

use crate::api::{
    check_audit, check_write, key, remerge_stored_value, seed_ops, split_key, Audit, Error,
    Reader as ApiReader, Resource, UpdateKind,
};
use crate::policy::{
    escalation_denial, evaluate, may_set_server_owned_field, seeded_policy, Decision,
    DenialCoalescer, DenialRecord, PolicyKind, PolicySnapshot, PolicyWrite,
    Request as PolicyRequest, Verb, DENIAL_CAP_PER_WINDOW, DENIAL_WINDOW_MS,
};
use crate::types::Kind;
use crate::types::{from_json, to_canonical_json, Binding, Node, Pod, Role as RoleObj, Service};
use fleetr_raft::{ConfChange, Index, Input, Message, NodeId, Role, Term};
use fleetr_store::replica::{Ready, Replica, Wal};
use fleetr_store::{
    AuditQuery, AuditSegment, Command, DenialAudit, MemAudit, Revision, Store, TxnOp,
};
use std::collections::BTreeMap;
use std::io;

/// A request id: the origin's incarnation (see [`Member::new`]) and a sequence number.
/// Unique per origin across restarts, so a late reply to a request of an earlier run can
/// never complete a new one.
pub type ReqId = (u64, u64);

/// Ticks the origin waits for a reply before re-sending a request to the current leader.
pub const RETRY_TICKS: u64 = 10;

/// Ticks after submit at which an unanswered write is abandoned with [`Error::Expired`].
///
/// Assumes the host ticks every 50 ms (the `fleetr server` default in
/// `fleetr/src/server.rs`, checked by the reviewer), so 600 ticks is about 30 s: longer
/// than the HTTP layer's 10 s `CLUSTER_TIMEOUT` (so a client is never told "applied" for a
/// write that already expired) and long enough to ride out a leader election.
pub const WRITE_EXPIRY_TICKS: u64 = 600;

/// Most writes an origin keeps pending; further submits fail at once with
/// [`Error::Expired`] instead of queueing.
pub const MAX_PENDING_WRITES: usize = 1024;

/// Ticks after [`Member::read`] at which an unanswered linearizable read is
/// abandoned with [`Error::Expired`]. The same horizon as writes: long enough
/// to ride out a leader election, and past the HTTP layer's timeout, so the
/// entry is reclaimed even when the client that asked has already given up.
pub const READ_EXPIRY_TICKS: u64 = WRITE_EXPIRY_TICKS;

/// Most linearizable reads an origin keeps pending; further reads fail at
/// once with [`Error::Expired`] instead of queueing.
pub const MAX_PENDING_READS: usize = 1024;

/// Most times an origin forwards one denial-audit record to a leader
/// before giving up and counting it dropped. Re-forwards happen on a
/// leader change and every [`RETRY_TICKS`] ticks, so this rides out
/// sustained leader churn but never retries forever. A record still
/// waiting for a first known leader consumes no attempts.
pub const DENIAL_MAX_ATTEMPTS: u32 = 60;

/// Whether RBAC evaluation (docs/rbac.md section 5, landing step 2)
/// denies or only records would-deny decisions. The default is
/// [`RbacMode::LogOnly`]: the hard-coded HTTP matrix stays authoritative
/// and the new evaluation is compared against real traffic, so existing
/// clusters keep working until startup seeds policy and turns
/// enforcement on (fleetr#138); Role/Binding resources, seeding, and the
/// escalation guard landed in fleetr-api#80.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RbacMode {
    #[default]
    LogOnly,
    Enforce,
}

/// A CAS write of one key, as submitted by a client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Write {
    pub key: Vec<u8>,
    /// The key's current version; 0 means it must not exist.
    pub expected: Revision,
    /// New value, or `None` to delete.
    pub value: Option<Vec<u8>>,
    pub audit: Audit,
    /// Wall-clock ms the origin host stamped the write with.
    pub at_ms: u64,
    /// A revision at which the write had not applied yet (set by [`Member::submit`]); the
    /// duplicate check only looks at later revisions.
    pub floor: Revision,
    /// A second key written in the same revision (a bind rewrites its Node), or `None`.
    /// With it the write is a two-key store `Txn`: both CAS checks hold or neither key
    /// changes.
    pub also: Option<Also>,
    /// The API operation this write came from, for leader-side RBAC
    /// re-evaluation (fleetr-api#79): a CAS put alone cannot distinguish
    /// `update` from `status`, and the leader, not the origin, decides.
    pub verb: Verb,
}

/// The second key of a two-key [`Write`] (see [`Write::bind`]); same meaning as the
/// `key`/`expected`/`value` of the write itself, except the value is never a delete.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Also {
    pub key: Vec<u8>,
    pub expected: Revision,
    pub value: Vec<u8>,
}

impl Write {
    /// Create or replace `obj`; its `resourceVersion` is the CAS precondition (0 = create).
    /// The verb is derived (`create` for version 0, else `update`); use
    /// [`Write::put_as`] for a status write.
    pub fn put<T: Resource>(obj: T, audit: Audit, at_ms: u64) -> Result<Write, Error> {
        let verb = if obj.meta().resource_version == 0 {
            Verb::Create
        } else {
            Verb::Update
        };
        Write::put_as(verb, obj, audit, at_ms)
    }

    /// Like [`Write::put`], with the operation named explicitly.
    pub fn put_as<T: Resource>(
        verb: Verb,
        mut obj: T,
        audit: Audit,
        at_ms: u64,
    ) -> Result<Write, Error> {
        check_audit(&audit)?;
        obj.check().map_err(Error::Invalid)?;
        let expected = obj.meta().resource_version;
        // Stored with version 0 so the bytes do not depend on the revision they land at.
        obj.meta_mut().resource_version = 0;
        obj.meta_mut().create_revision = 0;
        obj.meta_mut().uid.clear();
        Ok(Write {
            key: key(T::KIND, &obj.meta().name),
            expected,
            value: Some(to_canonical_json(&obj).into_bytes()),
            audit,
            at_ms,
            floor: 0,
            also: None,
            verb,
        })
    }

    /// Bind a Pod to a Node: the two ops of [`crate::api::Reader::bind_ops`] (Pod first)
    /// as one atomic write, so the Pod's and the Node's versions both move in one
    /// revision or the write fails without a trace.
    pub(crate) fn bind(ops: [TxnOp; 2], audit: Audit, at_ms: u64) -> Result<Write, Error> {
        check_audit(&audit)?;
        let [pod, node] = ops;
        let (Some(_), Some(node_value)) = (&pod.value, node.value) else {
            return Err(Error::Rejected("a bind writes both objects".to_string()));
        };
        Ok(Write {
            key: pod.key,
            expected: pod.expected_mod_rev,
            value: pod.value,
            audit,
            at_ms,
            floor: 0,
            also: Some(Also {
                key: node.key,
                expected: node.expected_mod_rev,
                value: node_value,
            }),
            verb: Verb::Bind,
        })
    }

    /// Delete the object `name` of `T`'s kind if it is still at version `expected`.
    pub fn delete<T: Resource>(
        name: &str,
        expected: Revision,
        audit: Audit,
        at_ms: u64,
    ) -> Result<Write, Error> {
        check_audit(&audit)?;
        Ok(Write {
            key: key(T::KIND, name),
            expected,
            value: None,
            audit,
            at_ms,
            floor: 0,
            also: None,
            verb: Verb::Delete,
        })
    }

    fn command(&self) -> Command {
        let cmd = match &self.also {
            None => Command::Cas {
                key: self.key.clone(),
                expected_mod_rev: self.expected,
                value: self.value.clone(),
            },
            Some(a) => Command::Txn {
                ops: vec![
                    TxnOp {
                        key: self.key.clone(),
                        expected_mod_rev: self.expected,
                        value: self.value.clone(),
                    },
                    TxnOp {
                        key: a.key.clone(),
                        expected_mod_rev: a.expected,
                        value: Some(a.value.clone()),
                    },
                ],
            },
        };
        Command::Audited {
            actor: self.audit.actor.clone(),
            reason: self.audit.reason.clone(),
            cmd: Box::new(Command::Stamped {
                at_ms: self.at_ms,
                cmd: Box::new(cmd),
            }),
        }
    }
}

/// The claimed verb must match the write's shape (fleetr-api#144):
/// leader-side RBAC evaluates the claimed verb, so without this check
/// holding one verb (say `get`) would authorize a differently shaped
/// operation (an update) submitted under that claim. The honest
/// constructors only build consistent shapes: a value at version 0 is
/// a create, a value at a stored version is an update or a status
/// write, no value is a delete, and a second key is a bind — and only
/// a bind carries one.
fn check_verb_shape(write: &Write) -> Result<(), Error> {
    let consistent = if write.also.is_some() {
        write.verb == Verb::Bind
    } else {
        match (&write.value, write.expected) {
            (Some(_), 0) => write.verb == Verb::Create,
            (Some(_), _) => matches!(write.verb, Verb::Update | Verb::Status),
            (None, _) => write.verb == Verb::Delete,
        }
    };
    if consistent {
        Ok(())
    } else {
        Err(Error::Rejected(format!(
            "verb {} does not match the write shape",
            write.verb.as_str()
        )))
    }
}

/// A message between members. The host delivers it to `to`; it may drop or reorder it.
/// [`Envelope::encode`] and [`Envelope::decode`] give it a wire form for the transport.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub from: NodeId,
    pub to: NodeId,
    pub body: Body,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body {
    Raft(Message),
    /// Origin -> leader: propose this write.
    Forward {
        req: ReqId,
        write: Write,
    },
    /// Leader -> origin: the write's outcome.
    Written {
        req: ReqId,
        result: Result<Revision, Error>,
    },
    /// Origin -> leader: confirm leadership and return a read index.
    ReadIndex {
        req: ReqId,
    },
    /// Leader -> origin: serve the read after applying `index`; `None` = not a confirmed
    /// leader, try again.
    ReadAt {
        req: ReqId,
        index: Option<Index>,
    },
    /// Denying member -> leader: record this coalesced RBAC denial in audit
    /// (fleetr#139). A system write, not subject to RBAC. `id` is the
    /// origin's stable per-record id (its incarnation and a sequence
    /// number): the leader dedupes on `(origin, id)` and answers with
    /// [`Body::DenialAck`]. `floor` is the origin's store revision when
    /// the record was queued: a leader with no dedupe entry for the id
    /// (it was proposed by a previous leader) checks its audit log past
    /// `floor` for the exact record and acks instead of re-proposing.
    /// `(0, 0)` is the legacy form from a peer that predates the id; it
    /// is proposed without dedupe or ack, as before.
    DenialAudit {
        id: ReqId,
        record: DenialRecord,
        at_ms: u64,
        floor: Revision,
    },
    /// Leader -> denying member: the denial record `id` is settled.
    /// `recorded` is true once the record has applied (committed) at the
    /// leader, false when the leader refused it for good (malformed, or
    /// over the per-peer cap; the drop is counted at the leader). Either
    /// way the origin stops retaining and re-forwarding it.
    DenialAck {
        id: ReqId,
        recorded: bool,
    },
    /// Member -> leader: this member failed to install or apply the
    /// Raft snapshot at `snapshot_index` (fleetr#248), so its snapshot
    /// state is inconsistent with the leader's. No reply; the leader
    /// records it for its self-healing monitor and clears it once the
    /// member proves it holds that index (see
    /// [`Member::snapshot_inconsistent_at`]).
    PeerHealth {
        snapshot_index: Index,
    },
}

/// Why bytes are not an [`Envelope`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    Truncated,
    BadTag(u8),
    TrailingBytes,
    /// A string field is not UTF-8.
    BadUtf8,
    /// The embedded Raft message is malformed.
    Raft(fleetr_raft::DecodeError),
    /// The embedded error value is malformed.
    BadError(String),
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DecodeError::Truncated => write!(f, "truncated envelope"),
            DecodeError::BadTag(t) => write!(f, "unknown tag {t} in envelope"),
            DecodeError::TrailingBytes => write!(f, "trailing bytes after envelope"),
            DecodeError::BadUtf8 => write!(f, "string in envelope is not UTF-8"),
            DecodeError::Raft(e) => write!(f, "bad raft message in envelope: {e}"),
            DecodeError::BadError(e) => write!(f, "bad error value in envelope: {e}"),
        }
    }
}

impl std::error::Error for DecodeError {}

const T_RAFT: u8 = 0;
const T_FORWARD: u8 = 1;
const T_WRITTEN: u8 = 2;
const T_READ_INDEX: u8 = 3;
const T_READ_AT: u8 = 4;
/// Forward carrying the write's RBAC verb; the older `T_FORWARD` form
/// (no verb byte) still decodes, with the verb derived.
const T_FORWARD_VERB: u8 = 5;
/// A coalesced denial audit record for the leader to propose (fleetr#139).
const T_DENIAL_AUDIT: u8 = 6;
/// A peer-health report (snapshot install failure, fleetr#248).
const T_PEER_HEALTH: u8 = 7;
/// A denial audit record carrying its origin id; the older
/// `T_DENIAL_AUDIT` form (no id) still decodes, with id `(0, 0)`.
const T_DENIAL_AUDIT_ID: u8 = 8;
/// The leader's acknowledgement of a denial audit record.
const T_DENIAL_ACK: u8 = 9;

fn put_u64(b: &mut Vec<u8>, v: u64) {
    b.extend_from_slice(&v.to_be_bytes());
}

fn put_bytes(b: &mut Vec<u8>, v: &[u8]) {
    b.extend_from_slice(&(v.len() as u32).to_be_bytes());
    b.extend_from_slice(v);
}

fn put_opt(b: &mut Vec<u8>, v: Option<&[u8]>) {
    match v {
        None => b.push(0),
        Some(v) => {
            b.push(1);
            put_bytes(b, v);
        }
    }
}

fn verb_tag(verb: Verb) -> u8 {
    Verb::ALL.iter().position(|v| *v == verb).unwrap() as u8
}

fn verb_of(tag: u8) -> Result<Verb, DecodeError> {
    Verb::ALL
        .get(tag as usize)
        .copied()
        .ok_or(DecodeError::BadTag(tag))
}

fn kind_tag(kind: Option<PolicyKind>) -> u8 {
    kind.map_or(0, |k| {
        PolicyKind::ALL.iter().position(|x| *x == k).unwrap() as u8 + 1
    })
}

fn kind_of(tag: u8) -> Result<Option<PolicyKind>, DecodeError> {
    if tag == 0 {
        return Ok(None);
    }
    PolicyKind::ALL
        .get(tag as usize - 1)
        .copied()
        .map(Some)
        .ok_or(DecodeError::BadTag(tag))
}

fn put_req(b: &mut Vec<u8>, (inc, seq): ReqId) {
    put_u64(b, inc);
    put_u64(b, seq);
}

/// Big-endian reader over an envelope's bytes; every read is bounds-checked.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        if self.0.len() < n {
            return Err(DecodeError::Truncated);
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }
    fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.take(1)?[0])
    }
    fn u64(&mut self) -> Result<u64, DecodeError> {
        Ok(u64::from_be_bytes(
            self.take(8)?.try_into().expect("8 bytes"),
        ))
    }
    fn bytes(&mut self) -> Result<&'a [u8], DecodeError> {
        let n = u32::from_be_bytes(self.take(4)?.try_into().expect("4 bytes")) as usize;
        self.take(n)
    }
    fn string(&mut self) -> Result<String, DecodeError> {
        String::from_utf8(self.bytes()?.to_vec()).map_err(|_| DecodeError::BadUtf8)
    }
    fn opt(&mut self) -> Result<Option<&'a [u8]>, DecodeError> {
        match self.u8()? {
            0 => Ok(None),
            1 => self.bytes().map(Some),
            t => Err(DecodeError::BadTag(t)),
        }
    }
    fn opt_string(&mut self) -> Result<Option<String>, DecodeError> {
        (self.opt()?)
            .map(|b| String::from_utf8(b.to_vec()).map_err(|_| DecodeError::BadUtf8))
            .transpose()
    }
    fn req(&mut self) -> Result<ReqId, DecodeError> {
        Ok((self.u64()?, self.u64()?))
    }
}

impl Write {
    fn encode_into(&self, b: &mut Vec<u8>) {
        put_bytes(b, &self.key);
        put_u64(b, self.expected);
        put_opt(b, self.value.as_deref());
        put_bytes(b, self.audit.actor.as_bytes());
        put_opt(b, self.audit.reason.as_deref().map(str::as_bytes));
        put_u64(b, self.at_ms);
        put_u64(b, self.floor);
        match &self.also {
            None => b.push(0),
            Some(a) => {
                b.push(1);
                put_bytes(b, &a.key);
                put_u64(b, a.expected);
                put_bytes(b, &a.value);
            }
        }
        b.push(verb_tag(self.verb));
    }

    fn decode_from(r: &mut Reader, has_verb: bool) -> Result<Write, DecodeError> {
        let mut write = Write {
            key: r.bytes()?.to_vec(),
            expected: r.u64()?,
            value: r.opt()?.map(<[u8]>::to_vec),
            audit: Audit {
                actor: r.string()?,
                reason: r.opt_string()?,
            },
            at_ms: r.u64()?,
            floor: r.u64()?,
            also: match r.u8()? {
                0 => None,
                1 => Some(Also {
                    key: r.bytes()?.to_vec(),
                    expected: r.u64()?,
                    value: r.bytes()?.to_vec(),
                }),
                t => return Err(DecodeError::BadTag(t)),
            },
            verb: Verb::Update,
        };
        // A peer that predates the verb byte sends none (older tag), and
        // the verb is derived the way `Write::put` does.
        write.verb = if !has_verb {
            if write.also.is_some() {
                Verb::Bind
            } else if write.value.is_none() {
                Verb::Delete
            } else if write.expected == 0 {
                Verb::Create
            } else {
                Verb::Update
            }
        } else {
            verb_of(r.u8()?)?
        };
        Ok(write)
    }
}

impl Envelope {
    /// The wire form: big-endian fixed-width integers and length-prefixed byte strings.
    /// The Raft message inside uses `fleetr_raft::Message::encode`; a write's error value
    /// is its JSON (errors are rare and carry validation detail).
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::new();
        b.push(match &self.body {
            Body::Raft(_) => T_RAFT,
            Body::Forward { .. } => T_FORWARD_VERB,
            Body::Written { .. } => T_WRITTEN,
            Body::ReadIndex { .. } => T_READ_INDEX,
            Body::ReadAt { .. } => T_READ_AT,
            Body::DenialAudit { id, .. } => {
                if *id == (0, 0) {
                    T_DENIAL_AUDIT
                } else {
                    T_DENIAL_AUDIT_ID
                }
            }
            Body::DenialAck { .. } => T_DENIAL_ACK,
            Body::PeerHealth { .. } => T_PEER_HEALTH,
        });
        put_u64(&mut b, self.from);
        put_u64(&mut b, self.to);
        match &self.body {
            Body::Raft(m) => put_bytes(&mut b, &m.encode()),
            Body::Forward { req, write } => {
                put_req(&mut b, *req);
                write.encode_into(&mut b);
            }
            Body::Written { req, result } => {
                put_req(&mut b, *req);
                match result {
                    Ok(rev) => {
                        b.push(0);
                        put_u64(&mut b, *rev);
                    }
                    Err(e) => {
                        b.push(1);
                        let json = serde_json::to_vec(e).expect("errors always serialize");
                        put_bytes(&mut b, &json);
                    }
                }
            }
            Body::ReadIndex { req } => put_req(&mut b, *req),
            Body::ReadAt { req, index } => {
                put_req(&mut b, *req);
                match index {
                    None => b.push(0),
                    Some(i) => {
                        b.push(1);
                        put_u64(&mut b, *i);
                    }
                }
            }
            Body::DenialAudit {
                id,
                record,
                at_ms,
                floor,
            } => {
                if *id != (0, 0) {
                    put_req(&mut b, *id);
                    put_u64(&mut b, *floor);
                }
                put_bytes(&mut b, record.identity.as_bytes());
                b.push(verb_tag(record.verb));
                b.push(kind_tag(record.kind));
                put_opt(&mut b, record.name.as_deref().map(str::as_bytes));
                put_bytes(&mut b, record.reason.as_bytes());
                match record.policy_revision {
                    None => b.push(0),
                    Some(rev) => {
                        b.push(1);
                        put_u64(&mut b, rev);
                    }
                }
                put_u64(&mut b, record.count);
                put_u64(&mut b, *at_ms);
            }
            Body::PeerHealth { snapshot_index } => put_u64(&mut b, *snapshot_index),
            Body::DenialAck { id, recorded } => {
                put_req(&mut b, *id);
                b.push(u8::from(*recorded));
            }
        }
        b
    }

    /// Parse bytes from [`Envelope::encode`]. Never panics; any input that is not exactly
    /// one envelope is an error.
    pub fn decode(bytes: &[u8]) -> Result<Envelope, DecodeError> {
        let mut r = Reader(bytes);
        let tag = r.u8()?;
        let (from, to) = (r.u64()?, r.u64()?);
        let body = match tag {
            T_RAFT => Body::Raft(Message::decode(r.bytes()?).map_err(DecodeError::Raft)?),
            T_FORWARD | T_FORWARD_VERB => Body::Forward {
                req: r.req()?,
                write: Write::decode_from(&mut r, tag == T_FORWARD_VERB)?,
            },
            T_WRITTEN => {
                let req = r.req()?;
                let result = match r.u8()? {
                    0 => Ok(r.u64()?),
                    1 => Err(serde_json::from_slice(r.bytes()?)
                        .map_err(|e| DecodeError::BadError(e.to_string()))?),
                    t => return Err(DecodeError::BadTag(t)),
                };
                Body::Written { req, result }
            }
            T_READ_INDEX => Body::ReadIndex { req: r.req()? },
            T_READ_AT => {
                let req = r.req()?;
                let index = match r.u8()? {
                    0 => None,
                    1 => Some(r.u64()?),
                    t => return Err(DecodeError::BadTag(t)),
                };
                Body::ReadAt { req, index }
            }
            T_DENIAL_AUDIT | T_DENIAL_AUDIT_ID => Body::DenialAudit {
                id: if tag == T_DENIAL_AUDIT_ID {
                    r.req()?
                } else {
                    (0, 0)
                },
                floor: if tag == T_DENIAL_AUDIT_ID {
                    r.u64()?
                } else {
                    0
                },
                record: DenialRecord {
                    identity: r.string()?,
                    verb: verb_of(r.u8()?)?,
                    kind: kind_of(r.u8()?)?,
                    name: r.opt_string()?,
                    reason: r.string()?,
                    policy_revision: match r.u8()? {
                        0 => None,
                        1 => Some(r.u64()?),
                        t => return Err(DecodeError::BadTag(t)),
                    },
                    count: r.u64()?,
                },
                at_ms: r.u64()?,
            },
            T_PEER_HEALTH => Body::PeerHealth {
                snapshot_index: r.u64()?,
            },
            T_DENIAL_ACK => Body::DenialAck {
                id: r.req()?,
                recorded: match r.u8()? {
                    0 => false,
                    1 => true,
                    t => return Err(DecodeError::BadTag(t)),
                },
            },
            t => return Err(DecodeError::BadTag(t)),
        };
        if !r.0.is_empty() {
            return Err(DecodeError::TrailingBytes);
        }
        Ok(Envelope { from, to, body })
    }
}

/// What one call produced for the host.
#[derive(Debug, Default)]
pub struct Out {
    pub messages: Vec<Envelope>,
    /// Completed writes: the revision the write landed at, or why it was refused.
    pub writes: Vec<(ReqId, Result<Revision, Error>)>,
    /// Completed linearizable reads: a revision that includes every write acknowledged
    /// before the read was submitted (read the store at it,
    /// `Store::get(.., Some(rev))`), or [`Error::Expired`] when no leader answered
    /// within [`READ_EXPIRY_TICKS`] ticks (or too many reads were already pending).
    pub reads: Vec<(ReqId, Result<Revision, Error>)>,
}

struct PendingWrite {
    write: Write,
    /// Tick at which the write expires.
    deadline: u64,
    /// Tick of the last send; `None` = send at the next chance.
    sent: Option<u64>,
}

struct PendingRead {
    /// Tick at which the read expires.
    deadline: u64,
    sent: Option<u64>,
    /// Read index granted by the leader; the read completes once it is applied.
    index: Option<Index>,
}

/// A write this member proposed as leader.
struct Proposal {
    term: Term,
    origin: NodeId,
    req: ReqId,
    write: Write,
}

/// Most peers whose denial-audit rate the leader tracks at once; a record
/// from a further peer in the same window is dropped and counted, so the
/// tracking map itself stays bounded however many sender ids arrive.
const MAX_DENIAL_PEERS: usize = 64;

/// A coalesced denial record this member originated and still retains:
/// forwarded to the known leader, re-forwarded on a leader change or
/// after [`RETRY_TICKS`] ticks without an ack, and dropped (counted)
/// once [`DENIAL_MAX_ATTEMPTS`] forwards go unacknowledged.
struct PendingDenial {
    id: ReqId,
    record: DenialRecord,
    at_ms: u64,
    /// Store revision when queued; the audit-log check before a
    /// re-forward only looks at later revisions.
    floor: Revision,
    attempts: u32,
    /// Leader last forwarded to and the tick of that forward.
    sent: Option<(NodeId, u64)>,
}

/// A denial record this member proposed as leader, kept so a duplicate
/// forward of the same `(origin, id)` is acked instead of proposed
/// again, and so the ack goes out once the proposal applies.
struct DenialProposal {
    origin: NodeId,
    id: ReqId,
    record: DenialRecord,
    at_ms: u64,
    /// Store revision when first proposed; the audit-log confirmation
    /// for a stale proposal only looks at later revisions, so an
    /// identical record from an earlier window cannot ack this one.
    floor: Revision,
    index: Index,
    term: Term,
    acked: bool,
}

/// Most denial proposals a leader remembers for dedupe; the oldest
/// acknowledged entries are evicted first. An origin stops re-forwarding
/// once acked, so evicting an acked entry cannot double-record unless
/// its ack was lost and the origin retries after eviction — the
/// origin's audit-log check before a re-forward covers that.
const MAX_DENIAL_DEDUPE: usize = 1024;

/// One peer's denial-audit allowance in the current window (fleetr-api#89).
struct PeerDenialWindow {
    window_start_ms: u64,
    accepted: usize,
}

/// The store-side audit shape of a coalesced denial record.
fn denial_audit_of(record: &DenialRecord) -> DenialAudit {
    DenialAudit {
        verb: record.verb.as_str().to_string(),
        kind: record.kind.map(|k| k.as_str().to_string()),
        name: record.name.clone(),
        reason: record.reason.clone(),
        policy_revision: record.policy_revision,
        count: record.count,
    }
}

/// One API member: a store replica plus request routing. See the module docs.
pub struct Member<W: Wal, A: AuditSegment = MemAudit> {
    replica: Replica<W, A>,
    tick: u64,
    incarnation: u64,
    next_req: u64,
    next_ctx: u64,
    /// Origin side: requests submitted here and not completed yet.
    writes: BTreeMap<ReqId, PendingWrite>,
    reads: BTreeMap<ReqId, PendingRead>,
    /// Leader side: proposals by log index, and ReadIndex contexts.
    proposals: BTreeMap<Index, Proposal>,
    /// History compaction this leader proposed but has not applied yet
    /// ([`Member::compact_history`]); while set, further calls propose nothing.
    compaction: Option<Revision>,
    read_ctx: BTreeMap<u64, (NodeId, ReqId)>,
    /// RBAC mode + policy snapshot for leader-side write re-evaluation.
    rbac_mode: RbacMode,
    policy: PolicySnapshot,
    /// Refresh `policy` from the stored Role/Binding objects before
    /// evaluating a write (fleetr-api#80); off when the host installs a
    /// snapshot with [`Member::set_rbac`].
    policy_from_store: bool,
    /// A seeding proposal is in flight; cleared once the store is written
    /// or leadership is lost, so a later leader may retry on a still-fresh
    /// store (docs/rbac.md §5).
    seed_proposed: bool,
    /// Would-deny decisions recorded in log-only mode (newest last,
    /// capped); the host surfaces them for comparison with the matrix.
    would_deny: Vec<String>,
    /// Coalescer for write denials decided here as leader (fleetr#139);
    /// flushed on tick into denial audit proposals.
    denial_coalescer: DenialCoalescer,
    /// The coalescer's clock: the newest denied write's stamp, advanced by
    /// the assumed 50 ms tick (see [`WRITE_EXPIRY_TICKS`]).
    denial_now_ms: u64,
    /// Coalesced denial records originated here and not yet acknowledged
    /// by a leader. Bounded by [`DENIAL_CAP_PER_WINDOW`] on every push
    /// path (fleetr-api#89); overflow is dropped and counted.
    pending_denials: Vec<PendingDenial>,
    /// Denial records proposed here as leader, for dedupe and ack.
    denial_proposals: Vec<DenialProposal>,
    /// Denials dropped by the pending-queue bound and by the leader-side
    /// peer cap, on top of the coalescer's own drops.
    denial_overflow_dropped: u64,
    /// Leader side: denial-audit records accepted per peer in the current
    /// window, so one peer cannot flood the Raft log (fleetr-api#89).
    peer_denial_windows: BTreeMap<NodeId, PeerDenialWindow>,
    /// The peer cap's clock: advanced only by [`Member::tick`] (assumed
    /// 50 ms), never by a timestamp a peer supplies, so a forged `at_ms`
    /// cannot reset a peer's window early.
    peer_denial_now_ms: u64,
    /// Leader side: peers that reported a snapshot install/apply
    /// failure (fleetr#248), by the snapshot index they failed on.
    /// Only current members are recorded, so the map is bounded by
    /// the membership; an entry clears once the peer proves it holds
    /// that index (a successful `AppendResp` or a done `SnapshotResp`
    /// at or past it), never on a timer.
    snapshot_inconsistent: BTreeMap<NodeId, Index>,
}

/// A leader write denial: the 403 message plus the fields the denial audit
/// record carries (fleetr#139).
struct WriteDenial {
    message: String,
    identity: String,
    verb: Verb,
    kind: Option<PolicyKind>,
    name: Option<String>,
    reason: String,
}

impl<W: Wal, A: AuditSegment> Member<W, A> {
    /// `incarnation` must differ on every start of this member, e.g. the boot wall-clock
    /// time in ms; it keeps request ids unique across restarts.
    pub fn new(replica: Replica<W, A>, incarnation: u64) -> Self {
        Member {
            replica,
            tick: 0,
            incarnation,
            next_req: 0,
            next_ctx: 0,
            writes: BTreeMap::new(),
            reads: BTreeMap::new(),
            proposals: BTreeMap::new(),
            compaction: None,
            read_ctx: BTreeMap::new(),
            rbac_mode: RbacMode::default(),
            policy: PolicySnapshot::Ready {
                revision: 0,
                policy: seeded_policy(),
            },
            policy_from_store: false,
            seed_proposed: false,
            would_deny: Vec::new(),
            denial_coalescer: DenialCoalescer::new(),
            denial_now_ms: 0,
            pending_denials: Vec::new(),
            denial_proposals: Vec::new(),
            denial_overflow_dropped: 0,
            peer_denial_windows: BTreeMap::new(),
            peer_denial_now_ms: 0,
            snapshot_inconsistent: BTreeMap::new(),
        }
    }

    /// Set the RBAC mode and the policy snapshot this member evaluates
    /// forwarded writes against when it is leader. The host owns snapshot
    /// freshness in this mode; [`Member::set_rbac_from_store`] instead
    /// refreshes from the stored Role/Binding objects (fleetr-api#80).
    /// The default is log-only against the seeded policy.
    pub fn set_rbac(&mut self, mode: RbacMode, policy: PolicySnapshot) {
        self.rbac_mode = mode;
        self.policy = policy;
        self.policy_from_store = false;
    }

    /// Evaluate against the stored `Role`/`Binding` objects
    /// (fleetr-api#80): the snapshot is refreshed from the local store at
    /// its applied revision before a leader evaluates a write, so a
    /// binding change takes effect without restart and an acknowledged
    /// revocation cannot still allow a write (docs/rbac.md §3). Starts
    /// [`PolicySnapshot::Unready`] until the first refresh; a snapshot
    /// that fails to build (corrupt or over-cap policy) also fails
    /// closed as unready, which `admin` can still repair through.
    pub fn set_rbac_from_store(&mut self, mode: RbacMode) {
        self.rbac_mode = mode;
        self.policy = PolicySnapshot::Unready;
        self.policy_from_store = true;
        self.refresh_policy();
    }

    /// Refresh the store-backed snapshot if the store has moved past it.
    fn refresh_policy(&mut self) {
        if !self.policy_from_store {
            return;
        }
        let current = self.store().current_revision();
        if self.policy.revision() == Some(current) {
            return;
        }
        self.policy = ApiReader::new(self.store())
            .policy_snapshot(None)
            .unwrap_or(PolicySnapshot::Unready);
    }

    /// Propose seeding the default Roles/Bindings (docs/rbac.md §5) if
    /// this member is leader and the store is fresh (revision 0, never
    /// written): one atomic transaction, exactly once, never resurrected
    /// after an operator deletes the seeded policy. A non-leader, a
    /// written store, and a seed already in flight propose nothing and
    /// return an empty [`Out`], so the host may call this every tick
    /// during cluster formation; if the proposal does not commit, the
    /// next leader retries against the still-fresh store. There is no
    /// completion reply: the seed has landed once the store revision
    /// moves past 0. Startup wiring (when to call, enforcement gate) is
    /// fleetr#138.
    pub fn seed_policy_if_empty(&mut self, audit: &Audit, at_ms: u64) -> io::Result<Out> {
        let mut out = Out::default();
        if self.replica.node().role() != Role::Leader {
            self.seed_proposed = false;
            return Ok(out);
        }
        if self.seed_proposed || self.store().current_revision() != 0 {
            return Ok(out);
        }
        if check_audit(audit).is_err() {
            return Ok(out);
        }
        let cmd = Command::Audited {
            actor: audit.actor.clone(),
            reason: audit.reason.clone(),
            cmd: Box::new(Command::Stamped {
                at_ms,
                cmd: Box::new(Command::Txn { ops: seed_ops() }),
            }),
        };
        let ready = self.replica.propose(&cmd)?;
        if ready.proposed.is_some() {
            self.seed_proposed = true;
        }
        self.absorb(ready, &mut out);
        Ok(out)
    }

    pub fn rbac_mode(&self) -> RbacMode {
        self.rbac_mode
    }

    /// Would-deny decisions recorded in log-only mode.
    pub fn would_deny(&self) -> &[String] {
        &self.would_deny
    }

    pub fn id(&self) -> NodeId {
        self.replica.node().id()
    }
    pub fn replica(&self) -> &Replica<W, A> {
        &self.replica
    }
    /// The local store. Reading it directly is fast but may be stale; use [`Member::read`]
    /// for a linearizable revision.
    pub fn store(&self) -> &Store {
        self.replica.store()
    }
    /// The snapshot index `peer` reported failing to install or
    /// apply (fleetr#248), if that report is still outstanding: the
    /// peer has not since proven it holds that index. `None` means
    /// no outstanding report, never a fabricated healthy claim about
    /// a peer that simply never reported.
    pub fn snapshot_inconsistent_at(&self, peer: NodeId) -> Option<Index> {
        self.snapshot_inconsistent.get(&peer).copied()
    }
    /// Give the replica back, e.g. to take its WAL after a simulated crash.
    pub fn into_replica(self) -> Replica<W, A> {
        self.replica
    }

    /// Submit a write; its outcome comes back in a later [`Out::writes`].
    pub fn submit(&mut self, mut write: Write) -> io::Result<(ReqId, Out)> {
        write.floor = self.store().current_revision();
        let req = self.new_req();
        let mut out = Out::default();
        if self.writes.len() >= MAX_PENDING_WRITES {
            out.writes.push((req, Err(Error::Expired)));
            return Ok((req, out));
        }
        let deadline = self.tick + WRITE_EXPIRY_TICKS;
        let pending = PendingWrite {
            write,
            deadline,
            sent: None,
        };
        self.writes.insert(req, pending);
        self.route(&mut out)?;
        Ok((req, out))
    }

    /// Request a linearizable read; the revision to read at comes back in [`Out::reads`].
    pub fn read(&mut self) -> io::Result<(ReqId, Out)> {
        let req = self.new_req();
        let mut out = Out::default();
        if self.reads.len() >= MAX_PENDING_READS {
            out.reads.push((req, Err(Error::Expired)));
            return Ok((req, out));
        }
        self.reads.insert(
            req,
            PendingRead {
                deadline: self.tick + READ_EXPIRY_TICKS,
                sent: None,
                index: None,
            },
        );
        self.route(&mut out)?;
        Ok((req, out))
    }

    /// Record a coalesced denial decided at this member (a read denial at
    /// the serving member; write denials are recorded by the leader in
    /// `propose`). The record is retained until a leader acknowledges it
    /// as applied: proposed here when leader, forwarded to the known
    /// leader otherwise, queued while no leader is known, and
    /// re-forwarded on a leader change or after [`RETRY_TICKS`] ticks
    /// without an ack, up to [`DENIAL_MAX_ATTEMPTS`] forwards. A leader
    /// that steps down before proposing it therefore does not lose it;
    /// the stable per-record id plus the audit-log check before a
    /// re-forward keep a retried record from being recorded twice.
    pub fn submit_denial(&mut self, record: DenialRecord, at_ms: u64) -> io::Result<Out> {
        let mut out = Out::default();
        self.queue_denial(record, at_ms);
        self.route_denials(&mut out)?;
        Ok(out)
    }

    /// Emit every coalesced leader write denial now, window or not:
    /// call on shutdown so the last window's denials are not lost
    /// (fleetr-project/fleetr#168). Read denials coalesce in the HTTP
    /// layer instead; `Server::flush_denial_audit` flushes both. The
    /// caller must keep ticking and routing `Out` afterwards for the
    /// records to commit.
    pub fn flush_denial_audit(&mut self) -> io::Result<Out> {
        let mut out = Out::default();
        for record in self.denial_coalescer.flush_all() {
            let at_ms = self.denial_now_ms;
            self.queue_denial(record, at_ms);
        }
        self.route_denials(&mut out)?;
        Ok(out)
    }

    /// Queue one coalesced denial record for the leader, bounded: the
    /// retained set holds at most [`DENIAL_CAP_PER_WINDOW`] records
    /// however many windows flush into it, and overflow is dropped and
    /// counted in [`Member::denial_dropped`] (fleetr-api#89). Every push
    /// into `pending_denials` goes through here, and each record gets its
    /// stable id here.
    fn queue_denial(&mut self, record: DenialRecord, at_ms: u64) {
        if self.pending_denials.len() >= DENIAL_CAP_PER_WINDOW {
            self.count_denial_drop(&record);
            return;
        }
        let id = self.new_req();
        let floor = self.store().current_revision();
        self.pending_denials.push(PendingDenial {
            id,
            record,
            at_ms,
            floor,
            attempts: 0,
            sent: None,
        });
    }

    fn count_denial_drop(&mut self, record: &DenialRecord) {
        self.denial_overflow_dropped = self
            .denial_overflow_dropped
            .saturating_add(record.count.max(1));
    }

    /// Denials dropped since startup: by this member's coalescer cap
    /// (leader write denials), by the pending-queue bound, and by the
    /// leader-side peer cap on `DenialAudit` messages (fleetr-api#89).
    pub fn denial_dropped(&self) -> u64 {
        self.denial_coalescer
            .dropped()
            .saturating_add(self.denial_overflow_dropped)
    }

    /// Leader side: whether one more denial-audit record from `from` fits
    /// that peer's allowance of [`DENIAL_CAP_PER_WINDOW`] records per
    /// [`DENIAL_WINDOW_MS`] — the same cap an honest member's coalescer
    /// already emits under, so honest peers are unaffected and a buggy or
    /// hostile one cannot flood the Raft log (fleetr-api#89). The window
    /// runs on this member's tick clock, not the record's `at_ms`.
    fn accept_peer_denial(&mut self, from: NodeId) -> bool {
        let now = self.peer_denial_now_ms;
        self.peer_denial_windows
            .retain(|_, w| now < w.window_start_ms.saturating_add(DENIAL_WINDOW_MS));
        if !self.peer_denial_windows.contains_key(&from)
            && self.peer_denial_windows.len() >= MAX_DENIAL_PEERS
        {
            return false;
        }
        let window = self
            .peer_denial_windows
            .entry(from)
            .or_insert(PeerDenialWindow {
                window_start_ms: now,
                accepted: 0,
            });
        if window.accepted >= DENIAL_CAP_PER_WINDOW {
            return false;
        }
        window.accepted += 1;
        true
    }

    /// Forward every retained denial record that is due: never sent,
    /// sent to a leader that is no longer the known leader, or sent
    /// [`RETRY_TICKS`] ticks ago without an ack. Before a re-forward,
    /// drop a record the local audit log already shows (an earlier copy
    /// committed under a previous leader whose ack never arrived), and
    /// drop one whose retry budget is spent, counting the drop.
    fn route_denials(&mut self, out: &mut Out) -> io::Result<()> {
        let Some(leader) = self.replica.node().leader() else {
            return Ok(());
        };
        let now = self.tick;
        // Audit-log check up front, before the mutable borrow below.
        let recorded: Vec<ReqId> = self
            .pending_denials
            .iter()
            .filter(|p| p.attempts > 0 && self.denial_recorded(&p.record, p.at_ms, p.floor))
            .map(|p| p.id)
            .collect();
        let mut send: Vec<(ReqId, DenialRecord, u64, Revision)> = Vec::new();
        let mut settled: Vec<ReqId> = Vec::new();
        for pending in &mut self.pending_denials {
            let due = match pending.sent {
                None => true,
                Some((sent_to, at)) => sent_to != leader || now >= at + RETRY_TICKS,
            };
            if !due {
                continue;
            }
            if recorded.contains(&pending.id) {
                settled.push(pending.id);
                continue;
            }
            if pending.attempts >= DENIAL_MAX_ATTEMPTS {
                settled.push(pending.id);
                self.denial_overflow_dropped = self
                    .denial_overflow_dropped
                    .saturating_add(pending.record.count.max(1));
                continue;
            }
            pending.attempts += 1;
            pending.sent = Some((leader, now));
            send.push((
                pending.id,
                pending.record.clone(),
                pending.at_ms,
                pending.floor,
            ));
        }
        self.pending_denials.retain(|p| !settled.contains(&p.id));
        for (id, record, at_ms, floor) in send {
            if leader == self.id() {
                let me = self.id();
                self.receive_denial(me, id, record, at_ms, floor, out)?;
            } else {
                let body = Body::DenialAudit {
                    id,
                    record,
                    at_ms,
                    floor,
                };
                out.messages.push(self.envelope(leader, body));
            }
        }
        Ok(())
    }

    /// Whether the audit log past `floor` already holds this exact
    /// denial record (same identity, verb, kind, name, reason, policy
    /// revision, count and stamp). An unreadable audit segment answers
    /// false: re-forwarding is the safe side, and the leader's dedupe
    /// still applies.
    fn denial_recorded(&self, record: &DenialRecord, at_ms: u64, floor: Revision) -> bool {
        let q = AuditQuery {
            revisions: floor.saturating_add(1)..=Revision::MAX,
            ..AuditQuery::default()
        };
        let Ok(records) = self.replica.audit(&q) else {
            return false;
        };
        let want = denial_audit_of(record);
        records.iter().any(|r| {
            r.actor == record.identity && r.time_ms == at_ms && r.denial.as_ref() == Some(&want)
        })
    }

    /// Whether a denial record would be proposed here at all (leader, a
    /// store seeding no longer depends on, a well-formed record).
    fn denial_proposable(&self, record: &DenialRecord) -> bool {
        self.replica.node().role() == Role::Leader
            && self.store().current_revision() != 0
            && !record.identity.is_empty()
            && record.count != 0
    }

    /// Leader side: a denial record arrived from `from` (or was
    /// originated here). Dedupe on `(from, id)`: a duplicate of an
    /// applied record is acked, not proposed again; a duplicate of one
    /// still in flight in this term waits for its ack. With no dedupe
    /// entry (a previous leader proposed it and its ack was lost), the
    /// audit log past the origin's queue-time `floor` decides: an exact
    /// record there is acked, not proposed again. A fresh record is
    /// proposed subject to the per-peer cap, and acked once it applies
    /// (see `absorb`). No ack at all means "not settled": not leader, a
    /// fresh store, or Raft refused the proposal — the origin retains
    /// the record and re-forwards it. A refusal ack (`recorded: false`)
    /// is final and its drop is counted here.
    fn receive_denial(
        &mut self,
        from: NodeId,
        id: ReqId,
        record: DenialRecord,
        at_ms: u64,
        floor: Revision,
        out: &mut Out,
    ) -> io::Result<()> {
        if record.identity.is_empty() || record.count == 0 {
            self.count_denial_drop(&record);
            self.ack_denial(from, id, false, out);
            return Ok(());
        }
        if id != (0, 0) {
            // Confirm against the record as proposed, not as re-sent.
            let recorded = self
                .denial_proposals
                .iter()
                .find(|p| p.origin == from && p.id == id)
                .is_some_and(|p| self.denial_recorded(&p.record, p.at_ms, p.floor));
            if let Some(p) = self
                .denial_proposals
                .iter_mut()
                .find(|p| p.origin == from && p.id == id)
            {
                if p.acked {
                    self.ack_denial(from, id, true, out);
                    return Ok(());
                }
                if p.index <= self.replica.applied()
                    && (p.term == self.replica.node().term() || recorded)
                {
                    // Applied here: in this term the entry at `index` is
                    // the proposal; from an older term the audit log
                    // confirms the record itself landed.
                    p.acked = true;
                    self.ack_denial(from, id, true, out);
                    return Ok(());
                }
                if p.index > self.replica.applied()
                    && p.term == self.replica.node().term()
                    && self.replica.node().role() == Role::Leader
                {
                    return Ok(()); // in flight; the ack follows on apply
                }
                // A stale proposal from an older term that never applied
                // here: fall through and propose it again.
            }
        }
        if id != (0, 0) && self.denial_recorded(&record, at_ms, floor) {
            // Already in the replicated audit log past the origin's
            // queue-time floor: an earlier copy committed (under a
            // previous leader, whose ack never arrived) and this member
            // holds no dedupe entry for it. Ack instead of proposing a
            // second copy; this also covers a stale proposal above that
            // never applied here while another copy did. The floor keeps
            // a genuinely distinct identical record queued after the
            // logged one from being settled by it.
            self.ack_denial(from, id, true, out);
            return Ok(());
        }
        if !self.denial_proposable(&record) {
            return Ok(());
        }
        // The peer channel is authenticated, but the coalescer cap only
        // binds an honest denying member: bound what one peer can make
        // this leader propose, counting the drops, so a buggy or hostile
        // member cannot flood the Raft log with denial records
        // (fleetr-api#89). Records originated here already passed this
        // member's own coalescer and retention bound.
        if from != self.id() && !self.accept_peer_denial(from) {
            self.count_denial_drop(&record);
            self.ack_denial(from, id, false, out);
            return Ok(());
        }
        let floor = self.store().current_revision();
        let Some(index) = self.propose_denial(&record, at_ms, out)? else {
            return Ok(()); // Raft refused; the origin retries
        };
        if id == (0, 0) {
            return Ok(()); // legacy peer: no dedupe, no ack
        }
        let applied = index <= self.replica.applied();
        let term = self.replica.node().term();
        match self
            .denial_proposals
            .iter_mut()
            .find(|p| p.origin == from && p.id == id)
        {
            Some(p) => {
                p.index = index;
                p.term = term;
                p.acked = applied;
            }
            None => {
                // Bound the dedupe memory: evict the oldest acknowledged
                // entry first, else the oldest entry.
                if self.denial_proposals.len() >= MAX_DENIAL_DEDUPE {
                    let evict = self
                        .denial_proposals
                        .iter()
                        .position(|p| p.acked)
                        .unwrap_or(0);
                    self.denial_proposals.remove(evict);
                }
                self.denial_proposals.push(DenialProposal {
                    origin: from,
                    id,
                    record,
                    at_ms,
                    floor,
                    index,
                    term,
                    acked: applied,
                });
            }
        }
        if applied {
            self.ack_denial(from, id, true, out);
        }
        Ok(())
    }

    /// Send a denial ack to its origin, or settle it locally when the
    /// origin is this member. The legacy id `(0, 0)` is never acked.
    fn ack_denial(&mut self, origin: NodeId, id: ReqId, recorded: bool, out: &mut Out) {
        if id == (0, 0) {
            return;
        }
        if origin == self.id() {
            self.pending_denials.retain(|p| p.id != id);
            return;
        }
        out.messages
            .push(self.envelope(origin, Body::DenialAck { id, recorded }));
    }

    /// Leader side: propose a denial audit record, returning its log
    /// index. Never recorded into a fresh store (revision 0): seeding
    /// depends on never having been written, and a startup denial must
    /// not block it.
    fn propose_denial(
        &mut self,
        record: &DenialRecord,
        at_ms: u64,
        out: &mut Out,
    ) -> io::Result<Option<Index>> {
        if !self.denial_proposable(record) {
            return Ok(None);
        }
        let cmd = Command::Stamped {
            at_ms,
            cmd: Box::new(Command::Denial {
                actor: record.identity.clone(),
                denial: denial_audit_of(record),
            }),
        };
        let ready = self.replica.propose(&cmd)?;
        let proposed = ready.proposed;
        self.absorb(ready, out);
        Ok(proposed)
    }

    pub fn tick(&mut self) -> io::Result<Out> {
        self.tick += 1;
        let mut out = Out::default();
        let ready = self.replica.step(Input::Tick)?;
        self.absorb(ready, &mut out);
        self.expire_writes(&mut out);
        self.expire_reads(&mut out);
        // Flush coalesced leader write denials whose window expired; the
        // tick is assumed 50 ms (see WRITE_EXPIRY_TICKS).
        self.denial_now_ms = self.denial_now_ms.saturating_add(50);
        self.peer_denial_now_ms = self.peer_denial_now_ms.saturating_add(50);
        for record in self.denial_coalescer.flush(self.denial_now_ms) {
            let at_ms = self.denial_now_ms;
            self.queue_denial(record, at_ms);
        }
        self.route(&mut out)?;
        self.route_denials(&mut out)?;
        Ok(out)
    }

    /// Abandon writes past their deadline. Any later reply for them is ignored.
    fn expire_writes(&mut self, out: &mut Out) {
        let now = self.tick;
        let expired: Vec<ReqId> = (self.writes.iter())
            .filter(|(_, p)| now >= p.deadline)
            .map(|(&req, _)| req)
            .collect();
        for req in expired {
            self.writes.remove(&req);
            out.writes.push((req, Err(Error::Expired)));
        }
    }

    /// Abandon reads past their deadline, like writes. A late leader answer
    /// for an expired read finds no pending entry and is ignored, so a read
    /// completes exactly once: with its revision, or with [`Error::Expired`].
    fn expire_reads(&mut self, out: &mut Out) {
        let now = self.tick;
        let expired: Vec<ReqId> = (self.reads.iter())
            .filter(|(_, p)| now >= p.deadline)
            .map(|(&req, _)| req)
            .collect();
        for req in expired {
            self.reads.remove(&req);
            out.reads.push((req, Err(Error::Expired)));
        }
    }

    /// Propose dropping MVCC history older than `rev` (`Command::Compact`), so every
    /// member's `compacted_revision` advances and reads below `rev` fail explicitly
    /// instead of answering from retained history. Leader only: a non-leader, a `rev`
    /// at or below the already-compacted revision, and a `rev` past the current
    /// revision all propose nothing and return an empty [`Out`]. While a compaction
    /// proposal is still unapplied, further calls also propose nothing, so a host
    /// calling this every tick cannot flood the log with `Compact` entries; the next
    /// call after it applies may propose a newer `rev`. Audit records of the dropped
    /// revisions are archived by each replica before it applies the command, so audit
    /// answers do not change. The host routes the returned messages like any other.
    pub fn compact_history(&mut self, rev: Revision) -> io::Result<Out> {
        let mut out = Out::default();
        let store = self.store();
        if self.replica.node().role() != Role::Leader
            || self.compaction.is_some()
            || rev <= store.compacted_revision()
            || rev > store.current_revision()
        {
            return Ok(out);
        }
        let ready = self.replica.propose(&Command::Compact { rev })?;
        if ready.proposed.is_some() {
            self.compaction = Some(rev);
        }
        self.absorb(ready, &mut out);
        Ok(out)
    }

    /// Snapshot the local store at the applied index and truncate the Raft log up to
    /// it, bounding the WAL this member keeps on disk. Local to this member (leader
    /// and followers alike); it changes no readable state, and a lagging follower can
    /// still be caught up from the leader's snapshot. A no-op when nothing is applied
    /// or the log is already empty. The host routes the returned messages like any
    /// other (a leader's snapshot may be sent to a lagging follower).
    pub fn compact_log(&mut self) -> io::Result<Out> {
        let mut out = Out::default();
        if self.replica.applied() == 0 || self.replica.node().log().is_empty() {
            return Ok(out);
        }
        let ready = self.replica.compact()?;
        self.absorb(ready, &mut out);
        Ok(out)
    }

    /// Propose a Raft membership change (`Input::ProposeConf`), for the
    /// host's self-healing driver (fleetr#195): demoting a persistently
    /// failing voter to learner and promoting it back after resync.
    /// Leader only in effect: Raft itself refuses the proposal on a
    /// non-leader, while another configuration change is uncommitted,
    /// before this leader has committed an entry of its term, or when
    /// the change does not apply to the current membership; every
    /// refusal returns `None` as the index and proposes nothing. An
    /// accepted proposal returns its log index. The host routes the
    /// returned messages like any other; the new membership takes
    /// effect on each member as the entry reaches its log.
    pub fn propose_conf(&mut self, cc: ConfChange) -> io::Result<(Option<Index>, Out)> {
        let mut out = Out::default();
        let ready = self.replica.step(Input::ProposeConf(cc))?;
        let proposed = ready.proposed;
        self.absorb(ready, &mut out);
        Ok((proposed, out))
    }

    pub fn receive(&mut self, env: Envelope) -> io::Result<Out> {
        let mut out = Out::default();
        let from = env.from;
        match env.body {
            Body::Raft(m) => {
                // A peer that proves it holds the snapshot index it
                // once failed on clears its report (fleetr#248):
                // only a successful AppendResp at or past the index,
                // or a done SnapshotResp at or past it, is proof; a
                // failure reply or progress ack is not.
                let proven = match m.body {
                    fleetr_raft::Body::AppendResp {
                        success: true,
                        index,
                    } => Some(index),
                    fleetr_raft::Body::SnapshotResp {
                        index, done: true, ..
                    } => Some(index),
                    _ => None,
                };
                if let Some(index) = proven {
                    if self
                        .snapshot_inconsistent
                        .get(&from)
                        .is_some_and(|failed| index >= *failed)
                    {
                        self.snapshot_inconsistent.remove(&from);
                    }
                }
                let ready = self.replica.step(Input::Message(m))?;
                self.absorb(ready, &mut out);
            }
            Body::PeerHealth { snapshot_index } => {
                // Record only current members other than ourselves:
                // the transport authenticates the sender, and the
                // membership bound keeps the map membership-sized
                // however many ids a buggy peer invents.
                if from != self.id() && self.replica.node().membership().contains(from) {
                    let entry = self.snapshot_inconsistent.entry(from).or_insert(0);
                    *entry = (*entry).max(snapshot_index);
                }
            }
            Body::Forward { req, write } => self.propose(from, req, write, &mut out)?,
            Body::Written { req, result } => self.written(req, result, &mut out),
            Body::ReadIndex { req } => self.read_index(from, req, &mut out)?,
            Body::ReadAt { req, index } => self.read_at(req, index, &mut out),
            Body::DenialAudit {
                id,
                record,
                at_ms,
                floor,
            } => {
                self.receive_denial(from, id, record, at_ms, floor, &mut out)?;
            }
            Body::DenialAck { id, .. } => {
                // Settled either way: recorded, or refused with the drop
                // already counted at the leader. A late ack for a record
                // no longer retained is ignored.
                self.pending_denials.retain(|p| p.id != id);
            }
        }
        Ok(out)
    }

    fn new_req(&mut self) -> ReqId {
        self.next_req += 1;
        (self.incarnation, self.next_req)
    }

    /// Send every request that was never sent or whose reply is overdue to the leader.
    fn route(&mut self, out: &mut Out) -> io::Result<()> {
        let Some(leader) = self.replica.node().leader() else {
            return Ok(());
        };
        let (me, now) = (self.id(), self.tick);
        let due = |sent: Option<u64>| sent.is_none_or(|t| now >= t + RETRY_TICKS);
        let writes: Vec<_> = (self.writes.iter_mut())
            .filter(|(_, p)| due(p.sent))
            .map(|(&req, p)| {
                p.sent = Some(now);
                (req, p.write.clone())
            })
            .collect();
        for (req, write) in writes {
            if leader == me {
                self.propose(me, req, write, out)?;
            } else {
                let body = Body::Forward { req, write };
                out.messages.push(self.envelope(leader, body));
            }
        }
        let reads: Vec<_> = (self.reads.iter_mut())
            .filter(|(_, p)| p.index.is_none() && due(p.sent))
            .map(|(&req, p)| {
                p.sent = Some(now);
                req
            })
            .collect();
        for req in reads {
            if leader == me {
                self.read_index(me, req, out)?;
            } else {
                out.messages
                    .push(self.envelope(leader, Body::ReadIndex { req }));
            }
        }
        Ok(())
    }

    fn envelope(&self, to: NodeId, body: Body) -> Envelope {
        Envelope {
            from: self.id(),
            to,
            body,
        }
    }

    /// Leader side: propose `write` for `origin`. A non-leader drops it; the origin retries.
    fn propose(
        &mut self,
        origin: NodeId,
        req: ReqId,
        write: Write,
        out: &mut Out,
    ) -> io::Result<()> {
        // Never let bytes the origin's `Write::put` would have refused into the log.
        let valid = check_audit(&write.audit)
            .and_then(|()| check_verb_shape(&write))
            .and_then(|()| check_write(&write.key, write.value.as_deref()))
            .and_then(|()| match &write.also {
                // A forwarded bind may only carry what `Write::bind` builds: a Pod and a
                // Node, both with values the origin's `put` would have accepted.
                Some(a) => {
                    let pod_and_node = split_key(&write.key).is_some_and(|(k, _)| k == Kind::Pod)
                        && split_key(&a.key).is_some_and(|(k, _)| k == Kind::Node);
                    if !pod_and_node || write.value.is_none() {
                        return Err(Error::Rejected(
                            "a two-key write must bind a Pod to a Node".to_string(),
                        ));
                    }
                    check_write(&a.key, Some(&a.value))
                }
                None => Ok(()),
            });
        if let Err(e) = valid {
            let body = Body::Written {
                req,
                result: Err(e),
            };
            self.reply(origin, body, out);
            return Ok(());
        }
        // Leader-side RBAC re-evaluation (fleetr-api#79): the origin's
        // snapshot check is advisory, this one is authoritative, so a
        // stale follower can neither resurrect a revoked write nor deny
        // a just-granted one. Only the leader decides; a non-leader
        // drops the forward and the origin retries, as before.
        let mut write = write;
        if self.replica.node().role() == Role::Leader {
            // Defer until the leader's applied state can judge this
            // write (fleetr-api#143). The checks below read the applied
            // store, so a write naming a version the leader has not
            // applied yet (a newly elected leader lagging its log, or a
            // pipelined write on an uncommitted predecessor) would skip
            // the re-merge and land as submitted once the log applies
            // in order and the CAS matches. Likewise, before this
            // leader has committed an entry of its own term, prior-term
            // entries in its log are unapplied, so RBAC and stripping
            // would judge against state that is already superseded in
            // the log. Drop the forward without a reply, like a
            // non-leader: the origin retries every RETRY_TICKS, by
            // which time the no-op (or predecessor) has committed and
            // applied, and a duplicate copy still resolves against the
            // store history then.
            let node = self.replica.node();
            let committed_term = node
                .entry(node.commit())
                .map(|e| e.term)
                .or_else(|| node.snapshot().map(|s| s.term))
                .unwrap_or(0);
            let current = self.store().current_revision();
            // An expected version past everything the leader's log can
            // still produce cannot match at apply time (this write
            // would sit behind those entries), so it is safe to propose
            // as submitted and let the CAS answer at once, instead of
            // deferring a version that may never exist.
            let reachable = current + (node.last_index() - self.replica.applied());
            let unapplied = |expected: Revision| expected > current && expected <= reachable;
            if committed_term < node.term()
                || unapplied(write.expected)
                || write.also.as_ref().is_some_and(|a| unapplied(a.expected))
            {
                return Ok(());
            }
            // The leader evaluates against policy at its applied revision:
            // refresh the store-backed snapshot first, so an acknowledged
            // grant or revocation is always seen (docs/rbac.md §3).
            self.refresh_policy();
            if let Some(denial) = self.write_denial(&write) {
                match self.rbac_mode {
                    RbacMode::Enforce => {
                        // Audit the denial (fleetr#139), coalesced here at
                        // the denying leader; the record lands when its
                        // window expires (tick) or a later denial flushes it.
                        self.denial_now_ms = self.denial_now_ms.max(write.at_ms);
                        let policy_revision = self.policy.revision();
                        for record in self.denial_coalescer.observe(
                            DenialRecord {
                                identity: denial.identity.clone(),
                                verb: denial.verb,
                                kind: denial.kind,
                                name: denial.name.clone(),
                                reason: denial.reason.clone(),
                                policy_revision,
                                count: 1,
                            },
                            write.at_ms,
                        ) {
                            self.queue_denial(record, write.at_ms);
                        }
                        self.route_denials(out)?;
                        let body = Body::Written {
                            req,
                            result: Err(Error::Forbidden(denial.message)),
                        };
                        self.reply(origin, body, out);
                        return Ok(());
                    }
                    RbacMode::LogOnly => {
                        self.record_would_deny(format!("would deny (leader): {}", denial.message))
                    }
                }
            }
            // Leader-side field-ownership re-merge (fleetr-api#141), then
            // server-owned stripping on top of it. An immutable-field
            // change is rejected here exactly as `validate_update`
            // rejects it at the origin, and nothing is proposed.
            if let Err(e) = self.remerge_at_leader(&mut write) {
                let body = Body::Written {
                    req,
                    result: Err(e),
                };
                self.reply(origin, body, out);
                return Ok(());
            }
            self.strip_server_owned(&mut write);
        }
        let term = self.replica.node().term();
        // A retry of a proposal still in flight in this term adds nothing.
        if (self.proposals.values()).any(|p| p.origin == origin && p.req == req && p.term == term) {
            return Ok(());
        }
        let ready = self.replica.propose(&write.command())?;
        if let Some(index) = ready.proposed {
            let p = Proposal {
                term,
                origin,
                req,
                write,
            };
            self.proposals.insert(index, p);
        }
        self.absorb(ready, out);
        Ok(())
    }

    fn record_would_deny(&mut self, line: String) {
        eprintln!("rbac: {line}");
        if self.would_deny.len() >= 1024 {
            self.would_deny.remove(0);
        }
        self.would_deny.push(line);
    }

    /// The denial for `write` under the current snapshot, if any. The
    /// origin identity is the audit actor, taken from the client
    /// certificate at the origin and trusted here because the envelope
    /// arrives over the authenticated peer channel (docs/rbac.md §3).
    fn write_denial(&self, write: &Write) -> Option<WriteDenial> {
        let (kind, name) = split_key(&write.key)?;
        let mut request = PolicyRequest::kinded(
            write.audit.actor.clone(),
            write.verb,
            PolicyKind::from(kind),
            Some(name.clone()),
        );
        if kind == Kind::Pod && write.verb == Verb::Status {
            // `self` status scope follows the stored Pod's binding.
            let node_name = self
                .store()
                .get(&write.key, None)
                .ok()
                .flatten()
                .and_then(|kv| from_json::<Pod>(std::str::from_utf8(&kv.value).ok()?).ok())
                .and_then(|pod| pod.spec.node_name);
            request = request.with_pod_node_name(node_name);
        }
        if kind == Kind::Node && write.verb == Verb::Update {
            // `self` Node update scope follows the stored Node's spec:
            // the submitted spec may differ at most in `capacity`,
            // decided here at the leader against its applied state, so a
            // lagging origin replica cannot resurrect a changed
            // `unschedulable` (fleetr-api#133, fleetr-api#135). A missing
            // Node or unparseable write is not "capacity only".
            let capacity_only = write
                .value
                .as_deref()
                .and_then(|value| from_json::<Node>(std::str::from_utf8(value).ok()?).ok())
                .is_some_and(|submitted| {
                    self.store()
                        .get(&write.key, None)
                        .ok()
                        .flatten()
                        .and_then(|kv| from_json::<Node>(std::str::from_utf8(&kv.value).ok()?).ok())
                        .is_some_and(|stored| {
                            submitted.spec.differs_at_most_in_capacity(&stored.spec)
                        })
                });
            request = request.with_node_spec_capacity_only(capacity_only);
        }
        match evaluate(&self.policy, &request) {
            Decision::Allow => {}
            Decision::Deny(denial) => {
                return Some(WriteDenial {
                    message: denial.to_string(),
                    identity: denial.identity,
                    verb: denial.verb,
                    kind: denial.kind,
                    name: denial.name,
                    reason: denial.reason.as_str().to_string(),
                })
            }
        }
        // Escalation guard (docs/rbac.md §1): a Role/Binding create or
        // update may not grant what the writer does not hold, decided
        // here at the leader against the same refreshed snapshot. Deletes
        // cannot widen access and need no guard.
        let PolicySnapshot::Ready { policy, .. } = &self.policy else {
            return None;
        };
        let value = write.value.as_deref()?;
        let text = std::str::from_utf8(value).ok()?;
        let actor = &write.audit.actor;
        let message = match kind {
            Kind::Role => {
                let proposed = from_json::<RoleObj>(text).ok()?.to_policy_role();
                let stored = ApiReader::new(self.store())
                    .get::<RoleObj>(&name, None)
                    .ok()
                    .map(|r| r.to_policy_role());
                escalation_denial(
                    policy,
                    actor,
                    PolicyWrite::Role {
                        proposed: &proposed,
                        stored: stored.as_ref(),
                    },
                )
            }
            Kind::Binding => {
                let proposed = from_json::<Binding>(text).ok()?.to_policy_binding();
                let stored = ApiReader::new(self.store())
                    .get::<Binding>(&name, None)
                    .ok()
                    .map(|b| b.to_policy_binding());
                escalation_denial(
                    policy,
                    actor,
                    PolicyWrite::Binding {
                        proposed: &proposed,
                        stored: stored.as_ref(),
                    },
                )
            }
            _ => None,
        }?;
        Some(WriteDenial {
            message,
            identity: actor.clone(),
            verb: write.verb,
            kind: Some(PolicyKind::from(kind)),
            name: Some(name),
            reason: "escalation guard".to_string(),
        })
    }

    /// Re-merge a value-carrying write at the leader (fleetr-api#141):
    /// a create (expected version 0) has its submitted status reset, a
    /// status write keeps the stored spec and metadata, and any other
    /// value-carrying write is a spec write that keeps the stored
    /// status and must not change an immutable field, whatever verb the
    /// origin claimed. Only a write replacing the currently stored
    /// version is re-merged; a stale or duplicate copy is left as
    /// submitted for the CAS and the duplicate check, which compare the
    /// honestly merged bytes. A bind (`also`) is rebuilt from the
    /// stored objects the way `bind_ops` builds it, so neither key can
    /// carry a forged value.
    fn remerge_at_leader(&self, write: &mut Write) -> Result<(), Error> {
        if write.also.is_some() {
            return self.remerge_bind_at_leader(write);
        }
        let Some(value) = &write.value else {
            return Ok(());
        };
        let Some((kind, _)) = split_key(&write.key) else {
            return Ok(());
        };
        if write.expected == 0 {
            write.value = Some(remerge_stored_value(kind, None, None, value)?);
            return Ok(());
        }
        let stored = self
            .store()
            .get(&write.key, None)
            .ok()
            .flatten()
            .filter(|kv| kv.mod_rev == write.expected);
        let Some(kv) = stored else {
            return Ok(());
        };
        let how = if write.verb == Verb::Status {
            UpdateKind::Status
        } else {
            UpdateKind::Spec
        };
        write.value = Some(remerge_stored_value(
            kind,
            Some(how),
            Some(&kv.value),
            value,
        )?);
        Ok(())
    }

    /// Rebuild a bind at the leader from the stored objects, exactly as
    /// `Reader::bind_ops` builds it at the origin: the Pod value that
    /// lands is the stored Pod with only `spec.nodeName` set to the Node
    /// named in the `also` key, and the Node value is the stored Node
    /// bytes unchanged (the write only moves its version). Whatever the
    /// submitted values carried — a forged Pod image/status/owner, a
    /// server-owned `status.podCidr` on the Node — is discarded, so the
    /// two-key path cannot bypass the single-key re-merge. Only a bind
    /// replacing both currently stored versions is rebuilt; a stale or
    /// duplicate copy is left as submitted for the CAS and duplicate
    /// check, which compare the honestly built bytes. A bind that would
    /// create either key (`expected == 0` for an absent key) is rejected
    /// as `NotFound`, as `bind_ops` rejects it at the origin: a bind only
    /// ever replaces two existing objects, and a create would otherwise
    /// land the submitted values unrebuilt. A Pod that is already bound
    /// conflicts, as it does at the origin.
    fn remerge_bind_at_leader(&self, write: &mut Write) -> Result<(), Error> {
        let Some(also) = &write.also else {
            return Ok(());
        };
        let (Some((Kind::Pod, _)), Some((Kind::Node, node_name))) =
            (split_key(&write.key), split_key(&also.key))
        else {
            // `propose` shape-checks a two-key write before this runs.
            return Ok(());
        };
        let pod_stored = self.store().get(&write.key, None).ok().flatten();
        let node_stored = self.store().get(&also.key, None).ok().flatten();
        // A create on either key is not a stale copy: the CAS would
        // accept it and land the submitted values unrebuilt.
        if (pod_stored.is_none() && write.expected == 0)
            || (node_stored.is_none() && also.expected == 0)
        {
            return Err(Error::NotFound);
        }
        let (Some(pod_kv), Some(node_kv)) = (
            pod_stored.filter(|kv| kv.mod_rev == write.expected),
            node_stored.filter(|kv| kv.mod_rev == also.expected),
        ) else {
            return Ok(());
        };
        let text = std::str::from_utf8(&pod_kv.value).map_err(|e| Error::Corrupt(e.to_string()))?;
        let mut pod: Pod = from_json(text).map_err(|e| Error::Corrupt(e.to_string()))?;
        if pod.spec.node_name.is_some() {
            return Err(Error::Conflict {
                actual: pod_kv.mod_rev,
            });
        }
        pod.spec.node_name = Some(node_name);
        pod.check().map_err(Error::Invalid)?;
        // Stored with version 0, as `bind_ops` writes it, so an honest
        // bind re-merges byte-identically.
        pod.metadata.resource_version = 0;
        pod.metadata.create_revision = 0;
        pod.metadata.uid.clear();
        write.value = Some(to_canonical_json(&pod).into_bytes());
        if let Some(also) = &mut write.also {
            also.value = node_kv.value;
        }
        Ok(())
    }

    /// Carry the stored server-owned status field over a write that may
    /// not set it (`Node.status.podCidr`, `Service.status.clusterIp`):
    /// only a `status` write holding `status`/`all` on the kind may set
    /// it, decided here at the leader so a stale origin snapshot cannot
    /// resurrect a forged value or strip a legitimate allocation. In
    /// log-only mode the today's-matrix rule (admin / `node-<digits>`)
    /// decides, matching the HTTP layer. Stripping is not a denial.
    fn strip_server_owned(&self, write: &mut Write) {
        let Some((kind, _)) = split_key(&write.key) else {
            return;
        };
        if !matches!(kind, Kind::Node | Kind::Service) || write.value.is_none() {
            return;
        }
        let actor = &write.audit.actor;
        let may_set = write.verb == Verb::Status
            && match self.rbac_mode {
                RbacMode::Enforce => {
                    may_set_server_owned_field(&self.policy, actor, PolicyKind::from(kind))
                }
                RbacMode::LogOnly => {
                    actor == "admin"
                        || actor
                            .strip_prefix("node-")
                            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
                }
            };
        if may_set {
            return;
        }
        let stored = self.store().get(&write.key, None).ok().flatten();
        let value = write.value.as_ref().unwrap();
        let Ok(text) = std::str::from_utf8(value) else {
            return;
        };
        write.value = Some(match kind {
            Kind::Node => {
                let Ok(mut node) = from_json::<Node>(text) else {
                    return;
                };
                node.status.pod_cidr = stored
                    .and_then(|kv| from_json::<Node>(std::str::from_utf8(&kv.value).ok()?).ok())
                    .and_then(|n| n.status.pod_cidr);
                to_canonical_json(&node).into_bytes()
            }
            _ => {
                let Ok(mut svc) = from_json::<Service>(text) else {
                    return;
                };
                svc.status.cluster_ip = stored
                    .and_then(|kv| from_json::<Service>(std::str::from_utf8(&kv.value).ok()?).ok())
                    .and_then(|n| n.status.cluster_ip);
                to_canonical_json(&svc).into_bytes()
            }
        });
    }

    /// Leader side: start a ReadIndex for `origin`.
    fn read_index(&mut self, origin: NodeId, req: ReqId, out: &mut Out) -> io::Result<()> {
        self.next_ctx += 1;
        self.read_ctx.insert(self.next_ctx, (origin, req));
        let ready = self.replica.step(Input::ReadIndex(self.next_ctx))?;
        self.absorb(ready, out);
        Ok(())
    }

    /// Carry out a replica step's output: send its messages, answer the proposals and
    /// reads it completed.
    fn absorb(&mut self, ready: Ready, out: &mut Out) {
        // A compaction proposal is settled once it applied here; losing leadership
        // also clears it, since the entry may never commit and a later leader (this
        // node re-elected, or another) must be free to propose its own. A stale entry
        // that does commit later is harmless: the store refuses a `rev` it has
        // already compacted past.
        if self.compaction.is_some_and(|rev| {
            rev <= self.store().compacted_revision() || self.replica.node().role() != Role::Leader
        }) {
            self.compaction = None;
        }
        for m in ready.messages {
            let to = m.to;
            out.messages.push(self.envelope(to, Body::Raft(m)));
        }
        for (index, res) in ready.results {
            let Some(p) = self.proposals.remove(&index) else {
                continue;
            };
            // Still in the proposal's term: no other leader wrote index `index` of this
            // log, so the applied entry is the proposal. Otherwise it may not be.
            let ours = p.term == self.replica.node().term();
            let result = match res {
                Ok(rev) if ours => Some(Ok(rev)),
                Err(e) if ours => Some(match self.applied_as(&p.write) {
                    Applied::At(rev) => Ok(rev),
                    Applied::No => Err(e.into()),
                    Applied::Unknown => Err(Error::OutcomeUnknown),
                }),
                _ => match self.applied_as(&p.write) {
                    Applied::At(rev) => Some(Ok(rev)),
                    // shortcut: a lost-leadership proposal whose history is compacted is
                    // retried by the origin; the retry then gets `OutcomeUnknown` if it
                    // still cannot be decided. Revisit with value-carrying audit records.
                    Applied::No | Applied::Unknown => None,
                },
            };
            // `None`: the entry at `index` was another leader's; the origin retries.
            if let Some(result) = result {
                self.reply(p.origin, Body::Written { req: p.req, result }, out);
            }
        }
        // Entries up to `applied` are settled; a proposal still listed there was replaced
        // by an entry without a command (a leader's no-op or a membership change).
        let applied = self.replica.applied();
        self.proposals.retain(|&i, _| i > applied);
        // Denial proposals that applied in the term they were proposed
        // are settled: ack their origins so they stop re-forwarding. A
        // proposal from an older term is left for the duplicate check in
        // `receive_denial`, which confirms it against the audit log.
        let term = self.replica.node().term();
        let mut acks: Vec<(NodeId, ReqId)> = Vec::new();
        for p in &mut self.denial_proposals {
            if !p.acked && p.index <= applied && p.term == term {
                p.acked = true;
                acks.push((p.origin, p.id));
            }
        }
        for (origin, id) in acks {
            self.ack_denial(origin, id, true, out);
        }
        for rs in ready.reads {
            if let Some((origin, req)) = self.read_ctx.remove(&rs.ctx) {
                let body = Body::ReadAt {
                    req,
                    index: rs.index,
                };
                self.reply(origin, body, out);
            }
        }
        self.finish_reads(out);
    }

    fn reply(&mut self, origin: NodeId, body: Body, out: &mut Out) {
        if origin != self.id() {
            out.messages.push(self.envelope(origin, body));
            return;
        }
        match body {
            Body::Written { req, result } => self.written(req, result, out),
            Body::ReadAt { req, index } => self.read_at(req, index, out),
            _ => unreachable!("only replies are routed back"),
        }
    }

    /// Origin side: a write finished. Late duplicates of the reply are ignored.
    fn written(&mut self, req: ReqId, result: Result<Revision, Error>, out: &mut Out) {
        if self.writes.remove(&req).is_some() {
            out.writes.push((req, result));
        }
    }

    /// Origin side: the leader answered a ReadIndex.
    fn read_at(&mut self, req: ReqId, index: Option<Index>, out: &mut Out) {
        let Some(p) = self.reads.get_mut(&req) else {
            return;
        };
        match index {
            // Any grant issued after the read was submitted is a valid read point.
            Some(i) => {
                p.index.get_or_insert(i);
            }
            // Not a confirmed leader: ask again at the next tick.
            None => p.sent = None,
        }
        self.finish_reads(out);
    }

    /// Complete every read whose index the local store has applied.
    fn finish_reads(&mut self, out: &mut Out) {
        let applied = self.replica.applied();
        let done: Vec<ReqId> = (self.reads.iter())
            .filter(|(_, p)| p.index.is_some_and(|i| i <= applied))
            .map(|(&req, _)| req)
            .collect();
        for req in done {
            self.reads.remove(&req);
            out.reads.push((req, Ok(self.store().current_revision())));
        }
    }

    /// Whether the store history shows `w` applied: the write that replaced version
    /// `w.expected` of `w.key` after `w.floor` has `w`'s value, actor and reason.
    /// `Unknown` if a candidate's history was MVCC-compacted away, so it cannot be told
    /// apart from a conflicting write (audit records carry no values).
    fn applied_as(&self, w: &Write) -> Applied {
        let store = self.store();
        let q = AuditQuery {
            key_prefix: w.key.clone(),
            revisions: w.floor.max(w.expected) + 1..=Revision::MAX,
            ..AuditQuery::default()
        };
        // `Err(())`: compacted away.
        let value_at = |k: &[u8], rev| {
            (store.get(k, Some(rev)).ok())
                .map(|kv| kv.map(|kv| (kv.mod_rev, kv.value)))
                .ok_or(())
        };
        // A key was at `expected` before revision `rev` and holds `value` at it.
        let moved = |k: &[u8], expected, value: Option<&[u8]>, rev: Revision| match (
            value_at(k, rev - 1),
            value_at(k, rev),
        ) {
            (Ok(before), Ok(after)) => Ok(before.map_or(0, |(r, _)| r) == expected
                && after.map(|(_, v)| v).as_deref() == value),
            _ => Err(()),
        };
        let mut unknown = false;
        // An unreadable audit segment is like compacted-away history: whether
        // the write applied cannot be told from it.
        let Ok(records) = self.replica.audit(&q) else {
            return Applied::Unknown;
        };
        for r in records
            .into_iter()
            .filter(|r| r.key == w.key && r.actor == w.audit.actor && r.reason == w.audit.reason)
        {
            // A two-key write also has to have moved its second key in that revision;
            // `Txn` guarantees both or neither, so this only rules out a lookalike.
            let main = moved(&w.key, w.expected, w.value.as_deref(), r.revision);
            let both = match (&main, &w.also) {
                (Ok(true), Some(a)) => moved(&a.key, a.expected, Some(&a.value), r.revision),
                _ => main,
            };
            match both {
                Ok(true) => return Applied::At(r.revision),
                Ok(false) => {}
                Err(()) => unknown = true,
            }
        }
        if unknown {
            Applied::Unknown
        } else {
            Applied::No
        }
    }
}

/// Outcome of [`Member::applied_as`].
#[derive(Debug, PartialEq, Eq)]
enum Applied {
    At(Revision),
    No,
    Unknown,
}

/// What the HTTPS server needs from a [`Member`], without its WAL and audit types, so one
/// `Server` type serves any member.
pub trait Host: Send {
    fn submit(&mut self, write: Write) -> io::Result<(ReqId, Out)>;
    /// Record a coalesced denial decided at this member (fleetr#139).
    fn submit_denial(&mut self, record: DenialRecord, at_ms: u64) -> io::Result<Out>;
    /// Emit coalesced leader write denials now (shutdown flush,
    /// fleetr-project/fleetr#168). Hosts with no leader-side coalescer
    /// keep the default no-op.
    fn flush_denial_audit(&mut self) -> io::Result<Out> {
        Ok(Out::default())
    }
    fn read(&mut self) -> io::Result<(ReqId, Out)>;
    fn tick(&mut self) -> io::Result<Out>;
    fn receive(&mut self, env: Envelope) -> io::Result<Out>;
    fn store(&self) -> &Store;
    /// Audit records matching `q`, including archived ones.
    fn audit(&self, q: &AuditQuery) -> io::Result<Vec<fleetr_store::AuditRecord>>;
    /// Set RBAC mode + snapshot for leader-side write re-evaluation.
    fn set_rbac(&mut self, _mode: RbacMode, _policy: PolicySnapshot) {}
    /// Evaluate against the stored Role/Binding objects (fleetr-api#80).
    fn set_rbac_from_store(&mut self, _mode: RbacMode) {}
    /// Would-deny decisions recorded in log-only mode.
    fn would_deny(&self) -> Vec<String> {
        Vec::new()
    }
}

impl<W: Wal + Send, A: AuditSegment + Send> Host for Member<W, A> {
    fn submit(&mut self, write: Write) -> io::Result<(ReqId, Out)> {
        Member::submit(self, write)
    }
    fn submit_denial(&mut self, record: DenialRecord, at_ms: u64) -> io::Result<Out> {
        Member::submit_denial(self, record, at_ms)
    }
    fn flush_denial_audit(&mut self) -> io::Result<Out> {
        Member::flush_denial_audit(self)
    }
    fn read(&mut self) -> io::Result<(ReqId, Out)> {
        Member::read(self)
    }
    fn tick(&mut self) -> io::Result<Out> {
        Member::tick(self)
    }
    fn receive(&mut self, env: Envelope) -> io::Result<Out> {
        Member::receive(self, env)
    }
    fn store(&self) -> &Store {
        Member::store(self)
    }
    fn audit(&self, q: &AuditQuery) -> io::Result<Vec<fleetr_store::AuditRecord>> {
        self.replica.audit(q)
    }
    fn set_rbac(&mut self, mode: RbacMode, policy: PolicySnapshot) {
        Member::set_rbac(self, mode, policy)
    }
    fn set_rbac_from_store(&mut self, mode: RbacMode) {
        Member::set_rbac_from_store(self, mode)
    }
    fn would_deny(&self) -> Vec<String> {
        self.would_deny.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fleetr_raft::{Config, Role};
    use fleetr_store::replica::MemWal;

    /// A valid Lease write whose stored bytes differ by `value` (carried in a label).
    fn w(expected: Revision, value: &str) -> Write {
        let mut lease = crate::types::Lease::default();
        lease.metadata.name = "k".into();
        lease.metadata.resource_version = expected;
        lease.metadata.labels.insert("v".into(), value.into());
        Write::put(lease, Audit::new("a", None), 0).unwrap()
    }

    #[test]
    fn single_member_writes_and_matches_duplicates_by_replaced_version() {
        let cfg = Config {
            id: 1,
            voters: vec![1],
            election_ticks: 3,
            heartbeat_ticks: 1,
            seed: 1,
        };
        let mut m = Member::new(Replica::open(cfg, MemWal::default()).unwrap(), 0);
        while m.replica().node().role() != Role::Leader {
            m.tick().unwrap();
        }
        let mut submit = |write| {
            let (req, out) = m.submit(write).unwrap();
            assert_eq!(out.writes.len(), 1, "a single member answers at once");
            assert_eq!(out.writes[0].0, req);
            out.writes[0].1.clone()
        };
        assert_eq!(submit(w(0, "x")), Ok(1));
        assert_eq!(submit(w(1, "y")), Ok(2));
        assert_eq!(submit(w(2, "x")), Ok(3));
        // A new request is not a retry: its floor (3) excludes the earlier identical write.
        assert_eq!(submit(w(2, "x")), Err(Error::Conflict { actual: 3 }));
        // Same value and actor, but it replaced version 2, not 1: a genuine conflict.
        assert_eq!(submit(w(1, "x")), Err(Error::Conflict { actual: 3 }));
        // Ignoring the floor, only the write that replaced the expected version matches.
        assert_eq!(m.applied_as(&w(1, "x")), Applied::No);
        assert_eq!(m.applied_as(&w(0, "x")), Applied::At(1));
        assert_eq!(m.applied_as(&w(2, "x")), Applied::At(3));
        let (_, out) = m.read().unwrap();
        assert_eq!(out.reads.len(), 1);
        assert_eq!(out.reads[0].1, Ok(3));
    }

    #[test]
    fn retry_after_compaction_is_not_a_conflict() {
        let cfg = Config {
            id: 1,
            voters: vec![1],
            election_ticks: 3,
            heartbeat_ticks: 1,
            seed: 1,
        };
        let mut m = Member::new(Replica::open(cfg, MemWal::default()).unwrap(), 0);
        while m.replica().node().role() != Role::Leader {
            m.tick().unwrap();
        }
        let submit = |m: &mut Member<MemWal, _>, write| {
            let (_, out) = m.submit(write).unwrap();
            out.writes[0].1.clone()
        };
        assert_eq!(submit(&mut m, w(0, "x")), Ok(1));
        assert_eq!(submit(&mut m, w(1, "y")), Ok(2));
        // Before compaction the retried first write is recognised.
        assert_eq!(m.applied_as(&w(0, "x")), Applied::At(1));
        m.replica.propose(&Command::Compact { rev: 2 }).unwrap();
        assert_eq!(m.store().compacted_revision(), 2);
        // The history is gone: the retry's outcome is unknown, never a Conflict.
        assert_eq!(m.applied_as(&w(0, "x")), Applied::Unknown);
        // A forwarded retry re-proposes the original write (floor 0) under a new request.
        let mut out = Out::default();
        m.writes.insert(
            (1, 99),
            PendingWrite {
                write: w(0, "x"),
                deadline: u64::MAX,
                sent: None,
            },
        );
        m.propose(1, (1, 99), w(0, "x"), &mut out).unwrap();
        assert_eq!(out.writes, vec![((1, 99), Err(Error::OutcomeUnknown))]);
        // A retry whose floor already covers every record is a plain conflict.
        let mut late = w(0, "x");
        late.floor = 2;
        let mut out = Out::default();
        m.writes.insert(
            (1, 100),
            PendingWrite {
                write: late.clone(),
                deadline: u64::MAX,
                sent: None,
            },
        );
        m.propose(1, (1, 100), late, &mut out).unwrap();
        assert_eq!(
            out.writes,
            vec![((1, 100), Err(Error::Conflict { actual: 2 }))]
        );
    }

    /// A member of a 3-voter cluster whose peers never answer: it never has a leader.
    fn isolated() -> Member<MemWal> {
        let cfg = Config {
            id: 1,
            voters: vec![1, 2, 3],
            election_ticks: 10,
            heartbeat_ticks: 2,
            seed: 1,
        };
        Member::new(Replica::open(cfg, MemWal::default()).unwrap(), 0)
    }

    #[test]
    fn unanswered_write_expires_exactly_at_the_deadline() {
        let mut m = isolated();
        let (req, out) = m.submit(w(0, "x")).unwrap();
        assert!(out.writes.is_empty());
        for _ in 1..WRITE_EXPIRY_TICKS {
            let out = m.tick().unwrap();
            assert!(out.writes.is_empty(), "expired early at tick {}", m.tick);
        }
        assert_eq!(m.writes.len(), 1);
        let out = m.tick().unwrap();
        assert_eq!(out.writes, vec![(req, Err(Error::Expired))]);
        assert!(m.writes.is_empty(), "the expired write must leave the map");
        // Reported once only.
        assert!(m.tick().unwrap().writes.is_empty());
    }

    /// Feed `m` a heartbeat from leader 2 (term 1) so it keeps following it.
    fn heartbeat(m: &mut Member<MemWal>) {
        let msg = Message {
            from: 2,
            to: 1,
            term: 1,
            body: fleetr_raft::Body::Append {
                prev_index: 0,
                prev_term: 0,
                entries: vec![],
                commit: 0,
            },
        };
        let env = Envelope {
            from: 2,
            to: 1,
            body: Body::Raft(msg),
        };
        m.receive(env).unwrap();
    }

    #[test]
    fn a_retry_due_on_the_deadline_tick_expires_instead_of_re_sending() {
        let mut m = isolated();
        heartbeat(&mut m);
        assert_eq!(m.replica().node().leader(), Some(2));
        let (req, out) = m.submit(w(0, "x")).unwrap();
        let forwards = |out: &Out| {
            (out.messages.iter())
                .filter(|e| matches!(&e.body, Body::Forward { req: r, .. } if *r == req))
                .count()
        };
        assert_eq!(forwards(&out), 1, "sent at once to the known leader");
        // WRITE_EXPIRY_TICKS is a multiple of RETRY_TICKS, so the retry falls due on
        // the deadline tick itself: it must expire, not go out one last time.
        assert_eq!(WRITE_EXPIRY_TICKS % RETRY_TICKS, 0, "test premise");
        for t in 1..WRITE_EXPIRY_TICKS {
            heartbeat(&mut m);
            let out = m.tick().unwrap();
            assert!(out.writes.is_empty(), "expired early at tick {t}");
        }
        heartbeat(&mut m);
        let out = m.tick().unwrap();
        assert_eq!(out.writes, vec![(req, Err(Error::Expired))]);
        assert_eq!(forwards(&out), 0, "an expired write must not be re-sent");
    }

    #[test]
    fn a_late_reply_for_an_expired_write_is_ignored() {
        let mut m = isolated();
        let (req, _) = m.submit(w(0, "x")).unwrap();
        for _ in 0..WRITE_EXPIRY_TICKS {
            m.tick().unwrap();
        }
        let mut out = Out::default();
        m.written(req, Ok(5), &mut out);
        assert!(out.writes.is_empty(), "a write must complete only once");
    }

    #[test]
    fn pending_writes_are_capped_and_overflow_fails_at_once() {
        let mut m = isolated();
        for _ in 0..MAX_PENDING_WRITES {
            let (_, out) = m.submit(w(0, "x")).unwrap();
            assert!(out.writes.is_empty());
        }
        let (req, out) = m.submit(w(0, "x")).unwrap();
        assert_eq!(out.writes, vec![(req, Err(Error::Expired))]);
        assert_eq!(m.writes.len(), MAX_PENDING_WRITES, "overflow is not queued");
        // Expiry frees the slots again.
        for _ in 0..WRITE_EXPIRY_TICKS {
            m.tick().unwrap();
        }
        assert!(m.writes.is_empty());
        let (_, out) = m.submit(w(0, "x")).unwrap();
        assert!(out.writes.is_empty(), "room again after expiry");
    }

    #[test]
    fn unanswered_read_expires_exactly_at_the_deadline() {
        let mut m = isolated();
        let (req, out) = m.read().unwrap();
        assert!(out.reads.is_empty());
        for _ in 1..READ_EXPIRY_TICKS {
            let out = m.tick().unwrap();
            assert!(out.reads.is_empty(), "expired early at tick {}", m.tick);
        }
        assert_eq!(m.reads.len(), 1);
        let out = m.tick().unwrap();
        assert_eq!(out.reads, vec![(req, Err(Error::Expired))]);
        assert!(m.reads.is_empty(), "the expired read must leave the map");
        // Reported once only.
        assert!(m.tick().unwrap().reads.is_empty());
    }

    #[test]
    fn a_read_answered_before_the_deadline_completes_with_its_revision() {
        let mut m = isolated();
        let (req, _) = m.read().unwrap();
        for _ in 1..READ_EXPIRY_TICKS {
            m.tick().unwrap();
        }
        // The leader grants index 0 (already applied) one tick before expiry:
        // the read completes with a revision, not the expiry error.
        let mut out = Out::default();
        m.read_at(req, Some(0), &mut out);
        assert_eq!(out.reads, vec![(req, Ok(0))]);
        assert!(m.reads.is_empty());
        // And nothing further arrives at the deadline.
        assert!(m.tick().unwrap().reads.is_empty());
    }

    #[test]
    fn a_late_answer_for_an_expired_read_is_ignored() {
        let mut m = isolated();
        let (req, _) = m.read().unwrap();
        for _ in 0..READ_EXPIRY_TICKS {
            m.tick().unwrap();
        }
        let mut out = Out::default();
        m.read_at(req, Some(0), &mut out);
        assert!(out.reads.is_empty(), "a read must complete only once");
    }

    #[test]
    fn a_read_retry_due_on_the_deadline_tick_expires_instead_of_re_sending() {
        let mut m = isolated();
        heartbeat(&mut m);
        assert_eq!(m.replica().node().leader(), Some(2));
        let (req, out) = m.read().unwrap();
        let asks = |out: &Out| {
            (out.messages.iter())
                .filter(|e| matches!(&e.body, Body::ReadIndex { req: r } if *r == req))
                .count()
        };
        assert_eq!(asks(&out), 1, "sent at once to the known leader");
        assert_eq!(READ_EXPIRY_TICKS % RETRY_TICKS, 0, "test premise");
        for t in 1..READ_EXPIRY_TICKS {
            heartbeat(&mut m);
            let out = m.tick().unwrap();
            assert!(out.reads.is_empty(), "expired early at tick {t}");
        }
        heartbeat(&mut m);
        let out = m.tick().unwrap();
        assert_eq!(out.reads, vec![(req, Err(Error::Expired))]);
        assert_eq!(asks(&out), 0, "an expired read must not be re-sent");
    }

    #[test]
    fn pending_reads_are_capped_and_overflow_fails_at_once() {
        let mut m = isolated();
        for _ in 0..MAX_PENDING_READS {
            let (_, out) = m.read().unwrap();
            assert!(out.reads.is_empty());
        }
        let (req, out) = m.read().unwrap();
        assert_eq!(out.reads, vec![(req, Err(Error::Expired))]);
        assert_eq!(m.reads.len(), MAX_PENDING_READS, "overflow is not queued");
        // Expiry frees the slots again.
        for _ in 0..READ_EXPIRY_TICKS {
            m.tick().unwrap();
        }
        assert!(m.reads.is_empty());
        let (_, out) = m.read().unwrap();
        assert!(out.reads.is_empty(), "room again after expiry");
    }

    #[test]
    fn scan_continues_past_a_compacted_candidate() {
        let cfg = Config {
            id: 1,
            voters: vec![1],
            election_ticks: 3,
            heartbeat_ticks: 1,
            seed: 1,
        };
        let mut m = Member::new(Replica::open(cfg, MemWal::default()).unwrap(), 0);
        while m.replica().node().role() != Role::Leader {
            m.tick().unwrap();
        }
        let submit = |m: &mut Member<MemWal, _>, write| {
            let (_, out) = m.submit(write).unwrap();
            out.writes[0].1.clone()
        };
        // Same key, actor and reason throughout: rev 1 creates "a", rev 2 deletes it,
        // rev 3 re-creates the key as "x" (the write that is retried below).
        let mut del = w(1, "");
        del.value = None;
        del.verb = Verb::Delete;
        assert_eq!(submit(&mut m, w(0, "a")), Ok(1));
        assert_eq!(submit(&mut m, del), Ok(2));
        assert_eq!(submit(&mut m, w(0, "x")), Ok(3));
        m.replica.propose(&Command::Compact { rev: 2 }).unwrap();
        // Candidates 1 and 2 have unreadable history, but candidate 3 is readable and
        // matches: the scan must not give up at the first compacted one.
        assert_eq!(m.applied_as(&w(0, "x")), Applied::At(3));
        let mut out = Out::default();
        m.writes.insert(
            (1, 7),
            PendingWrite {
                write: w(0, "x"),
                deadline: u64::MAX,
                sent: None,
            },
        );
        m.propose(1, (1, 7), w(0, "x"), &mut out).unwrap();
        assert_eq!(out.writes, vec![((1, 7), Ok(3))]);
    }

    fn raft_msg() -> Message {
        Message {
            from: 2,
            to: 3,
            term: 7,
            body: fleetr_raft::Body::Vote {
                last_index: 5,
                last_term: 6,
            },
        }
    }

    #[test]
    fn envelope_round_trips_and_rejects_truncation() {
        let write = Write {
            key: b"Pod/web".to_vec(),
            expected: 4,
            value: Some(b"{\"x\":1}".to_vec()),
            audit: Audit::new("alice", Some("why")),
            at_ms: 1_700_000_000_123,
            floor: 9,
            also: None,
            verb: Verb::Status,
        };
        let bind = Write {
            also: Some(Also {
                key: b"Node/n1".to_vec(),
                expected: 3,
                value: b"{\"n\":2}".to_vec(),
            }),
            ..write.clone()
        };
        let delete = Write {
            value: None,
            audit: Audit::new("bob", None),
            ..write.clone()
        };
        let bodies = vec![
            Body::Raft(raft_msg()),
            Body::Forward {
                req: (11, 12),
                write: write.clone(),
            },
            Body::Forward {
                req: (1, 2),
                write: delete,
            },
            Body::Forward {
                req: (1, 3),
                write: bind,
            },
            Body::Written {
                req: (3, 4),
                result: Ok(42),
            },
            Body::Written {
                req: (3, 5),
                result: Err(Error::Conflict { actual: 8 }),
            },
            Body::Written {
                req: (3, 6),
                result: Err(Error::Invalid(vec![])),
            },
            Body::ReadIndex { req: (5, 6) },
            Body::ReadAt {
                req: (5, 7),
                index: Some(99),
            },
            Body::ReadAt {
                req: (5, 8),
                index: None,
            },
            Body::DenialAudit {
                id: (7, 8),
                record: DenialRecord {
                    identity: "mallory".into(),
                    verb: Verb::Delete,
                    kind: Some(PolicyKind::Deployment),
                    name: Some("web".into()),
                    reason: "no matching rule".into(),
                    policy_revision: Some(9),
                    count: 3,
                },
                at_ms: 1_700,
                floor: 41,
            },
            Body::PeerHealth { snapshot_index: 77 },
            Body::DenialAck {
                id: (7, 8),
                recorded: true,
            },
            Body::DenialAck {
                id: (7, 9),
                recorded: false,
            },
            Body::DenialAudit {
                id: (0, 0),
                record: DenialRecord {
                    identity: "mallory".into(),
                    verb: Verb::Audit,
                    kind: None,
                    name: None,
                    reason: "policy snapshot not ready".into(),
                    policy_revision: None,
                    count: 1,
                },
                at_ms: 1_800,
                floor: 0,
            },
        ];
        for body in bodies {
            let env = Envelope {
                from: 1,
                to: 2,
                body,
            };
            let bytes = env.encode();
            assert_eq!(Envelope::decode(&bytes), Ok(env.clone()), "{env:?}");
            for cut in 0..bytes.len() {
                assert!(
                    Envelope::decode(&bytes[..cut]).is_err(),
                    "a {cut}-byte prefix of {env:?} must not decode"
                );
            }
            let mut long = bytes.clone();
            long.push(0);
            assert_eq!(Envelope::decode(&long), Err(DecodeError::TrailingBytes));
        }
    }

    #[test]
    fn envelope_decode_rejects_garbage_without_panicking() {
        assert_eq!(Envelope::decode(&[]), Err(DecodeError::Truncated));
        let mut b = vec![200u8];
        b.extend_from_slice(&[0; 16]);
        assert_eq!(Envelope::decode(&b), Err(DecodeError::BadTag(200)));
        // A length prefix far beyond the input must not allocate or panic.
        let mut b = vec![T_FORWARD];
        b.extend_from_slice(&[0; 32]);
        b.extend_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(Envelope::decode(&b), Err(DecodeError::Truncated));
        // Non-UTF-8 actor.
        let env = Envelope {
            from: 1,
            to: 2,
            body: Body::Forward {
                req: (1, 1),
                write: w(0, "x"),
            },
        };
        let mut bytes = env.encode();
        let at = bytes.windows(1).rposition(|c| c == b"a").unwrap();
        bytes[at] = 0xff;
        assert_eq!(Envelope::decode(&bytes), Err(DecodeError::BadUtf8));
        // Pseudo-random bytes never panic.
        let mut x = 0x9e3779b97f4a7c15u64;
        for len in 0..200 {
            let junk: Vec<u8> = (0..len)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    x as u8
                })
                .collect();
            let _ = Envelope::decode(&junk);
        }
    }

    #[test]
    fn peer_health_report_records_until_the_peer_proves_the_index() {
        let mut m = isolated();
        let report = |from, snapshot_index| Envelope {
            from,
            to: 1,
            body: Body::PeerHealth { snapshot_index },
        };
        // A non-member and a self-report are not recorded.
        m.receive(report(9, 10)).unwrap();
        m.receive(report(1, 10)).unwrap();
        assert_eq!(m.snapshot_inconsistent_at(9), None);
        assert_eq!(m.snapshot_inconsistent_at(1), None);
        // A member report records, and a later report only raises it.
        m.receive(report(2, 10)).unwrap();
        m.receive(report(2, 7)).unwrap();
        assert_eq!(m.snapshot_inconsistent_at(2), Some(10));
        let raft = |body| Envelope {
            from: 2,
            to: 1,
            body: Body::Raft(Message {
                from: 2,
                to: 1,
                term: 1,
                body,
            }),
        };
        // Neither a failure reply nor success short of the index is proof.
        m.receive(raft(fleetr_raft::Body::AppendResp {
            success: false,
            index: 10,
        }))
        .unwrap();
        m.receive(raft(fleetr_raft::Body::AppendResp {
            success: true,
            index: 9,
        }))
        .unwrap();
        assert_eq!(m.snapshot_inconsistent_at(2), Some(10));
        // Success at the index clears it.
        m.receive(raft(fleetr_raft::Body::AppendResp {
            success: true,
            index: 10,
        }))
        .unwrap();
        assert_eq!(m.snapshot_inconsistent_at(2), None);
        // A done SnapshotResp at the index clears a fresh report too;
        // a progress ack does not.
        m.receive(report(2, 12)).unwrap();
        m.receive(raft(fleetr_raft::Body::SnapshotResp {
            index: 12,
            term: 1,
            received: 5,
            gap: false,
            done: false,
        }))
        .unwrap();
        assert_eq!(m.snapshot_inconsistent_at(2), Some(12));
        m.receive(raft(fleetr_raft::Body::SnapshotResp {
            index: 12,
            term: 1,
            received: 5,
            gap: false,
            done: true,
        }))
        .unwrap();
        assert_eq!(m.snapshot_inconsistent_at(2), None);
    }

    /// Three members with manual message delivery (no faults).
    fn three() -> Vec<Member<MemWal>> {
        (1..=3)
            .map(|id| {
                let cfg = Config {
                    id,
                    voters: vec![1, 2, 3],
                    election_ticks: 3,
                    heartbeat_ticks: 1,
                    seed: id * 2 + 1,
                };
                Member::new(Replica::open(cfg, MemWal::default()).unwrap(), 0)
            })
            .collect()
    }

    /// Deliver every message in `outs`, recursively, without ticking.
    fn deliver(ms: &mut [Member<MemWal>], outs: Vec<Out>) {
        let mut queue: Vec<Envelope> = outs.into_iter().flat_map(|o| o.messages).collect();
        while let Some(env) = queue.pop() {
            let to = (env.to - 1) as usize;
            let out = ms[to].receive(env).unwrap();
            queue.extend(out.messages);
        }
    }

    /// Tick and deliver until `done` holds for every member (bounded).
    fn settle(ms: &mut [Member<MemWal>], done: impl Fn(&Member<MemWal>) -> bool) {
        for _ in 0..200 {
            if ms.iter().all(&done) {
                return;
            }
            let outs: Vec<Out> = ms.iter_mut().map(|m| m.tick().unwrap()).collect();
            deliver(ms, outs);
        }
        panic!("members did not settle");
    }

    fn leader(ms: &[Member<MemWal>]) -> usize {
        ms.iter()
            .position(|m| m.replica().node().role() == Role::Leader)
            .expect("a leader")
    }

    #[test]
    fn leader_history_compaction_advances_every_member_and_keeps_audit() {
        let mut ms = three();
        settle(&mut ms, |m| m.replica().node().leader().is_some());
        // Five lease-style rewrites of one key, revisions 1..=5.
        for rev in 0..5 {
            let l = leader(&ms);
            let (_, out) = ms[l].submit(w(rev, &format!("v{rev}"))).unwrap();
            deliver(&mut ms, vec![out]);
            settle(&mut ms, |m| m.store().current_revision() == rev + 1);
        }
        let l = leader(&ms);
        let out = ms[l].compact_history(4).unwrap();
        deliver(&mut ms, vec![out]);
        settle(&mut ms, |m| m.store().compacted_revision() == 4);
        for m in &ms {
            // Below the window: an explicit error, never a silent empty read.
            let key = crate::api::key(crate::types::Kind::Lease, "k");
            assert_eq!(
                m.store().get(&key, Some(2)),
                Err(fleetr_store::Error::Compacted { compacted: 4 })
            );
            // Inside the window the retained state still answers.
            assert!(m.store().get(&key, Some(4)).unwrap().is_some());
            assert!(m.store().get(&key, None).unwrap().is_some());
            // Audit of compacted revisions was archived, not dropped.
            let recs = m.replica().audit(&AuditQuery::default()).unwrap();
            let revs: Vec<Revision> = recs.iter().map(|r| r.revision).collect();
            assert_eq!(revs, vec![1, 2, 3, 4, 5], "member {}", m.id());
        }
    }

    #[test]
    fn propose_conf_demotes_and_promotes_through_the_leader_only() {
        let mut ms = three();
        settle(&mut ms, |m| m.replica().node().commit() > 0);
        let l = leader(&ms);
        let victim = (1..=3).find(|id| *id != ms[l].id()).unwrap();
        let f = (victim - 1) as usize;

        // A follower cannot propose a membership change: Raft refuses
        // it, nothing is sent, and the membership is unchanged.
        let (proposed, out) = ms[f].propose_conf(ConfChange::Demote(victim)).unwrap();
        assert_eq!(proposed, None);
        assert!(out.messages.is_empty());
        assert!(ms[f].replica().node().membership().voters.contains(&victim));

        // The leader demotes the victim to learner; every member sees
        // the new membership once the entry replicates.
        let (proposed, out) = ms[l].propose_conf(ConfChange::Demote(victim)).unwrap();
        assert!(proposed.is_some(), "leader demote must be accepted");
        deliver(&mut ms, vec![out]);
        settle(&mut ms, |m| {
            m.replica().node().membership().learners.contains(&victim)
        });
        for m in &ms {
            assert!(!m.replica().node().membership().voters.contains(&victim));
        }

        // Promoting a voter (not a learner) does not apply and is
        // refused without proposing an entry.
        let leader_id = ms[l].id();
        let (proposed, out) = ms[l].propose_conf(ConfChange::Promote(leader_id)).unwrap();
        assert_eq!(proposed, None);
        assert!(out.messages.is_empty());

        // The leader promotes the learner back to voter.
        let (proposed, out) = ms[l].propose_conf(ConfChange::Promote(victim)).unwrap();
        assert!(proposed.is_some(), "leader promote must be accepted");
        deliver(&mut ms, vec![out]);
        settle(&mut ms, |m| {
            m.replica().node().membership().voters.contains(&victim)
        });
    }

    #[test]
    fn history_compaction_is_leader_only_and_never_floods_the_log() {
        let mut ms = three();
        settle(&mut ms, |m| m.replica().node().leader().is_some());
        let l = leader(&ms);
        let (_, out) = ms[l].submit(w(0, "x")).unwrap();
        deliver(&mut ms, vec![out]);
        settle(&mut ms, |m| m.store().current_revision() == 1);
        let (_, out) = ms[l].submit(w(1, "y")).unwrap();
        deliver(&mut ms, vec![out]);
        settle(&mut ms, |m| m.store().current_revision() == 2);

        // A follower proposes nothing.
        let f = (0..3).find(|&i| i != l).unwrap();
        let out = ms[f].compact_history(2).unwrap();
        assert!(out.messages.is_empty());
        assert_eq!(ms[f].store().compacted_revision(), 0);

        // The leader proposes once; repeats while it is unapplied (messages not
        // delivered) add no further Compact entries, whatever rev they ask for.
        let first = ms[l].compact_history(2).unwrap();
        assert!(!first.messages.is_empty(), "the proposal must replicate");
        for _ in 0..5 {
            let out = ms[l].compact_history(2).unwrap();
            assert!(out.messages.is_empty());
        }
        let compacts = ms[l]
            .replica()
            .node()
            .log()
            .iter()
            .filter(|e| matches!(Command::decode(&e.data), Some(Command::Compact { .. })))
            .count();
        assert_eq!(compacts, 1);
        // Out-of-range revs are no-ops too (checked after the pending one settles).
        deliver(&mut ms, vec![first]);
        settle(&mut ms, |m| m.store().compacted_revision() == 2);
        let l = leader(&ms);
        assert!(ms[l].compact_history(2).unwrap().messages.is_empty());
        assert!(ms[l].compact_history(99).unwrap().messages.is_empty());
    }

    #[test]
    fn log_compaction_truncates_the_log_and_keeps_state_and_writes() {
        let cfg = Config {
            id: 1,
            voters: vec![1],
            election_ticks: 3,
            heartbeat_ticks: 1,
            seed: 1,
        };
        let mut m = Member::new(Replica::open(cfg, MemWal::default()).unwrap(), 0);
        while m.replica().node().role() != Role::Leader {
            m.tick().unwrap();
        }
        for rev in 0..5 {
            let (_, out) = m.submit(w(rev, &format!("v{rev}"))).unwrap();
            assert_eq!(out.writes[0].1, Ok(rev + 1));
        }
        assert!(!m.replica().node().log().is_empty());
        let applied = m.replica().applied();
        m.compact_log().unwrap();
        assert!(m.replica().node().log().is_empty(), "log truncated");
        assert_eq!(
            m.replica().node().snapshot().map(|s| s.index),
            Some(applied)
        );
        // State intact and the next write still lands.
        assert_eq!(m.store().current_revision(), 5);
        let (_, out) = m.submit(w(5, "v5")).unwrap();
        assert_eq!(out.writes[0].1, Ok(6));
        // A second call with a one-entry log still works; an empty log is a no-op
        // only after truncating that entry.
        m.compact_log().unwrap();
        assert!(m.replica().node().log().is_empty());
        let out = m.compact_log().unwrap();
        assert!(out.messages.is_empty());
    }

    fn denial_record(identity: &str) -> DenialRecord {
        DenialRecord {
            identity: identity.into(),
            verb: Verb::Delete,
            kind: Some(PolicyKind::Deployment),
            name: Some("web".into()),
            reason: "no matching rule".into(),
            policy_revision: Some(1),
            count: 1,
        }
    }

    #[test]
    fn peer_denial_audit_is_capped_per_peer_per_window_and_drops_are_counted() {
        let cfg = Config {
            id: 1,
            voters: vec![1],
            election_ticks: 3,
            heartbeat_ticks: 1,
            seed: 1,
        };
        let mut m = Member::new(Replica::open(cfg, MemWal::default()).unwrap(), 0);
        while m.replica().node().role() != Role::Leader {
            m.tick().unwrap();
        }
        // A written store, so denial records are proposable at all.
        let (_, out) = m.submit(w(0, "x")).unwrap();
        assert_eq!(out.writes[0].1, Ok(1));

        // One peer floods past the cap, stamping each record a whole
        // window later than the last: the untrusted `at_ms` must not reset
        // its allowance, only the leader's tick clock may.
        let excess = 5;
        for i in 0..DENIAL_CAP_PER_WINDOW + excess {
            let env = Envelope {
                from: 2,
                to: 1,
                body: Body::DenialAudit {
                    id: (1, i as u64 + 1),
                    record: denial_record("mallory"),
                    at_ms: i as u64 * DENIAL_WINDOW_MS,
                    floor: m.store().current_revision(),
                },
            };
            m.receive(env).unwrap();
        }
        assert_eq!(
            m.store().current_revision(),
            1 + DENIAL_CAP_PER_WINDOW as u64,
            "only the cap's worth of peer records reached the log"
        );
        assert_eq!(m.denial_dropped(), excess as u64, "drops are counted");

        // The cap is per peer: another member's honest record still lands.
        let env = Envelope {
            from: 3,
            to: 1,
            body: Body::DenialAudit {
                id: (2, 1),
                record: denial_record("alice"),
                at_ms: 0,
                floor: m.store().current_revision(),
            },
        };
        m.receive(env).unwrap();
        assert_eq!(
            m.store().current_revision(),
            2 + DENIAL_CAP_PER_WINDOW as u64
        );
        assert_eq!(m.denial_dropped(), excess as u64);

        // After a window of ticks the first peer may emit again.
        for _ in 0..DENIAL_WINDOW_MS / 50 {
            m.tick().unwrap();
        }
        let env = Envelope {
            from: 2,
            to: 1,
            body: Body::DenialAudit {
                id: (1, 10_000),
                record: denial_record("mallory"),
                at_ms: 0,
                floor: m.store().current_revision(),
            },
        };
        m.receive(env).unwrap();
        assert_eq!(
            m.store().current_revision(),
            3 + DENIAL_CAP_PER_WINDOW as u64
        );
        assert_eq!(m.denial_dropped(), excess as u64);
    }

    #[test]
    fn pending_denials_stay_bounded_across_ticks_with_no_leader_known() {
        let mut m = isolated();
        assert_eq!(m.replica().node().leader(), None, "test premise");
        // Fill the queue through the host path; overflow drops are counted.
        for _ in 0..DENIAL_CAP_PER_WINDOW + 3 {
            m.submit_denial(denial_record("mallory"), 0).unwrap();
        }
        assert_eq!(m.pending_denials.len(), DENIAL_CAP_PER_WINDOW);
        assert_eq!(m.denial_dropped(), 3);

        // A later coalescer window flushes into the still-full queue on
        // tick: the queue must not grow past the cap, and those records
        // are counted as dropped too.
        let flushed = 10;
        for i in 0..flushed {
            let ready = m
                .denial_coalescer
                .observe(denial_record(&format!("user-{i}")), 0);
            assert!(ready.is_empty(), "nothing expired yet");
        }
        for _ in 0..DENIAL_WINDOW_MS / 50 {
            m.tick().unwrap();
            assert!(
                m.pending_denials.len() <= DENIAL_CAP_PER_WINDOW,
                "pending denials grew past the cap with no leader known"
            );
        }
        assert_eq!(m.pending_denials.len(), DENIAL_CAP_PER_WINDOW);
        assert_eq!(m.denial_dropped(), 3 + flushed as u64);
    }
    fn denial_audit_count(m: &Member<MemWal>) -> usize {
        m.replica()
            .audit(&AuditQuery::default())
            .unwrap()
            .iter()
            .filter(|r| r.denial.is_some())
            .count()
    }

    /// Seed a three-member cluster to revision 1 and return the leader index.
    fn seeded_three() -> (Vec<Member<MemWal>>, usize) {
        let mut ms = three();
        settle(&mut ms, |m| m.replica().node().leader().is_some());
        let l = leader(&ms);
        let (_, out) = ms[l].submit(w(0, "x")).unwrap();
        deliver(&mut ms, vec![out]);
        settle(&mut ms, |m| m.store().current_revision() == 1);
        let l = leader(&ms);
        (ms, l)
    }

    #[test]
    fn denial_forwarded_to_a_leader_that_steps_down_is_recorded_once_by_the_next() {
        let (mut ms, old) = seeded_three();
        let origin = (0..3).find(|&i| i != old).unwrap();
        // Forward to the old leader, then drop the forward: the leader
        // steps down (partitioned away below) before proposing it.
        let out = ms[origin]
            .submit_denial(denial_record("mallory"), 1_234)
            .unwrap();
        assert!(
            out.messages
                .iter()
                .any(|e| matches!(e.body, Body::DenialAudit { .. }) && e.to == ms[old].id()),
            "forwarded to the known leader first"
        );
        assert_eq!(ms[origin].pending_denials.len(), 1, "retained until acked");
        // Partition the old leader away: tick and deliver only among the
        // other two until they elect a leader, the origin re-forwards,
        // and the record lands.
        for _ in 0..500 {
            if ms[origin].pending_denials.is_empty()
                && (0..3)
                    .filter(|&i| i != old)
                    .all(|i| ms[i].store().current_revision() == 2)
            {
                break;
            }
            let outs: Vec<Out> = (0..3)
                .filter(|&i| i != old)
                .map(|i| ms[i].tick().unwrap())
                .collect();
            let mut queue: Vec<Envelope> = outs.into_iter().flat_map(|o| o.messages).collect();
            while let Some(env) = queue.pop() {
                let to = (env.to - 1) as usize;
                if to == old {
                    continue; // partitioned: never reaches the old leader
                }
                let out = ms[to].receive(env).unwrap();
                queue.extend(out.messages);
            }
        }
        assert!(
            ms[origin].pending_denials.is_empty(),
            "acked by the new leader"
        );
        for i in (0..3).filter(|&i| i != old) {
            assert_eq!(ms[i].store().current_revision(), 2, "member {}", ms[i].id());
            assert_eq!(denial_audit_count(&ms[i]), 1, "recorded exactly once");
        }
        // The old leader rejoins: still exactly one record everywhere.
        settle(&mut ms, |m| m.store().current_revision() == 2);
        for _ in 0..30 {
            let outs: Vec<Out> = ms.iter_mut().map(|m| m.tick().unwrap()).collect();
            deliver(&mut ms, outs);
        }
        for m in &ms {
            assert_eq!(m.store().current_revision(), 2);
            assert_eq!(denial_audit_count(m), 1, "no double record after rejoin");
        }
    }

    #[test]
    fn denial_acknowledged_by_the_first_leader_is_not_re_forwarded_or_doubled() {
        let (mut ms, l) = seeded_three();
        let origin = (0..3).find(|&i| i != l).unwrap();
        let out = ms[origin]
            .submit_denial(denial_record("mallory"), 1_234)
            .unwrap();
        let id = out
            .messages
            .iter()
            .find_map(|e| match e.body {
                Body::DenialAudit { id, .. } => Some(id),
                _ => None,
            })
            .expect("forwarded with an id");
        deliver(&mut ms, vec![out]);
        for _ in 0..200 {
            if ms[origin].pending_denials.is_empty()
                && ms.iter().all(|m| m.store().current_revision() == 2)
            {
                break;
            }
            let outs: Vec<Out> = ms.iter_mut().map(|m| m.tick().unwrap()).collect();
            deliver(&mut ms, outs);
        }
        assert!(
            ms[origin].pending_denials.is_empty(),
            "ack settled the record"
        );
        // A duplicate forward of the same id (ack lost on the wire) is
        // acked again, not proposed again.
        let dup = Envelope {
            from: ms[origin].id(),
            to: ms[l].id(),
            body: Body::DenialAudit {
                id,
                record: denial_record("mallory"),
                at_ms: 1_234,
                floor: 1,
            },
        };
        let out = ms[l].receive(dup).unwrap();
        assert!(
            out.messages.iter().any(|e| matches!(
                e.body,
                Body::DenialAck { id: acked, recorded: true } if acked == id
            )),
            "duplicate is acked"
        );
        assert_eq!(
            ms[l].store().current_revision(),
            2,
            "duplicate not proposed"
        );
        // And the origin never re-forwards it on later ticks.
        for _ in 0..30 {
            let outs: Vec<Out> = ms.iter_mut().map(|m| m.tick().unwrap()).collect();
            assert!(
                outs.iter()
                    .flat_map(|o| &o.messages)
                    .all(|e| !matches!(e.body, Body::DenialAudit { .. })),
                "acknowledged record re-forwarded"
            );
            deliver(&mut ms, outs);
        }
        for m in &ms {
            assert_eq!(denial_audit_count(m), 1);
        }
    }

    #[test]
    fn denial_duplicate_reforwarded_to_a_new_leader_is_acked_not_reproposed() {
        let (mut ms, old) = seeded_three();
        let origin = (0..3).filter(|&i| i != old).nth(1).unwrap();
        let out = ms[origin]
            .submit_denial(denial_record("mallory"), 1_234)
            .unwrap();
        let forward = out
            .messages
            .iter()
            .find(|e| matches!(e.body, Body::DenialAudit { .. }))
            .expect("forwarded to the old leader")
            .clone();
        let id = match forward.body {
            Body::DenialAudit { id, .. } => id,
            _ => unreachable!(),
        };
        // The old leader proposes and commits it (revision 2 everywhere);
        // pretend its ack was lost, so the origin still holds the record.
        deliver(&mut ms, vec![out]);
        for _ in 0..200 {
            if ms.iter().all(|m| m.store().current_revision() == 2) {
                break;
            }
            let outs: Vec<Out> = ms.iter_mut().map(|m| m.tick().unwrap()).collect();
            deliver(&mut ms, outs);
        }
        assert!(ms.iter().all(|m| m.store().current_revision() == 2));
        // Partition the old leader away; the other two elect a new leader,
        // which has the record in its audit log but never proposed it, so
        // it holds no dedupe entry for `(origin, id)`.
        let mut new = None;
        for _ in 0..500 {
            if let Some(i) = (0..3)
                .filter(|&i| i != old)
                .find(|&i| ms[i].replica().node().role() == Role::Leader)
            {
                new = Some(i);
                break;
            }
            let outs: Vec<Out> = (0..3)
                .filter(|&i| i != old)
                .map(|i| ms[i].tick().unwrap())
                .collect();
            let mut queue: Vec<Envelope> = outs.into_iter().flat_map(|o| o.messages).collect();
            while let Some(env) = queue.pop() {
                let to = (env.to - 1) as usize;
                if to == old {
                    continue; // partitioned
                }
                let out = ms[to].receive(env).unwrap();
                queue.extend(out.messages);
            }
        }
        let new = new.expect("the remaining two elect a leader");
        assert_ne!(new, origin, "test premise: ack travels on the wire");
        // The lost-ack re-forward reaches the new leader: it must ack the
        // record as already recorded, not propose it a second time.
        let dup = Envelope {
            to: ms[new].id(),
            ..forward
        };
        let out = ms[new].receive(dup).unwrap();
        assert!(
            out.messages.iter().any(|e| matches!(
                e.body,
                Body::DenialAck { id: acked, recorded: true } if acked == id
            )),
            "duplicate to the new leader is acked as recorded"
        );
        assert_eq!(
            ms[new].store().current_revision(),
            2,
            "duplicate not proposed again"
        );
        assert_eq!(denial_audit_count(&ms[new]), 1, "recorded exactly once");
        // A genuinely distinct record with identical fields, queued after
        // the logged one (floor at revision 2), is not settled by it: the
        // new leader proposes it.
        let distinct = Envelope {
            from: ms[origin].id(),
            to: ms[new].id(),
            body: Body::DenialAudit {
                id: (id.0, id.1 + 1),
                record: denial_record("mallory"),
                at_ms: 1_234,
                floor: 2,
            },
        };
        ms[new].receive(distinct).unwrap();
        for _ in 0..200 {
            if ms[new].store().current_revision() == 3 {
                break;
            }
            let outs: Vec<Out> = (0..3)
                .filter(|&i| i != old)
                .map(|i| ms[i].tick().unwrap())
                .collect();
            let mut queue: Vec<Envelope> = outs.into_iter().flat_map(|o| o.messages).collect();
            while let Some(env) = queue.pop() {
                let to = (env.to - 1) as usize;
                if to == old {
                    continue; // partitioned
                }
                let out = ms[to].receive(env).unwrap();
                queue.extend(out.messages);
            }
        }
        assert_eq!(
            ms[new].store().current_revision(),
            3,
            "distinct identical record proposed, not settled by the earlier one"
        );
        assert_eq!(denial_audit_count(&ms[new]), 2);
    }

    #[test]
    fn denial_retry_budget_expires_and_counts_the_drop() {
        let mut m = isolated();
        heartbeat(&mut m);
        let out = m.submit_denial(denial_record("mallory"), 0).unwrap();
        let mut forwards = out
            .messages
            .iter()
            .filter(|e| matches!(e.body, Body::DenialAudit { .. }))
            .count();
        assert_eq!(forwards, 1, "sent at once to the known leader");
        // The leader never acks (every forward is dropped here): the
        // origin re-forwards on the retry cadence, then gives up.
        for _ in 0..10_000 {
            if m.pending_denials.is_empty() {
                break;
            }
            heartbeat(&mut m);
            let out = m.tick().unwrap();
            forwards += out
                .messages
                .iter()
                .filter(|e| matches!(e.body, Body::DenialAudit { .. }))
                .count();
        }
        assert!(
            m.pending_denials.is_empty(),
            "budget expiry drops the record"
        );
        assert_eq!(forwards, DENIAL_MAX_ATTEMPTS as usize);
        assert_eq!(m.denial_dropped(), 1, "the expiry drop is counted");
    }

    fn pod_write(expected: Revision, image: &str, ready: bool) -> Write {
        let mut pod = Pod::default();
        pod.metadata.name = "web".into();
        pod.metadata.resource_version = expected;
        pod.spec.containers = vec![crate::types::Container {
            name: "main".into(),
            image: image.into(),
            ..Default::default()
        }];
        pod.status.ready = ready;
        Write::put(pod, Audit::new("a", None), 0).unwrap()
    }

    /// fleetr-api#143: a spec write naming a version the leader has not
    /// applied yet (here the create is still uncommitted in its log, the
    /// same shape as a newly elected leader lagging its log) must not be
    /// proposed unmerged: once the create applies, the CAS would match
    /// and the forged status would land. The origin's retry lands the
    /// honest part after the leader catches up, re-merged.
    #[test]
    fn write_at_unapplied_expected_version_is_deferred_until_leader_applies_it() {
        let mut ms = three();
        settle(&mut ms, |m| m.replica().node().commit() > 0);
        let l = leader(&ms);
        // Create Pod/web but do not deliver the replication messages:
        // the entry is in the leader's log, unapplied (revision still 0).
        let (_, create_out) = ms[l].submit(pod_write(0, "a", false)).unwrap();
        assert_eq!(ms[l].store().current_revision(), 0, "create unapplied");
        let log_len = ms[l].replica().node().log().len();
        // A forged spec write at the version the create will land at.
        let (_, forged_out) = ms[l].submit(pod_write(1, "b", true)).unwrap();
        assert_eq!(
            ms[l].replica().node().log().len(),
            log_len,
            "a write at an unapplied expected version must not be proposed yet"
        );
        deliver(&mut ms, vec![create_out, forged_out]);
        settle(&mut ms, |m| m.store().current_revision() == 2);
        let kv = ms[l]
            .store()
            .get(&key(Kind::Pod, "web"), None)
            .unwrap()
            .expect("pod stored");
        let pod: Pod = from_json(std::str::from_utf8(&kv.value).unwrap()).unwrap();
        assert_eq!(pod.spec.containers[0].image, "b", "honest part lands");
        assert!(!pod.status.ready, "forged status must not land unmerged");
    }

    /// fleetr-api#143, RBAC freshness shape: a newly elected leader that
    /// has not committed an entry of its own term may hold unapplied
    /// prior-term entries (a revocation, a status update), so it defers
    /// every write until its no-op commits; the origin retry then lands.
    #[test]
    fn leader_without_committed_current_term_entry_defers_writes() {
        let mut ms = three();
        settle(&mut ms, |m| m.replica().node().commit() > 0);
        let old = leader(&ms);
        let (_, out) = ms[old].submit(w(0, "x")).unwrap();
        deliver(&mut ms, vec![out]);
        settle(&mut ms, |m| m.store().current_revision() == 1);

        // Isolate the old leader; the followers elect a new one. Deliver
        // only between the followers, so the new leader's no-op cannot
        // commit (its Append to the old leader is dropped, and no
        // follower AppendResp is delivered back either: stop as soon as
        // a follower leads).
        let followers: Vec<usize> = (0..3).filter(|&i| i != old).collect();
        let mut new_leader = None;
        for _ in 0..200 {
            if let Some(&i) = followers
                .iter()
                .find(|&&i| ms[i].replica().node().role() == Role::Leader)
            {
                new_leader = Some(i);
                break;
            }
            let outs: Vec<Out> = followers.iter().map(|&i| ms[i].tick().unwrap()).collect();
            let mut queue: Vec<Envelope> = outs.into_iter().flat_map(|o| o.messages).collect();
            while let Some(env) = queue.pop() {
                let to = (env.to - 1) as usize;
                if to == old {
                    continue;
                }
                // Vote responses elect the candidate; Append responses
                // would commit its no-op, so hold those back.
                if matches!(
                    &env.body,
                    Body::Raft(m) if matches!(m.body, fleetr_raft::Body::AppendResp { .. })
                ) {
                    continue;
                }
                let out = ms[to].receive(env).unwrap();
                queue.extend(out.messages);
            }
        }
        let l = new_leader.expect("followers elect a new leader");
        let node = ms[l].replica().node();
        let committed_term = node.entry(node.commit()).map(|e| e.term).unwrap_or(0);
        assert!(
            committed_term < node.term(),
            "test premise: no current-term entry committed yet"
        );
        let log_len = node.log().len();
        let (req, out) = ms[l].submit(w(1, "y")).unwrap();
        assert!(out.writes.is_empty(), "deferred, not answered");
        assert_eq!(
            ms[l].replica().node().log().len(),
            log_len,
            "write must not be proposed before the leader catches up"
        );

        // Rejoin everyone: the no-op commits, the origin retry proposes
        // the write, and it lands at revision 2.
        let mut answer = None;
        for _ in 0..200 {
            if answer.is_some() {
                break;
            }
            let outs: Vec<Out> = ms.iter_mut().map(|m| m.tick().unwrap()).collect();
            let mut queue: Vec<Envelope> = Vec::new();
            for out in outs {
                for (r, result) in &out.writes {
                    if *r == req {
                        answer = Some(result.clone());
                    }
                }
                queue.extend(out.messages);
            }
            while let Some(env) = queue.pop() {
                let to = (env.to - 1) as usize;
                let out = ms[to].receive(env).unwrap();
                for (r, result) in &out.writes {
                    if *r == req {
                        answer = Some(result.clone());
                    }
                }
                queue.extend(out.messages);
            }
        }
        assert_eq!(answer, Some(Ok(2)), "honest write lands on retry");
    }
}
