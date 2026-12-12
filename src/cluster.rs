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
//! Exactly-once application. Every write is a store CAS on the version it replaces, so
//! `(key, expected version)` is the write's idempotency key: once one copy applies, the
//! key's version moves and every other copy fails its CAS. A copy that fails is checked
//! against the store history: if the write that replaced `expected` carries the same
//! value, actor and reason, it was this write and its revision is returned instead of the
//! conflict. A proposal whose log index was taken over by another leader is resolved the
//! same way, or left to the origin's retry.
//!
//! shortcut: only CAS writes are idempotent; a blind write (Put without a precondition)
//! would need a replicated dedupe table keyed by a client request id in fleetr-store. All
//! API writes are CAS today, so none is needed yet.
//!
//! Linearizable reads. [`Member::read`] asks the leader for a ReadIndex (Raft confirms
//! leadership with a quorum first), waits until the local store has applied that index,
//! and returns the store revision it may read at. A deposed or partitioned leader cannot
//! gather the quorum, so it cannot serve a stale linearizable read.

use crate::api::{check_audit, key, Audit, Error, Resource};
use crate::types::to_canonical_json;
use fleetr_raft::{Index, Input, Message, NodeId, Term};
use fleetr_store::replica::{Ready, Replica, Wal};
use fleetr_store::{AuditQuery, AuditSegment, Command, MemAudit, Revision, Store};
use std::collections::BTreeMap;
use std::io;

/// A request id: the origin's incarnation (see [`Member::new`]) and a sequence number.
/// Unique per origin across restarts, so a late reply to a request of an earlier run can
/// never complete a new one.
pub type ReqId = (u64, u64);

/// Ticks the origin waits for a reply before re-sending a request to the current leader.
pub const RETRY_TICKS: u64 = 10;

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
}

impl Write {
    /// Create or replace `obj`; its `resourceVersion` is the CAS precondition (0 = create).
    pub fn put<T: Resource>(mut obj: T, audit: Audit, at_ms: u64) -> Result<Write, Error> {
        check_audit(&audit)?;
        obj.check().map_err(Error::Invalid)?;
        let expected = obj.meta().resource_version;
        // Stored with version 0 so the bytes do not depend on the revision they land at.
        obj.meta_mut().resource_version = 0;
        Ok(Write {
            key: key(T::KIND, &obj.meta().name),
            expected,
            value: Some(to_canonical_json(&obj).into_bytes()),
            audit,
            at_ms,
            floor: 0,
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
        })
    }

    fn command(&self) -> Command {
        Command::Audited {
            actor: self.audit.actor.clone(),
            reason: self.audit.reason.clone(),
            cmd: Box::new(Command::Stamped {
                at_ms: self.at_ms,
                cmd: Box::new(Command::Cas {
                    key: self.key.clone(),
                    expected_mod_rev: self.expected,
                    value: self.value.clone(),
                }),
            }),
        }
    }
}

/// A message between members. The host delivers it to `to`; it may drop or reorder it.
// shortcut: no wire encoding yet; the transport (fleetr#7) adds one.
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
}

/// What one call produced for the host.
#[derive(Debug, Default)]
pub struct Out {
    pub messages: Vec<Envelope>,
    /// Completed writes: the revision the write landed at, or why it was refused.
    pub writes: Vec<(ReqId, Result<Revision, Error>)>,
    /// Completed linearizable reads: a revision that includes every write acknowledged
    /// before the read was submitted. Read the store at it (`Store::get(.., Some(rev))`).
    pub reads: Vec<(ReqId, Revision)>,
}

struct PendingWrite {
    write: Write,
    /// Tick of the last send; `None` = send at the next chance.
    sent: Option<u64>,
}

struct PendingRead {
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
    read_ctx: BTreeMap<u64, (NodeId, ReqId)>,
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
            read_ctx: BTreeMap::new(),
        }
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
    /// Give the replica back, e.g. to take its WAL after a simulated crash.
    pub fn into_replica(self) -> Replica<W, A> {
        self.replica
    }

    /// Submit a write; its outcome comes back in a later [`Out::writes`].
    pub fn submit(&mut self, mut write: Write) -> io::Result<(ReqId, Out)> {
        write.floor = self.store().current_revision();
        let req = self.new_req();
        self.writes.insert(req, PendingWrite { write, sent: None });
        let mut out = Out::default();
        self.route(&mut out)?;
        Ok((req, out))
    }

    /// Request a linearizable read; the revision to read at comes back in [`Out::reads`].
    pub fn read(&mut self) -> io::Result<(ReqId, Out)> {
        let req = self.new_req();
        self.reads.insert(
            req,
            PendingRead {
                sent: None,
                index: None,
            },
        );
        let mut out = Out::default();
        self.route(&mut out)?;
        Ok((req, out))
    }

    pub fn tick(&mut self) -> io::Result<Out> {
        self.tick += 1;
        let mut out = Out::default();
        let ready = self.replica.step(Input::Tick)?;
        self.absorb(ready, &mut out);
        self.route(&mut out)?;
        Ok(out)
    }

    pub fn receive(&mut self, env: Envelope) -> io::Result<Out> {
        let mut out = Out::default();
        let from = env.from;
        match env.body {
            Body::Raft(m) => {
                let ready = self.replica.step(Input::Message(m))?;
                self.absorb(ready, &mut out);
            }
            Body::Forward { req, write } => self.propose(from, req, write, &mut out)?,
            Body::Written { req, result } => self.written(req, result, &mut out),
            Body::ReadIndex { req } => self.read_index(from, req, &mut out)?,
            Body::ReadAt { req, index } => self.read_at(req, index, &mut out),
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
                Err(e) if ours => Some(self.applied_as(&p.write).ok_or(e.into())),
                _ => self.applied_as(&p.write).map(Ok),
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
            out.reads.push((req, self.store().current_revision()));
        }
    }

    /// The revision `w` landed at, if the store history shows it applied: the write that
    /// replaced version `w.expected` of `w.key` after `w.floor` has `w`'s value, actor and
    /// reason. `None` if not, or if that history was compacted away.
    fn applied_as(&self, w: &Write) -> Option<Revision> {
        let store = self.store();
        let q = AuditQuery {
            key_prefix: w.key.clone(),
            revisions: w.floor.max(w.expected) + 1..=Revision::MAX,
            ..AuditQuery::default()
        };
        let value_at =
            |rev| (store.get(&w.key, Some(rev)).ok()).map(|kv| kv.map(|kv| (kv.mod_rev, kv.value)));
        self.replica
            .audit(&q)
            .into_iter()
            .filter(|r| r.key == w.key && r.actor == w.audit.actor && r.reason == w.audit.reason)
            .find(|r| {
                let before = value_at(r.revision - 1).map(|kv| kv.map_or(0, |(rev, _)| rev));
                before == Some(w.expected)
                    && value_at(r.revision).map(|kv| kv.map(|(_, v)| v)) == Some(w.value.clone())
            })
            .map(|r| r.revision)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fleetr_raft::{Config, Role};
    use fleetr_store::replica::MemWal;

    fn w(expected: Revision, value: &str) -> Write {
        Write {
            key: b"k".to_vec(),
            expected,
            value: Some(value.into()),
            audit: Audit::new("a", None),
            at_ms: 0,
            floor: 0,
        }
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
        assert_eq!(m.applied_as(&w(1, "x")), None);
        assert_eq!(m.applied_as(&w(0, "x")), Some(1));
        assert_eq!(m.applied_as(&w(2, "x")), Some(3));
        let (_, out) = m.read().unwrap();
        assert_eq!(out.reads.len(), 1);
        assert_eq!(out.reads[0].1, 3);
    }
}
