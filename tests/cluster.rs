//! Three API members over a lossy, reordering network with leader crashes and partitions,
//! run on the `fleetr_sim::Sim` harness (seeded drop / delay / partition / crash faults).

use fleetr_api::api::{Audit, Error};
use fleetr_api::cluster::{Also, Envelope, Member, Out, ReqId, Write};
use fleetr_api::types::{to_canonical_json, Lease, Node as NodeObj, ObjectMeta, Pod};
use fleetr_raft::{Config, NodeId, Role};
use fleetr_sim::{Faults, Input, Node, Rng, Sim, Time};
use fleetr_store::replica::{MemWal, Replica, Wal};
use fleetr_store::{AuditQuery, Revision};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io;
use std::rc::Rc;

const N: u64 = 3;

/// The "disk" of one member. Shared so that `Node::recover` (which only has `&self`) can
/// reopen the replica from exactly what was persisted, while everything else is dropped.
#[derive(Clone, Default)]
struct DiskWal(Rc<RefCell<MemWal>>);

impl Wal for DiskWal {
    fn load(
        &self,
    ) -> (
        fleetr_raft::HardState,
        Option<fleetr_raft::Snapshot>,
        Vec<fleetr_raft::Entry>,
    ) {
        self.0.borrow().load()
    }
    fn save_snapshot(&mut self, s: &fleetr_raft::Snapshot) -> io::Result<()> {
        self.0.borrow_mut().save_snapshot(s)
    }
    fn save_hard_state(&mut self, hs: fleetr_raft::HardState) -> io::Result<()> {
        self.0.borrow_mut().save_hard_state(hs)
    }
    fn append(&mut self, entries: &[fleetr_raft::Entry]) -> io::Result<()> {
        self.0.borrow_mut().append(entries)
    }
}

/// Client-visible answers; they outlive crashes of the node that produced them.
#[derive(Default)]
struct Answers {
    /// (origin node, tag) -> write outcome.
    writes: BTreeMap<(NodeId, u64), Result<Revision, Error>>,
    /// (origin node, tag) -> revision of a completed linearizable read.
    reads: BTreeMap<(NodeId, u64), Revision>,
}

#[derive(Debug)]
enum Cmd {
    Write { tag: u64, write: Write },
    Read { tag: u64 },
}

/// `Member` as a simulator node. Sim node `i` is raft node `i + 1`.
struct Wrapped {
    member: Member<DiskWal>,
    cfg: Config,
    disk: DiskWal,
    incarnation: u64,
    /// Volatile: requests in flight at this node, lost on crash.
    pending_writes: BTreeMap<ReqId, u64>,
    pending_reads: BTreeMap<ReqId, u64>,
    answers: Rc<RefCell<Answers>>,
}

impl Wrapped {
    fn boot(cfg: Config, disk: DiskWal, incarnation: u64, answers: Rc<RefCell<Answers>>) -> Self {
        let replica = Replica::open(cfg.clone(), disk.clone()).expect("open");
        Wrapped {
            member: Member::new(replica, incarnation),
            cfg,
            disk,
            incarnation,
            pending_writes: BTreeMap::new(),
            pending_reads: BTreeMap::new(),
            answers,
        }
    }

    fn finish(&mut self, out: Out) -> Vec<(usize, Envelope)> {
        let id = self.member.id();
        let mut answers = self.answers.borrow_mut();
        for (req, res) in out.writes {
            let tag = self.pending_writes.remove(&req).expect("unknown write");
            assert!(
                answers.writes.insert((id, tag), res).is_none(),
                "write answered twice"
            );
        }
        for (req, result) in out.reads {
            let tag = self.pending_reads.remove(&req).expect("unknown read");
            // No scenario here leaves a read unanswered past its deadline, so
            // an expiry would be a bug, not an answer to record.
            let rev = result.expect("read expired in a scenario that answers it");
            assert!(
                answers.reads.insert((id, tag), rev).is_none(),
                "read answered twice"
            );
        }
        out.messages
            .into_iter()
            .map(|env| ((env.to - 1) as usize, env))
            .collect()
    }
}

impl Node for Wrapped {
    type Msg = Envelope;
    type Cmd = Cmd;

    fn handle(&mut self, _now: Time, input: Input<Envelope, Cmd>) -> Vec<(usize, Envelope)> {
        let out = match input {
            Input::Tick => self.member.tick().unwrap(),
            Input::Message { msg, .. } => self.member.receive(msg).unwrap(),
            Input::Command(Cmd::Write { tag, write }) => {
                let (req, out) = self.member.submit(write).unwrap();
                self.pending_writes.insert(req, tag);
                out
            }
            Input::Command(Cmd::Read { tag }) => {
                let (req, out) = self.member.read().unwrap();
                self.pending_reads.insert(req, tag);
                out
            }
        };
        self.finish(out)
    }

    /// kill -9: only the WAL survives; the new incarnation keeps request ids unique.
    fn recover(&self) -> Self {
        let incarnation = self.incarnation + 1;
        let mut cfg = self.cfg.clone();
        cfg.seed = cfg.seed.wrapping_add(incarnation.wrapping_mul(0x9e37_79b9));
        Wrapped::boot(cfg, self.disk.clone(), incarnation, self.answers.clone())
    }
}

/// A three-member cluster on the simulator. Node ids in this API are raft ids (1..=N).
struct Cluster {
    sim: Sim<Wrapped>,
    answers: Rc<RefCell<Answers>>,
    next_tag: u64,
}

impl Cluster {
    fn new(seed: u64, drop: u32) -> Self {
        let answers = Rc::new(RefCell::new(Answers::default()));
        let mut seeds = Rng::new(seed ^ 0x5eed);
        let nodes = (1..=N)
            .map(|id| {
                let cfg = Config {
                    id,
                    voters: (1..=N).collect(),
                    election_ticks: 10,
                    heartbeat_ticks: 2,
                    seed: seeds.next_u64(),
                };
                Wrapped::boot(cfg, DiskWal::default(), 1, answers.clone())
            })
            .collect();
        let faults = Faults {
            drop,
            max_delay: 2,
            ..Faults::NONE
        };
        Cluster {
            sim: Sim::new(nodes, seed, faults),
            answers,
            next_tag: 0,
        }
    }

    fn up(&self, id: NodeId) -> Option<&Member<DiskWal>> {
        let i = (id - 1) as usize;
        self.sim.is_up(i).then(|| &self.sim.node(i).member)
    }

    fn live(&self) -> Vec<NodeId> {
        (1..=N).filter(|&id| self.up(id).is_some()).collect()
    }

    fn leader(&self) -> Option<NodeId> {
        (1..=N)
            .filter_map(|id| self.up(id))
            .filter(|m| m.replica().node().role() == Role::Leader)
            .max_by_key(|m| m.replica().node().term())
            .map(|m| m.id())
    }

    fn below(&mut self, n: u64) -> u64 {
        self.sim.rng().below(n)
    }

    fn chance(&mut self, permille: u32) -> bool {
        self.sim.rng().chance(permille)
    }

    /// Submits at a live node; the returned key identifies the answer.
    fn submit(&mut self, id: NodeId, write: Write) -> (NodeId, u64) {
        self.next_tag += 1;
        let tag = self.next_tag;
        assert!(self
            .sim
            .command((id - 1) as usize, Cmd::Write { tag, write }));
        (id, tag)
    }

    fn read(&mut self, id: NodeId) -> (NodeId, u64) {
        self.next_tag += 1;
        let tag = self.next_tag;
        assert!(self.sim.command((id - 1) as usize, Cmd::Read { tag }));
        (id, tag)
    }

    fn write_answer(&self, key: (NodeId, u64)) -> Option<Result<Revision, Error>> {
        self.answers.borrow().writes.get(&key).cloned()
    }

    fn read_answer(&self, key: (NodeId, u64)) -> Option<Revision> {
        self.answers.borrow().reads.get(&key).copied()
    }

    fn all_writes(&self) -> BTreeMap<(NodeId, u64), Result<Revision, Error>> {
        self.answers.borrow().writes.clone()
    }

    fn all_reads(&self) -> BTreeMap<(NodeId, u64), Revision> {
        self.answers.borrow().reads.clone()
    }

    /// Messages from or to `id` are lost until [`Cluster::heal`].
    fn cut(&mut self, id: NodeId) {
        self.sim.partition(&[(id - 1) as usize]);
    }

    fn heal(&mut self) {
        self.sim.heal();
    }

    fn crash(&mut self, id: NodeId) {
        self.sim.crash((id - 1) as usize);
    }

    fn start(&mut self, id: NodeId) {
        self.sim.restart((id - 1) as usize);
    }

    fn stats(&self) -> fleetr_sim::Stats {
        self.sim.stats()
    }

    fn now(&self) -> u64 {
        self.sim.now()
    }

    fn step(&mut self) {
        self.sim.step();
    }

    fn run_until(&mut self, max: u64, mut done: impl FnMut(&Cluster) -> bool) -> bool {
        for _ in 0..max {
            if done(self) {
                return true;
            }
            self.step();
        }
        done(self)
    }
}

/// Canonical stored bytes of a valid Lease `name` whose label `v` is `tag`.
fn lease_bytes(name: &str, tag: &str) -> Vec<u8> {
    let mut lease = Lease::default();
    lease.metadata.name = name.into();
    lease.metadata.labels.insert("v".into(), tag.into());
    to_canonical_json(&lease).into_bytes()
}

/// A valid CAS write of `Lease/<name>`, distinguishable by `tag`.
fn write(name: &str, expected: Revision, tag: &str) -> Write {
    Write {
        key: format!("Lease/{name}").into_bytes(),
        expected,
        value: Some(lease_bytes(name, tag)),
        audit: Audit::new("client", Some("test")),
        at_ms: 0,
        floor: 0,
        also: None,
        verb: if expected == 0 {
            fleetr_api::policy::Verb::Create
        } else {
            fleetr_api::policy::Verb::Update
        },
    }
}

#[derive(Default, Debug)]
struct Stats {
    /// The leader crashed after the write had committed but before the origin heard back,
    /// so the write was re-proposed: the case idempotency exists for.
    crashed_after_apply: usize,
    crashed_before_apply: usize,
    /// Simulator counters summed over seeds: the network faults really fired.
    dropped: u64,
    reordered: u64,
    crashes: u64,
}

/// A client updates one key through a follower while the leader is killed at a random
/// point of each write. Every write must be acknowledged with the revision it landed at and
/// applied exactly once.
fn crash_seed(seed: u64, stats: &mut Stats) {
    let mut net = Cluster::new(seed, 50);
    assert!(net.run_until(500, |n| n.leader().is_some()), "no leader");
    let mut version = 0;
    let mut revs = Vec::new();
    for i in 0..6 {
        assert!(
            net.run_until(3000, |n| n.leader().is_some()),
            "seed {seed}: no leader"
        );
        let leader = net.leader().unwrap();
        let origin = (1..=N).find(|&id| id != leader).unwrap();
        let value = format!("v{i}");
        let req = net.submit(origin, write("k", version, &value));
        let before = net.up(leader).unwrap().store().current_revision();
        let wait = net.below(12);
        net.run_until(wait, |_| false);
        let applied = net.up(leader).unwrap().store().current_revision() > before;
        if applied && net.write_answer(req).is_none() {
            stats.crashed_after_apply += 1;
        } else if !applied {
            stats.crashed_before_apply += 1;
        }
        net.crash(leader);
        let back = net.now() + 15 + net.below(20);
        let answered = net.run_until(3000, |n| n.write_answer(req).is_some());
        // Restart the old leader if it is still down, so it must catch up later.
        while net.now() < back {
            net.step();
        }
        net.start(leader);
        assert!(answered, "seed {seed}: write {i} never answered");
        let rev = net.write_answer(req).unwrap();
        let rev = rev.unwrap_or_else(|e| panic!("seed {seed}: write {i} failed: {e:?}"));
        version = rev;
        revs.push((rev, value));
    }
    // Converge, then check the history on every node: exactly one store write per client
    // write, each at the acknowledged revision with its value.
    let last = revs.last().unwrap().0;
    assert!(
        net.run_until(3000, |n| (1..=N).all(|id| n
            .up(id)
            .unwrap()
            .store()
            .current_revision()
            >= last)),
        "seed {seed}: no convergence"
    );
    for id in 1..=N {
        let m = net.up(id).unwrap();
        let recs = m
            .replica()
            .audit(&AuditQuery {
                key_prefix: b"Lease/k".to_vec(),
                ..AuditQuery::default()
            })
            .unwrap();
        let got: Vec<Revision> = recs.iter().map(|r| r.revision).collect();
        let want: Vec<Revision> = revs.iter().map(|(r, _)| *r).collect();
        assert_eq!(got, want, "seed {seed}: node {id} history");
        for (rev, value) in &revs {
            let kv = m.store().get(b"Lease/k", Some(*rev)).unwrap().unwrap();
            assert_eq!(kv.value, lease_bytes("k", value));
        }
    }
    let st = net.stats();
    stats.dropped += st.dropped;
    stats.reordered += st.reordered;
    stats.crashes += st.crashes;
}

#[test]
fn leader_crash_during_write_applies_it_exactly_once() {
    let mut stats = Stats::default();
    for seed in 0..100 {
        crash_seed(seed, &mut stats);
    }
    // Guard against a vacuous pass: the dangerous interleaving must actually happen.
    assert!(stats.crashed_after_apply > 50, "{stats:?}");
    assert!(stats.crashed_before_apply > 50, "{stats:?}");
    assert!(
        stats.dropped > 100 && stats.reordered > 100 && stats.crashes >= 600,
        "{stats:?}"
    );
}

#[test]
fn partitioned_old_leader_serves_no_stale_linearizable_read() {
    for seed in 0..50 {
        let mut net = Cluster::new(seed, 0);
        assert!(net.run_until(500, |n| n.leader().is_some()));
        let old = net.leader().unwrap();
        net.cut(old);
        // The majority elects a new leader and acknowledges a write the old one never sees.
        assert!(net.run_until(500, |n| n.leader().is_some_and(|l| l != old)));
        let new = (1..=N)
            .filter(|&id| id != old)
            .find(|&id| net.up(id).unwrap().replica().node().role() == Role::Leader)
            .unwrap();
        let req = net.submit(new, write("k", 0, "x"));
        assert!(net.run_until(500, |n| n.write_answer(req).is_some()));
        let acked = net.write_answer(req).unwrap().unwrap();
        // The old leader's local store is stale: a plain read there would miss the write.
        assert!(net.up(old).unwrap().store().current_revision() < acked);
        // A linearizable read at the old leader must not complete while it is cut off...
        let r = net.read(old);
        net.run_until(300, |_| false);
        assert!(
            net.read_answer(r).is_none(),
            "seed {seed}: stale read served"
        );
        // ...and once healed, it completes at a revision that includes the write.
        net.heal();
        assert!(net.run_until(1000, |n| n.read_answer(r).is_some()));
        let read_rev = net.read_answer(r).unwrap();
        assert!(read_rev >= acked, "seed {seed}");
        let kv = net.up(old).unwrap().store().get(b"Lease/k", Some(read_rev));
        assert_eq!(kv.unwrap().unwrap().value, lease_bytes("k", "x"));
    }
}

/// Random partitions, drops and leader crashes with concurrent writers and readers: every
/// completed linearizable read returns a revision at least as new as every write
/// acknowledged before the read was submitted.
#[test]
fn linearizable_reads_never_go_back_under_faults() {
    let (mut served, mut acked_writes, mut refused_writes) = (0, 0, 0);
    let (mut partitions, mut crashes) = (0, 0);
    for seed in 0..60 {
        let mut net = Cluster::new(seed, 100);
        // (origin, req) of each read -> highest acknowledged write revision at submit time.
        let mut floors = BTreeMap::new();
        let mut versions = BTreeMap::new();
        // (origin, req) of each write -> its key and unique value.
        let mut submitted = BTreeMap::new();
        for _ in 0..600 {
            let acked = net
                .all_writes()
                .values()
                .filter_map(|r| r.clone().ok())
                .max()
                .unwrap_or(0);
            let live = net.live();
            let id = live[net.below(live.len() as u64) as usize];
            match net.below(20) {
                0..=3 => {
                    let r = net.read(id);
                    floors.insert(r, acked);
                }
                4..=6 => {
                    let k = format!("k{}", net.below(3));
                    let v: Revision = *versions.get(&k).unwrap_or(&0);
                    let value = format!("{}", submitted.len());
                    let req = net.submit(id, write(&k, v, &value));
                    submitted.insert(req, (k, value));
                }
                7 => {
                    net.heal();
                    if net.chance(500) {
                        net.cut(id);
                    }
                }
                8 if net.leader().is_some() && live.len() == N as usize => {
                    let l = net.leader().unwrap();
                    net.crash(l);
                }
                9 => {
                    for d in 1..=N {
                        if net.up(d).is_none() {
                            net.start(d);
                        }
                    }
                }
                _ => {}
            }
            net.step();
            // Track the latest acknowledged version per key so later writes usually succeed.
            for m in (1..=N).filter_map(|id| net.up(id)) {
                for k in ["k0", "k1", "k2"] {
                    if let Ok(Some(kv)) = m.store().get(format!("Lease/{k}").as_bytes(), None) {
                        let v = versions.entry(k.to_string()).or_insert(0);
                        *v = (*v).max(kv.mod_rev);
                    }
                }
            }
        }
        partitions += net.stats().partitions;
        crashes += net.stats().crashes;
        for (key, rev) in &net.all_reads() {
            assert!(*rev >= floors[key], "seed {seed}: read {key:?} went back");
            served += 1;
        }
        // Heal, then check every write answer against the history of the most advanced node:
        // an acknowledged write is the write at its revision, a refused one never applied.
        net.heal();
        for id in 1..=N {
            if net.up(id).is_none() {
                net.start(id);
            }
        }
        net.run_until(1000, |_| false);
        let m = (1..=N)
            .filter_map(|id| net.up(id))
            .max_by_key(|m| m.store().current_revision())
            .unwrap();
        let history = m.replica().audit(&AuditQuery::default()).unwrap();
        let value_at = |key: &str, rev| m.store().get(key.as_bytes(), Some(rev)).unwrap();
        for (req, res) in &net.all_writes() {
            let (key, value) = &submitted[req];
            let full = format!("Lease/{key}");
            let landed = history.iter().find(|r| {
                r.key == full.as_bytes()
                    && value_at(&full, r.revision)
                        .is_some_and(|kv| kv.value == lease_bytes(key, value))
            });
            match res {
                Ok(rev) => {
                    assert_eq!(
                        landed.map(|r| r.revision),
                        Some(*rev),
                        "seed {seed}: {req:?}"
                    );
                    acked_writes += 1;
                }
                Err(e) => {
                    assert!(
                        landed.is_none(),
                        "seed {seed}: {req:?} applied but got {e:?}"
                    );
                    refused_writes += 1;
                }
            }
        }
    }
    assert!(
        partitions > 100 && crashes > 100,
        "{partitions} partitions, {crashes} crashes"
    );
    assert!(served > 500, "too few reads served: {served}");
    assert!(
        acked_writes > 300 && refused_writes > 100,
        "{acked_writes} acked, {refused_writes} refused"
    );
}

/// A follower forwards hand-crafted malformed writes. The leader must refuse each before
/// proposing it: the origin gets a typed error, no log entry or store revision appears, the
/// Kind stays decodable, and a valid write to the same Kind still applies.
#[test]
fn malformed_forwarded_writes_are_rejected_before_proposal() {
    let mut net = Cluster::new(7, 0);
    assert!(net.run_until(500, |n| n.leader().is_some()), "no leader");
    let leader = net.leader().unwrap();
    let follower = (1..=N).find(|&id| id != leader).unwrap();
    let good = write("a", 0, "x");

    let mut wrong_kind = good.clone();
    wrong_kind.key = b"Pod/a".to_vec(); // a Lease body under a Pod key
    let mut name_mismatch = good.clone();
    name_mismatch.key = b"Lease/b".to_vec();
    let mut nonzero_version = good.clone();
    nonzero_version.value = Some(
        String::from_utf8(good.value.clone().unwrap())
            .unwrap()
            .replace("\"resourceVersion\":0", "\"resourceVersion\":5")
            .into_bytes(),
    );
    assert_ne!(
        nonzero_version.value, good.value,
        "test must change the bytes"
    );
    let mut nonzero_create_revision = good.clone();
    nonzero_create_revision.value = Some(
        String::from_utf8(good.value.clone().unwrap())
            .unwrap()
            .replace("\"createRevision\":0", "\"createRevision\":5")
            .into_bytes(),
    );
    assert_ne!(
        nonzero_create_revision.value, good.value,
        "test must change the bytes"
    );
    let mut nonempty_uid = good.clone();
    nonempty_uid.value = Some(
        String::from_utf8(good.value.clone().unwrap())
            .unwrap()
            .replace("\"uid\":\"\"", "\"uid\":\"Lease/a@5\"")
            .into_bytes(),
    );
    assert_ne!(nonempty_uid.value, good.value, "test must change the bytes");
    let mut invalid_name = write("A_b", 0, "x");
    invalid_name.key = b"Lease/A_b".to_vec();
    let mut no_actor = good.clone();
    no_actor.audit = Audit::new("  ", None);
    let mut bad_key = good.clone();
    bad_key.key = b"Widget/a".to_vec();
    let mut garbage = good.clone();
    garbage.value = Some(vec![0xff, 0xfe, b'{']);
    let mut not_json = good.clone();
    not_json.value = Some(b"not json".to_vec());
    let mut bad_delete = good.clone();
    bad_delete.key = b"nokind".to_vec();
    bad_delete.value = None;
    bad_delete.verb = fleetr_api::policy::Verb::Delete;

    type Check = fn(&Error) -> bool;
    let cases: Vec<(&str, Write, Check)> = vec![
        ("garbage bytes", garbage, |e| {
            matches!(e, Error::Rejected(_))
        }),
        ("not json", not_json, |e| matches!(e, Error::Rejected(_))),
        ("wrong kind body", wrong_kind, |e| {
            matches!(e, Error::Rejected(_))
        }),
        ("name/key mismatch", name_mismatch, |e| {
            matches!(e, Error::Rejected(_))
        }),
        ("nonzero resourceVersion", nonzero_version, |e| {
            matches!(e, Error::Rejected(_))
        }),
        ("nonzero createRevision", nonzero_create_revision, |e| {
            matches!(e, Error::Rejected(_))
        }),
        ("nonempty uid", nonempty_uid, |e| {
            matches!(e, Error::Rejected(_))
        }),
        (
            "failed validate()",
            invalid_name,
            |e| matches!(e, Error::Invalid(v) if !v.is_empty()),
        ),
        ("empty actor", no_actor, |e| {
            matches!(e, Error::MissingActor)
        }),
        ("unknown kind", bad_key, |e| matches!(e, Error::Rejected(_))),
        ("delete with bad key", bad_delete, |e| {
            matches!(e, Error::Rejected(_))
        }),
    ];
    // Let the new leader's no-op entry commit so the baseline is steady.
    net.run_until(100, |_| false);
    let before: Vec<Revision> = (1..=N)
        .map(|id| net.up(id).unwrap().store().current_revision())
        .collect();
    let log_before = net.up(leader).unwrap().replica().applied();
    for (name, w, is_expected) in cases {
        let req = net.submit(follower, w);
        assert!(
            net.run_until(500, |n| n.write_answer(req).is_some()),
            "{name}: no answer"
        );
        let err = net.write_answer(req).unwrap().expect_err(name);
        assert!(is_expected(&err), "{name}: unexpected {err:?}");
    }
    // Nothing reached the log: the leader applied no new entry and no store moved.
    net.run_until(100, |_| false);
    assert_eq!(net.up(leader).unwrap().replica().applied(), log_before);
    for id in 1..=N {
        assert_eq!(
            net.up(id).unwrap().store().current_revision(),
            before[(id - 1) as usize],
            "node {id}"
        );
    }
    // The Kind is still usable: a valid write from the same follower applies.
    let req = net.submit(follower, good);
    assert!(net.run_until(500, |n| n.write_answer(req).is_some()));
    assert!(net.write_answer(req).unwrap().is_ok());
    // A malformed write submitted at the leader itself is rejected the same way.
    let req = net.submit(leader, write("Z", 0, "x"));
    assert!(net.run_until(500, |n| n.write_answer(req).is_some()));
    assert!(matches!(
        net.write_answer(req).unwrap(),
        Err(Error::Invalid(_))
    ));
}

/// A write forwarded into a partition is abandoned at its deadline with a typed error and
/// is not retried after the partition heals, so it never applies late.
#[test]
fn expired_write_never_applies_after_quorum_recovers() {
    let mut net = Cluster::new(11, 0);
    assert!(net.run_until(500, |n| n.leader().is_some()), "no leader");
    let leader = net.leader().unwrap();
    let follower = (1..=N).find(|&id| id != leader).unwrap();
    net.run_until(100, |_| false);
    let key = b"Lease/late".to_vec();
    let before = net.up(leader).unwrap().store().current_revision();

    // The follower is cut off, then submits: its forward is lost, and without expiry it
    // would be re-sent after the heal and applied.
    net.cut(follower);
    let req = net.submit(follower, write("late", 0, "x"));
    assert!(
        net.run_until(5_000, |n| n.write_answer(req).is_some()),
        "the write was never answered"
    );
    assert_eq!(net.write_answer(req), Some(Err(Error::Expired)));

    // Quorum recovers; give a stale retry every chance to arrive.
    net.heal();
    net.run_until(1_000, |_| false);
    for id in 1..=N {
        let store = net.up(id).unwrap().store();
        assert!(
            store.get(&key, None).unwrap().is_none(),
            "node {id} applied an expired write"
        );
        assert_eq!(store.current_revision(), before, "node {id} moved");
    }
    // The origin answered once and the cluster still takes new writes.
    assert_eq!(net.all_writes().len(), 1);
    let ok = net.submit(follower, write("fresh", 0, "y"));
    assert!(net.run_until(2_000, |n| n.write_answer(ok).is_some()));
    assert!(net.write_answer(ok).unwrap().is_ok());
}

/// Stored bytes of `Pod/<name>`, bound to `node` when given.
fn pod_bytes(name: &str, node: Option<&str>) -> Vec<u8> {
    let mut pod = Pod {
        metadata: ObjectMeta {
            name: name.into(),
            ..Default::default()
        },
        ..Default::default()
    };
    pod.spec.containers = vec![fleetr_api::types::Container {
        name: "main".into(),
        image: "img".into(),
        ..Default::default()
    }];
    pod.spec.node_name = node.map(str::to_string);
    to_canonical_json(&pod).into_bytes()
}

fn node_bytes(name: &str) -> Vec<u8> {
    let node = NodeObj {
        metadata: ObjectMeta {
            name: name.into(),
            ..Default::default()
        },
        ..Default::default()
    };
    to_canonical_json(&node).into_bytes()
}

fn raw_write(key: &str, expected: Revision, value: Vec<u8>) -> Write {
    Write {
        key: key.as_bytes().to_vec(),
        expected,
        value: Some(value),
        audit: Audit::new("sched", Some("bind")),
        at_ms: 0,
        floor: 0,
        also: None,
        verb: if expected == 0 {
            fleetr_api::policy::Verb::Create
        } else {
            fleetr_api::policy::Verb::Update
        },
    }
}

/// A bind of Pod `pod` (at `pod_rv`) to node `n1` (at `node_rv`), as `Write::bind` builds it.
fn bind_write(pod: &str, pod_rv: Revision, node_rv: Revision) -> Write {
    Write {
        also: Some(Also {
            key: b"Node/n1".to_vec(),
            expected: node_rv,
            value: node_bytes("n1"),
        }),
        verb: fleetr_api::policy::Verb::Bind,
        ..raw_write(&format!("Pod/{pod}"), pod_rv, pod_bytes(pod, Some("n1")))
    }
}

/// Create Node n1 and Pods p1, p2 through the cluster; returns their revisions.
fn seed_bind_objects(net: &mut Cluster, origin: NodeId) -> (Revision, Revision, Revision) {
    let mut revs = Vec::new();
    for (key, value) in [
        ("Node/n1", node_bytes("n1")),
        ("Pod/p1", pod_bytes("p1", None)),
        ("Pod/p2", pod_bytes("p2", None)),
    ] {
        let req = net.submit(origin, raw_write(key, 0, value));
        assert!(net.run_until(3000, |n| n.write_answer(req).is_some()));
        revs.push(net.write_answer(req).unwrap().unwrap());
    }
    (revs[0], revs[1], revs[2])
}

/// A bind written through a follower while the leader crashes at a random point applies
/// exactly once: one revision moves both the Pod and the Node on every member, and a second
/// bind from the same snapshot (another Pod, same Node version) conflicts.
fn bind_crash_seed(seed: u64, stats: &mut Stats) {
    let mut net = Cluster::new(seed, 50);
    assert!(net.run_until(500, |n| n.leader().is_some()), "no leader");
    let leader = net.leader().unwrap();
    let origin = (1..=N).find(|&id| id != leader).unwrap();
    let (node_rv, p1_rv, p2_rv) = seed_bind_objects(&mut net, origin);
    assert!(net.run_until(3000, |n| n.leader().is_some()));
    let leader = net.leader().unwrap();
    let origin = (1..=N).find(|&id| id != leader).unwrap();

    let req = net.submit(origin, bind_write("p1", p1_rv, node_rv));
    let before = net.up(leader).unwrap().store().current_revision();
    let wait = net.below(12);
    net.run_until(wait, |_| false);
    let applied = net.up(leader).unwrap().store().current_revision() > before;
    if applied && net.write_answer(req).is_none() {
        stats.crashed_after_apply += 1;
    } else if !applied {
        stats.crashed_before_apply += 1;
    }
    net.crash(leader);
    let back = net.now() + 15 + net.below(20);
    let answered = net.run_until(3000, |n| n.write_answer(req).is_some());
    while net.now() < back {
        net.step();
    }
    net.start(leader);
    assert!(answered, "seed {seed}: bind never answered");
    let rev = net
        .write_answer(req)
        .unwrap()
        .unwrap_or_else(|e| panic!("seed {seed}: bind failed: {e:?}"));
    assert!(
        net.run_until(3000, |n| (1..=N).all(|id| n
            .up(id)
            .unwrap()
            .store()
            .current_revision()
            >= rev)),
        "seed {seed}: no convergence"
    );
    for id in 1..=N {
        let m = net.up(id).unwrap();
        for (key, at_rev) in [("Pod/p1", p1_rv), ("Node/n1", node_rv)] {
            let recs = m
                .replica()
                .audit(&AuditQuery {
                    key_prefix: key.as_bytes().to_vec(),
                    ..AuditQuery::default()
                })
                .unwrap();
            let got: Vec<Revision> = recs.iter().map(|r| r.revision).collect();
            assert_eq!(got, [at_rev, rev], "seed {seed}: node {id} {key} history");
        }
        let kv = m.store().get(b"Pod/p1", None).unwrap().unwrap();
        assert_eq!(kv.value, pod_bytes("p1", Some("n1")));
        assert_eq!(kv.mod_rev, rev);
    }
    // Same snapshot, other Pod: the Node moved, so the bind conflicts and writes nothing.
    let req = net.submit(origin, bind_write("p2", p2_rv, node_rv));
    assert!(net.run_until(3000, |n| n.write_answer(req).is_some()));
    assert_eq!(
        net.write_answer(req).unwrap(),
        Err(Error::Conflict { actual: rev }),
        "seed {seed}"
    );
    let st = net.stats();
    stats.dropped += st.dropped;
    stats.reordered += st.reordered;
    stats.crashes += st.crashes;
}

#[test]
fn leader_crash_during_bind_applies_it_exactly_once() {
    let mut stats = Stats::default();
    for seed in 0..100 {
        bind_crash_seed(seed, &mut stats);
    }
    // Guard against a vacuous pass: the dangerous interleaving must actually happen.
    assert!(stats.crashed_after_apply > 20, "{stats:?}");
    assert!(stats.crashed_before_apply > 20, "{stats:?}");
    assert!(stats.dropped > 100 && stats.crashes >= 100, "{stats:?}");
}

/// A two-key write is only a Pod-to-Node bind: anything else is refused before proposal.
#[test]
fn malformed_forwarded_binds_are_rejected_before_proposal() {
    let mut net = Cluster::new(9, 0);
    assert!(net.run_until(500, |n| n.leader().is_some()), "no leader");
    let leader = net.leader().unwrap();
    let follower = (1..=N).find(|&id| id != leader).unwrap();
    let (node_rv, p1_rv, _) = seed_bind_objects(&mut net, follower);
    let good = bind_write("p1", p1_rv, node_rv);

    let mut cases: Vec<(&str, Write)> = Vec::new();
    let mut c = good.clone();
    c.also.as_mut().unwrap().key = b"Pod/p2".to_vec();
    cases.push(("second key is a Pod", c));
    let mut c = good.clone();
    c.also.as_mut().unwrap().value = b"not json".to_vec();
    cases.push(("second value is not a Node", c));
    let mut c = good.clone();
    c.also.as_mut().unwrap().key = b"Node/other".to_vec();
    cases.push(("second value names another Node", c));
    let mut c = good.clone();
    c.value = None;
    cases.push(("the Pod is deleted", c));
    let mut c = good.clone();
    c.key = b"Lease/p1".to_vec();
    cases.push(("first key is a Lease", c));
    let mut c = good.clone();
    c.also.as_mut().unwrap().key = c.key.clone();
    cases.push(("same key twice", c));

    net.run_until(100, |_| false);
    let before: Vec<Revision> = (1..=N)
        .map(|id| net.up(id).unwrap().store().current_revision())
        .collect();
    for (name, w) in cases {
        let req = net.submit(follower, w);
        assert!(
            net.run_until(500, |n| n.write_answer(req).is_some()),
            "{name}"
        );
        let err = net.write_answer(req).unwrap().expect_err(name);
        assert!(
            matches!(err, Error::Rejected(_) | Error::Invalid(_)),
            "{name}: {err:?}"
        );
    }
    net.run_until(100, |_| false);
    for id in 1..=N {
        assert_eq!(
            net.up(id).unwrap().store().current_revision(),
            before[(id - 1) as usize],
            "node {id}"
        );
    }
    let req = net.submit(follower, good);
    assert!(net.run_until(500, |n| n.write_answer(req).is_some()));
    assert!(net.write_answer(req).unwrap().is_ok());
}
