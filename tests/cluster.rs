//! Three API members over a lossy, reordering network with leader crashes and partitions.
//!
//! shortcut: drives the members with its own small network loop (reusing the raft
//! simulator's seeded `Rng`), like fleetr-store's tests/replicated.rs, because fleetr-sim
//! cannot host a state machine yet; move once it can (fleetr-project/fleetr-sim#1).

use fleetr_api::api::{Audit, Error};
use fleetr_api::cluster::{Envelope, Member, Out, ReqId, Write};
use fleetr_raft::sim::Rng;
use fleetr_raft::{Config, NodeId, Role};
use fleetr_store::replica::{MemWal, Replica};
use fleetr_store::{AuditQuery, Revision};
use std::collections::{BTreeMap, BTreeSet};

const N: u64 = 3;

enum Slot {
    Up(Box<Member<MemWal>>),
    /// Crashed: only the WAL survives.
    Down(MemWal),
}

struct Net {
    rng: Rng,
    now: u64,
    seq: u64,
    slots: BTreeMap<NodeId, Slot>,
    in_flight: BTreeMap<(u64, u64), Envelope>,
    /// Messages from or to these nodes are lost.
    cut: BTreeSet<NodeId>,
    drop: u32,
    writes: BTreeMap<(NodeId, ReqId), Result<Revision, Error>>,
    reads: BTreeMap<(NodeId, ReqId), Revision>,
    starts: u64,
}

impl Net {
    fn new(seed: u64, drop: u32) -> Self {
        let mut n = Net {
            rng: Rng::new(seed),
            now: 0,
            seq: 0,
            slots: BTreeMap::new(),
            in_flight: BTreeMap::new(),
            cut: BTreeSet::new(),
            drop,
            writes: BTreeMap::new(),
            reads: BTreeMap::new(),
            starts: 0,
        };
        for id in 1..=N {
            n.slots.insert(id, Slot::Down(MemWal::default()));
            n.start(id);
        }
        n
    }

    fn start(&mut self, id: NodeId) {
        let cfg = Config {
            id,
            voters: (1..=N).collect(),
            election_ticks: 10,
            heartbeat_ticks: 2,
            seed: self.rng.next_u64(),
        };
        let Some(Slot::Down(wal)) = self.slots.remove(&id) else {
            panic!("start of a live node")
        };
        self.starts += 1;
        let m = Member::new(Replica::open(cfg, wal).expect("open"), self.starts);
        self.slots.insert(id, Slot::Up(Box::new(m)));
    }

    /// kill -9: everything but the WAL is lost, including the node's pending requests.
    fn crash(&mut self, id: NodeId) {
        if let Some(Slot::Up(m)) = self.slots.remove(&id) {
            self.slots
                .insert(id, Slot::Down(m.into_replica().into_wal()));
        }
    }

    fn up(&self, id: NodeId) -> Option<&Member<MemWal>> {
        match &self.slots[&id] {
            Slot::Up(m) => Some(m),
            Slot::Down(_) => None,
        }
    }

    fn leader(&self) -> Option<NodeId> {
        (1..=N)
            .filter_map(|id| self.up(id))
            .filter(|m| m.replica().node().role() == Role::Leader)
            .max_by_key(|m| m.replica().node().term())
            .map(|m| m.id())
    }

    fn with(&mut self, id: NodeId, f: impl FnOnce(&mut Member<MemWal>) -> Out) {
        let Some(Slot::Up(m)) = self.slots.get_mut(&id) else {
            return;
        };
        let out = f(m);
        for (req, res) in out.writes {
            assert!(
                self.writes.insert((id, req), res).is_none(),
                "write answered twice"
            );
        }
        for (req, rev) in out.reads {
            assert!(
                self.reads.insert((id, req), rev).is_none(),
                "read answered twice"
            );
        }
        for env in out.messages {
            if self.rng.chance(self.drop) {
                continue;
            }
            self.seq += 1;
            let at = self.now + 1 + self.rng.below(3);
            self.in_flight.insert((at, self.seq), env);
        }
    }

    fn submit(&mut self, id: NodeId, w: Write) -> ReqId {
        let mut req = (0, 0);
        self.with(id, |m| {
            let (r, out) = m.submit(w).unwrap();
            req = r;
            out
        });
        req
    }

    fn read(&mut self, id: NodeId) -> ReqId {
        let mut req = (0, 0);
        self.with(id, |m| {
            let (r, out) = m.read().unwrap();
            req = r;
            out
        });
        req
    }

    fn step(&mut self) {
        self.now += 1;
        for id in 1..=N {
            self.with(id, |m| m.tick().unwrap());
        }
        while let Some(entry) = self.in_flight.first_entry() {
            if entry.key().0 > self.now {
                break;
            }
            let env = entry.remove();
            if self.cut.contains(&env.from) || self.cut.contains(&env.to) {
                continue;
            }
            self.with(env.to, |m| m.receive(env).unwrap());
        }
    }

    fn run_until(&mut self, max: u64, mut done: impl FnMut(&Net) -> bool) -> bool {
        for _ in 0..max {
            if done(self) {
                return true;
            }
            self.step();
        }
        done(self)
    }
}

fn write(key: &str, expected: Revision, value: String) -> Write {
    Write {
        key: key.into(),
        expected,
        value: Some(value.into_bytes()),
        audit: Audit::new("client", Some("test")),
        at_ms: 0,
        floor: 0,
    }
}

#[derive(Default, Debug)]
struct Stats {
    /// The leader crashed after the write had committed but before the origin heard back,
    /// so the write was re-proposed: the case idempotency exists for.
    crashed_after_apply: usize,
    crashed_before_apply: usize,
}

/// A client updates one key through a follower while the leader is killed at a random
/// point of each write. Every write must be acknowledged with the revision it landed at and
/// applied exactly once.
fn crash_seed(seed: u64, stats: &mut Stats) {
    let mut net = Net::new(seed, 50);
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
        let req = net.submit(origin, write("k", version, value.clone()));
        let before = net.up(leader).unwrap().store().current_revision();
        let wait = net.rng.below(12);
        net.run_until(wait, |_| false);
        let applied = net.up(leader).unwrap().store().current_revision() > before;
        if applied && !net.writes.contains_key(&(origin, req)) {
            stats.crashed_after_apply += 1;
        } else if !applied {
            stats.crashed_before_apply += 1;
        }
        net.crash(leader);
        let back = net.now + 15 + net.rng.below(20);
        let answered = net.run_until(3000, |n| n.writes.contains_key(&(origin, req)));
        // Restart the old leader if it is still down, so it must catch up later.
        while net.now < back {
            net.step();
        }
        net.start(leader);
        assert!(answered, "seed {seed}: write {i} never answered");
        let rev = net.writes[&(origin, req)].clone();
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
        let recs = m.replica().audit(&AuditQuery {
            key_prefix: b"k".to_vec(),
            ..AuditQuery::default()
        });
        let got: Vec<Revision> = recs.iter().map(|r| r.revision).collect();
        let want: Vec<Revision> = revs.iter().map(|(r, _)| *r).collect();
        assert_eq!(got, want, "seed {seed}: node {id} history");
        for (rev, value) in &revs {
            let kv = m.store().get(b"k", Some(*rev)).unwrap().unwrap();
            assert_eq!(kv.value, value.as_bytes());
        }
    }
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
}

#[test]
fn partitioned_old_leader_serves_no_stale_linearizable_read() {
    for seed in 0..50 {
        let mut net = Net::new(seed, 0);
        assert!(net.run_until(500, |n| n.leader().is_some()));
        let old = net.leader().unwrap();
        net.cut.insert(old);
        // The majority elects a new leader and acknowledges a write the old one never sees.
        assert!(net.run_until(500, |n| n.leader().is_some_and(|l| l != old)));
        let new = (1..=N)
            .filter(|&id| id != old)
            .find(|&id| net.up(id).unwrap().replica().node().role() == Role::Leader)
            .unwrap();
        let req = net.submit(new, write("k", 0, "x".into()));
        assert!(net.run_until(500, |n| n.writes.contains_key(&(new, req))));
        let acked = net.writes[&(new, req)].clone().unwrap();
        // The old leader's local store is stale: a plain read there would miss the write.
        assert!(net.up(old).unwrap().store().current_revision() < acked);
        // A linearizable read at the old leader must not complete while it is cut off...
        let r = net.read(old);
        net.run_until(300, |_| false);
        assert!(
            !net.reads.contains_key(&(old, r)),
            "seed {seed}: stale read served"
        );
        // ...and once healed, it completes at a revision that includes the write.
        net.cut.clear();
        assert!(net.run_until(1000, |n| n.reads.contains_key(&(old, r))));
        assert!(net.reads[&(old, r)] >= acked, "seed {seed}");
        let kv = net
            .up(old)
            .unwrap()
            .store()
            .get(b"k", Some(net.reads[&(old, r)]));
        assert_eq!(kv.unwrap().unwrap().value, b"x");
    }
}

/// Random partitions, drops and leader crashes with concurrent writers and readers: every
/// completed linearizable read returns a revision at least as new as every write
/// acknowledged before the read was submitted.
#[test]
fn linearizable_reads_never_go_back_under_faults() {
    let (mut served, mut acked_writes, mut refused_writes) = (0, 0, 0);
    for seed in 0..60 {
        let mut net = Net::new(seed, 100);
        // (origin, req) of each read -> highest acknowledged write revision at submit time.
        let mut floors = BTreeMap::new();
        let mut versions = BTreeMap::new();
        // (origin, req) of each write -> its key and unique value.
        let mut submitted = BTreeMap::new();
        for _ in 0..600 {
            let acked = net
                .writes
                .values()
                .filter_map(|r| r.clone().ok())
                .max()
                .unwrap_or(0);
            let live: Vec<NodeId> = (1..=N).filter(|&id| net.up(id).is_some()).collect();
            let id = live[net.rng.below(live.len() as u64) as usize];
            match net.rng.below(20) {
                0..=3 => {
                    let r = net.read(id);
                    floors.insert((id, r), acked);
                }
                4..=6 => {
                    let k = format!("k{}", net.rng.below(3));
                    let v: Revision = *versions.get(&k).unwrap_or(&0);
                    let value = format!("{}", submitted.len());
                    let req = net.submit(id, write(&k, v, value.clone()));
                    submitted.insert((id, req), (k, value));
                }
                7 => {
                    net.cut.clear();
                    if net.rng.chance(500) {
                        net.cut.insert(id);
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
                    if let Ok(Some(kv)) = m.store().get(k.as_bytes(), None) {
                        let v = versions.entry(k.to_string()).or_insert(0);
                        *v = (*v).max(kv.mod_rev);
                    }
                }
            }
        }
        for (key, rev) in &net.reads {
            assert!(*rev >= floors[key], "seed {seed}: read {key:?} went back");
            served += 1;
        }
        // Heal, then check every write answer against the history of the most advanced node:
        // an acknowledged write is the write at its revision, a refused one never applied.
        net.cut.clear();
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
        let history = m.replica().audit(&AuditQuery::default());
        let value_at = |key: &str, rev| m.store().get(key.as_bytes(), Some(rev)).unwrap();
        for (req, res) in &net.writes {
            let (key, value) = &submitted[req];
            let landed = history.iter().find(|r| {
                r.key == key.as_bytes()
                    && value_at(key, r.revision).is_some_and(|kv| kv.value == value.as_bytes())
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
    assert!(served > 500, "too few reads served: {served}");
    assert!(
        acked_writes > 300 && refused_writes > 100,
        "{acked_writes} acked, {refused_writes} refused"
    );
}
