//! In-process clients against the transport-independent `Api`.

use fleetr_api::api::{check_audit, validate_update, Api, Audit, Error, EventType, Resource};
use fleetr_api::types::{
    from_json, to_canonical_json, AccessMode, Container, Endpoint, Kind, Lease, LeaseSpec, Node,
    ObjectMeta, OwnerRef, Pod, PodSpec, Protocol, Reason, ReplicaSyncState, Service, ServicePort,
    ServiceSpec, Volume, VolumeClaim, VolumeClaimSpec, VolumeReplicaStatus, VolumeSpec,
    VolumeStatus,
};
use fleetr_store::{AuditQuery, AuditRecord, AuditSegment, Command, FileAudit, Store};
use std::collections::BTreeMap;

fn who(actor: &str) -> Audit {
    Audit::new(actor, Some("test"))
}

fn node(name: &str) -> Node {
    Node {
        metadata: ObjectMeta {
            name: name.into(),
            ..Default::default()
        },
        ..Default::default()
    }
}

fn pod(name: &str, image: &str) -> Pod {
    Pod {
        metadata: ObjectMeta {
            name: name.into(),
            ..Default::default()
        },
        spec: PodSpec {
            containers: vec![Container {
                name: "main".into(),
                image: image.into(),
                ..Default::default()
            }],
            ..Default::default()
        },
        ..Default::default()
    }
}

#[test]
fn create_get_and_duplicate() {
    let mut api = Api::new();
    let p = api.create(pod("web", "a"), who("alice")).unwrap();
    assert_eq!(p.metadata.resource_version, 1);
    let got: Pod = api.get("web", None).unwrap();
    assert_eq!(got, p);
    assert_eq!(
        api.create(pod("web", "b"), who("bob")),
        Err(Error::AlreadyExists)
    );
    // Same name, different kind: separate object.
    assert_eq!(
        api.create(node("web"), who("alice"))
            .unwrap()
            .metadata
            .resource_version,
        2
    );
    assert_eq!(api.get::<Pod>("nope", None), Err(Error::NotFound));
}

#[test]
fn update_is_compare_and_swap_on_resource_version() {
    let mut api = Api::new();
    let v1 = api.create(pod("web", "a"), who("alice")).unwrap();
    let mut v2 = v1.clone();
    v2.spec.containers[0].image = "b".into();
    let v2 = api.update(v2, who("alice")).unwrap();
    assert_eq!(v2.metadata.resource_version, 2);

    // A client still holding v1 loses the race.
    let mut stale = v1.clone();
    stale.spec.containers[0].image = "c".into();
    assert_eq!(
        api.update(stale.clone(), who("bob")),
        Err(Error::Conflict { actual: 2 })
    );
    stale.metadata.resource_version = 0;
    assert_eq!(
        api.update(stale, who("bob")),
        Err(Error::Conflict { actual: 2 })
    );
    assert_eq!(api.get::<Pod>("web", None).unwrap(), v2);
    assert_eq!(
        api.current_revision(),
        2,
        "failed writes consume no revision"
    );

    let mut ghost = pod("ghost", "a");
    ghost.metadata.resource_version = 1;
    assert_eq!(api.update(ghost.clone(), who("bob")), Err(Error::NotFound));
    ghost.metadata.resource_version = 0;
    assert_eq!(api.update(ghost, who("bob")), Err(Error::NotFound));
}

#[test]
fn delete_with_and_without_precondition() {
    let mut api = Api::new();
    api.create(pod("web", "a"), who("alice")).unwrap();
    assert_eq!(
        api.delete::<Pod>("web", Some(7), who("bob")),
        Err(Error::Conflict { actual: 1 })
    );
    assert_eq!(api.delete::<Pod>("web", Some(1), who("bob")), Ok(2));
    assert_eq!(
        api.delete::<Pod>("web", None, who("bob")),
        Err(Error::NotFound)
    );
    assert_eq!(api.get::<Pod>("web", None), Err(Error::NotFound));
    // Time travel: the object is still readable before the delete.
    assert_eq!(
        api.get::<Pod>("web", Some(1)).unwrap().spec.containers[0].image,
        "a"
    );
    // Re-create after delete starts a new life.
    assert_eq!(
        api.create(pod("web", "z"), who("alice"))
            .unwrap()
            .metadata
            .resource_version,
        3
    );
}

#[test]
fn invalid_objects_and_missing_actor_are_rejected_without_a_write() {
    let mut api = Api::new();
    let err = api.create(pod("Bad_Name", "a"), who("alice")).unwrap_err();
    let Error::Invalid(errs) = err else {
        panic!("expected Invalid, got {err:?}")
    };
    assert!(errs
        .iter()
        .any(|e| e.path == "metadata.name" && matches!(e.reason, Reason::InvalidName(_))));
    assert_eq!(
        api.create(pod("web", "a"), Audit::new(" ", None)),
        Err(Error::MissingActor)
    );
    let p = api.create(pod("web", "a"), who("alice")).unwrap();
    let mut bad = p.clone();
    bad.spec.containers.clear();
    assert!(matches!(
        api.update(bad, who("alice")),
        Err(Error::Invalid(_))
    ));
    assert_eq!(
        api.delete::<Pod>("web", None, Audit::new("", None)),
        Err(Error::MissingActor)
    );
    assert_eq!(api.current_revision(), 1);
}

#[test]
fn list_is_per_kind_and_supports_time_travel() {
    let mut api = Api::new();
    api.create(pod("b", "1"), who("x")).unwrap();
    api.create(node("a"), who("x")).unwrap();
    api.create(pod("a", "1"), who("x")).unwrap();
    let (pods, rev) = api.list::<Pod>(None).unwrap();
    assert_eq!(rev, 3);
    let names: Vec<_> = pods.iter().map(|p| p.metadata.name.as_str()).collect();
    assert_eq!(names, ["a", "b"]);
    assert_eq!(pods[0].metadata.resource_version, 3);
    let (old, _) = api.list::<Pod>(Some(1)).unwrap();
    assert_eq!(old.len(), 1);
    assert_eq!(api.list::<Node>(None).unwrap().0.len(), 1);
    assert_eq!(
        api.list::<Pod>(Some(9)),
        Err(Error::FutureRevision { current: 3 })
    );
}

#[test]
fn watch_replays_history_then_follows_with_audit() {
    let mut api = Api::new();
    api.create(pod("web", "a"), Audit::new("alice", Some("rollout")))
        .unwrap();
    api.create(node("n1"), who("agent")).unwrap();
    let mut w = api.watch(Some(Kind::Pod), 0).unwrap();
    let ev = api.poll(&mut w).unwrap();
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].rev, 1);
    assert_eq!(ev[0].event_type, EventType::Put);
    assert_eq!(ev[0].audit, Audit::new("alice", Some("rollout")));
    let obj: Pod = from_json(ev[0].object.as_deref().unwrap()).unwrap();
    assert_eq!(obj.metadata.resource_version, 1);
    assert_eq!(w.last, 2);
    assert!(api.poll(&mut w).unwrap().is_empty());

    api.delete::<Pod>("web", None, Audit::new("bob", None))
        .unwrap();
    let ev = api.poll(&mut w).unwrap();
    assert_eq!(ev.len(), 1);
    assert_eq!((ev[0].rev, ev[0].event_type), (3, EventType::Delete));
    assert_eq!(ev[0].object, None);
    assert_eq!(ev[0].audit.actor, "bob");

    let mut all = api.watch(None, 1).unwrap();
    let revs: Vec<_> = api.poll(&mut all).unwrap().iter().map(|e| e.rev).collect();
    assert_eq!(revs, [2, 3]);
    assert_eq!(
        api.watch(None, 4),
        Err(Error::FutureRevision { current: 3 })
    );
}

#[test]
fn compaction_makes_old_watches_too_old() {
    let mut api = Api::new();
    for i in 0..5 {
        api.create(pod(&format!("p{i}"), "a"), who("x")).unwrap();
    }
    let mut lagging = api.watch(None, 1).unwrap();
    api.compact(3).unwrap();
    assert_eq!(api.watch(None, 2), Err(Error::TooOld { compacted: 3 }));
    assert_eq!(api.poll(&mut lagging), Err(Error::TooOld { compacted: 3 }));
    assert_eq!(
        api.get::<Pod>("p0", Some(2)),
        Err(Error::TooOld { compacted: 3 })
    );
    // From the compacted revision itself nothing is missing.
    let mut w = api.watch(None, 3).unwrap();
    let revs: Vec<_> = api.poll(&mut w).unwrap().iter().map(|e| e.rev).collect();
    assert_eq!(revs, [4, 5]);
    assert_eq!(api.compact(2), Err(Error::TooOld { compacted: 3 }));
}

/// The local Api archives audit records before compaction, so `audit` and a watch
/// replay answer the same before and after it (fleetr-api#54). Replacing the archived
/// slice with `&[]` must fail this test.
#[test]
fn audit_records_survive_compaction() {
    let mut api = Api::new();
    let v1 = api.create(pod("web", "a"), who("alice")).unwrap(); // rev 1
    api.create(node("n1"), who("bob")).unwrap(); // rev 2
    let mut v2 = v1.clone();
    v2.spec.containers[0].image = "b".into();
    api.update(v2, who("alice")).unwrap(); // rev 3
    api.delete::<Node>("n1", None, who("bob")).unwrap(); // rev 4
    api.create(pod("other", "a"), who("carol")).unwrap(); // rev 5

    let all = AuditQuery::default();
    let by_alice = AuditQuery {
        actor: Some("alice".into()),
        ..AuditQuery::default()
    };
    let before = api.audit(&all).unwrap();
    assert_eq!(before.len(), 5);
    let alice_before = api.audit(&by_alice).unwrap();
    assert_eq!(alice_before.len(), 2);

    // A watch replay across the range about to be compacted.
    let mut w = api.watch(None, 3).unwrap();
    let events_before = api.poll(&mut w).unwrap();
    assert_eq!(
        events_before.iter().map(|e| e.rev).collect::<Vec<_>>(),
        [4, 5]
    );

    // Compacting up to the cursor: the replay across the compacted range is unchanged.
    api.compact(3).unwrap();
    assert_eq!(
        api.audit(&all).unwrap(),
        before,
        "audit lost compacted records"
    );
    assert_eq!(api.audit(&by_alice).unwrap(), alice_before);
    // The Reader the HTTP layer polls through sees the archived records too.
    assert_eq!(api.reader().audit(&all).unwrap(), before);
    let mut w = api.watch(None, 3).unwrap();
    assert_eq!(api.poll(&mut w).unwrap(), events_before);

    api.compact(5).unwrap();
    assert_eq!(api.compacted_revision(), 5);
    assert_eq!(api.audit(&all).unwrap(), before);
    assert_eq!(api.watch(None, 3), Err(Error::TooOld { compacted: 5 }));
    let mut w = api.watch(None, 5).unwrap();
    assert!(api.poll(&mut w).unwrap().is_empty());

    // A second compaction archives only the new records: no loss, no duplicates.
    api.delete::<Pod>("other", None, who("carol")).unwrap(); // rev 6
    let before = api.audit(&all).unwrap();
    assert_eq!(before.len(), 6);
    let events = api.poll(&mut w).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(
        (
            events[0].rev,
            events[0].event_type,
            events[0].audit.actor.as_str()
        ),
        (6, EventType::Delete, "carol")
    );
    api.compact(6).unwrap();
    assert_eq!(api.audit(&all).unwrap(), before);
    let revs: Vec<_> = api
        .audit(&all)
        .unwrap()
        .iter()
        .map(|r| r.revision)
        .collect();
    assert_eq!(revs, [1, 2, 3, 4, 5, 6]);
}

/// A host may pass a file-backed segment; reopening it with the persisted store
/// answers audit queries for compacted revisions after a restart.
#[test]
fn audit_segment_file_survives_reopen() {
    let path = std::env::temp_dir().join(format!("fleetr-api-54-audit-{}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let mut api = Api::with_audit_segment(FileAudit::open(&path).unwrap());
    api.create(pod("web", "a"), who("alice")).unwrap();
    api.create(node("n1"), who("bob")).unwrap();
    let before = api.audit(&AuditQuery::default()).unwrap();
    api.compact(2).unwrap();
    assert_eq!(api.audit(&AuditQuery::default()).unwrap(), before);
    let (store, segment) = api.into_parts();
    drop(segment);

    let api = Api::from_parts(store, FileAudit::open(&path).unwrap());
    assert_eq!(api.audit(&AuditQuery::default()).unwrap(), before);
    std::fs::remove_file(&path).unwrap();
}

/// A segment that cannot archive: compaction fails with `Error::Io` and the store is
/// left untouched, so no audit record is silently dropped.
#[test]
fn audit_segment_failure_leaves_store_untouched() {
    struct Full;
    impl AuditSegment for Full {
        fn append(&mut self, _recs: &[AuditRecord]) -> std::io::Result<()> {
            Err(std::io::Error::other("disk full"))
        }
        fn last_revision(&self) -> u64 {
            0
        }
        fn len(&self) -> u64 {
            0
        }
        fn query(&self, _q: &AuditQuery) -> std::io::Result<Vec<AuditRecord>> {
            Ok(Vec::new())
        }
        fn for_each(
            &self,
            _f: &mut dyn FnMut(&AuditRecord) -> std::io::Result<()>,
        ) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut api = Api::with_audit_segment(Full);
    api.create(pod("web", "a"), who("alice")).unwrap();
    api.create(node("n1"), who("bob")).unwrap();
    let before = api.audit(&AuditQuery::default()).unwrap();
    assert_eq!(api.compact(2), Err(Error::Io("disk full".into())));
    assert_eq!(api.compacted_revision(), 0);
    assert_eq!(api.audit(&AuditQuery::default()).unwrap(), before);
    // Writes that need no archiving still work.
    api.create(pod("other", "a"), who("carol")).unwrap();
    assert_eq!(api.current_revision(), 3);
}

/// A segment that archives but cannot be read back: an audit query covering
/// compacted revisions surfaces `Error::Io` instead of silently answering
/// from live records only, while a query entirely above the compaction
/// point never touches the segment and still answers (fleetr-api#113).
#[test]
fn audit_query_surfaces_segment_read_failure() {
    #[derive(Default)]
    struct Unreadable {
        last: u64,
        len: u64,
    }
    impl AuditSegment for Unreadable {
        fn append(&mut self, recs: &[AuditRecord]) -> std::io::Result<()> {
            if let Some(r) = recs.last() {
                self.last = r.revision;
            }
            self.len += recs.len() as u64;
            Ok(())
        }
        fn last_revision(&self) -> u64 {
            self.last
        }
        fn len(&self) -> u64 {
            self.len
        }
        fn query(&self, _q: &AuditQuery) -> std::io::Result<Vec<AuditRecord>> {
            Err(std::io::Error::other("segment unreadable"))
        }
        fn for_each(
            &self,
            _f: &mut dyn FnMut(&AuditRecord) -> std::io::Result<()>,
        ) -> std::io::Result<()> {
            Err(std::io::Error::other("segment unreadable"))
        }
    }
    let mut api = Api::with_audit_segment(Unreadable::default());
    api.create(pod("web", "a"), who("alice")).unwrap(); // rev 1
    api.create(node("n1"), who("bob")).unwrap(); // rev 2
                                                 // Nothing compacted yet: the segment is not queried.
    assert_eq!(api.audit(&AuditQuery::default()).unwrap().len(), 2);
    api.compact(2).unwrap();
    api.create(pod("other", "a"), who("carol")).unwrap(); // rev 3, live
    assert_eq!(
        api.audit(&AuditQuery::default()),
        Err(Error::Io("segment unreadable".into()))
    );
    assert_eq!(
        api.reader().audit(&AuditQuery::default()),
        Err(Error::Io("segment unreadable".into()))
    );
    // Bounded above the compaction point: live records only, no segment read.
    let live = AuditQuery {
        revisions: 3..=u64::MAX,
        ..AuditQuery::default()
    };
    let recs = api.audit(&live).unwrap();
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].revision, 3);
    assert_eq!(api.reader().audit(&live).unwrap(), recs);
}

/// Wrap a command the way `Api` does: audit around a stamp around the CAS.
fn applied(
    store: &mut Store,
    key: &str,
    expected: u64,
    value: Option<&Pod>,
    actor: &str,
    why: &str,
) {
    let cmd = Command::Cas {
        key: key.as_bytes().to_vec(),
        expected_mod_rev: expected,
        value: value.map(|p| to_canonical_json(p).into_bytes()),
    };
    store
        .apply(Command::Audited {
            actor: actor.to_string(),
            reason: Some(why.to_string()),
            cmd: Box::new(Command::Stamped {
                at_ms: 1000,
                cmd: Box::new(cmd),
            }),
        })
        .unwrap();
}

/// A replica's store receives committed commands directly, never through `Api::write`.
/// A watch over it must still see every write, in order, with actor, reason and the
/// object at that revision, and must report TooOld after compaction.
#[test]
fn watch_sees_writes_applied_directly_to_store() {
    let mut store = Store::new();
    applied(
        &mut store,
        "Pod/a",
        0,
        Some(&pod("a", "v1")),
        "alice",
        "create a",
    ); // rev 1
    applied(
        &mut store,
        "Pod/b",
        0,
        Some(&pod("b", "v1")),
        "bob",
        "create b",
    ); // rev 2
    applied(
        &mut store,
        "Pod/a",
        1,
        Some(&pod("a", "v2")),
        "carol",
        "bump a",
    ); // rev 3
    applied(&mut store, "Pod/b", 2, None, "dave", "drop b"); // rev 4
    let api = Api::from_store(store);

    let mut w = api.watch(None, 0).unwrap();
    let events = api.poll(&mut w).unwrap();
    let got: Vec<_> = events
        .iter()
        .map(|e| (e.rev, e.name.as_str(), e.event_type, e.audit.actor.as_str()))
        .collect();
    assert_eq!(
        got,
        [
            (1, "a", EventType::Put, "alice"),
            (2, "b", EventType::Put, "bob"),
            (3, "a", EventType::Put, "carol"),
            (4, "b", EventType::Delete, "dave"),
        ]
    );
    assert_eq!(events[2].audit.reason.as_deref(), Some("bump a"));
    // Each Put carries the object as of its own revision, not the latest one.
    let first: Pod = from_json(events[0].object.as_deref().unwrap()).unwrap();
    assert_eq!(first.metadata.resource_version, 1);
    assert_eq!(first.spec.containers[0].image, "v1");
    let third: Pod = from_json(events[2].object.as_deref().unwrap()).unwrap();
    assert_eq!(third.metadata.resource_version, 3);
    assert_eq!(third.spec.containers[0].image, "v2");
    assert_eq!(events[3].object, None);
    assert!(api.poll(&mut w).unwrap().is_empty());

    // A kind filter and a mid-history start only deliver what they ask for.
    let mut nodes = api.watch(Some(Kind::Node), 0).unwrap();
    assert!(api.poll(&mut nodes).unwrap().is_empty());
    let mut late = api.watch(Some(Kind::Pod), 2).unwrap();
    let revs: Vec<_> = api.poll(&mut late).unwrap().iter().map(|e| e.rev).collect();
    assert_eq!(revs, [3, 4]);

    // Compaction applied straight to the store makes older cursors TooOld.
    let mut store = api.store().clone();
    store.apply(Command::Compact { rev: 3 }).unwrap();
    let api = Api::from_store(store);
    assert_eq!(api.watch(None, 1), Err(Error::TooOld { compacted: 3 }));
    let mut w = api.watch(None, 3).unwrap();
    let revs: Vec<_> = api.poll(&mut w).unwrap().iter().map(|e| e.rev).collect();
    assert_eq!(revs, [4]);
}

/// Tiny deterministic PRNG (xorshift64*).
struct Rng(u64);
impl Rng {
    fn next(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) % n
    }
}

type State = BTreeMap<(Kind, String), String>;

fn listed(api: &Api, at: Option<u64>) -> Result<(State, u64), Error> {
    let (pods, rev) = api.list::<Pod>(at)?;
    let (nodes, _) = api.list::<Node>(Some(rev))?;
    let mut s = State::new();
    for p in pods {
        s.insert((Kind::Pod, p.metadata.name.clone()), json(&p));
    }
    for n in nodes {
        s.insert((Kind::Node, n.metadata.name.clone()), json(&n));
    }
    Ok((s, rev))
}

fn json<T: Resource>(v: &T) -> String {
    fleetr_api::types::to_canonical_json(v)
}

/// Random clients with stale caches, random compaction, and a watcher that disconnects
/// at random. The watcher's state rebuilt from events must always equal a fresh list:
/// no lost, duplicated or reordered events across reconnects and re-lists.
#[test]
fn randomized_watch_never_loses_events() {
    let mut relists = 0;
    for seed in 1..=200u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let mut api = Api::new();
        let mut cache: BTreeMap<String, Pod> = BTreeMap::new(); // a client's possibly stale view
        let (mut view, mut last_seen) = listed(&api, None).unwrap();
        let mut w = Some(api.watch(None, last_seen).unwrap());
        for _ in 0..300 {
            let name = format!("p{}", rng.next(6));
            match rng.next(10) {
                0..=2 => {
                    if let Ok(p) = api.create(pod(&name, "a"), who("c1")) {
                        cache.insert(name, p);
                    }
                }
                3..=5 => {
                    if let Some(mut p) = cache.get(&name).cloned() {
                        p.spec.containers[0].image = format!("img{}", rng.next(100));
                        match api.update(p, who("c2")) {
                            Ok(p) => {
                                cache.insert(name, p);
                            }
                            Err(Error::Conflict { .. } | Error::NotFound) => {
                                cache.remove(&name);
                                if let Ok(p) = api.get::<Pod>(&name, None) {
                                    cache.insert(name, p);
                                }
                            }
                            Err(e) => panic!("seed {seed}: {e:?}"),
                        }
                    }
                }
                6 => {
                    let expected = cache.get(&name).map(|p| p.metadata.resource_version);
                    let _ = api.delete::<Pod>(&name, expected, who("c3"));
                    cache.remove(&name);
                }
                7 => {
                    let _ = api.create(node(&format!("n{}", rng.next(3))), who("agent"));
                    if rng.next(2) == 0 {
                        let _ = api.delete::<Node>(&format!("n{}", rng.next(3)), None, who("ctrl"));
                    }
                }
                8 => {
                    let cur = api.current_revision();
                    let target = cur.saturating_sub(rng.next(10));
                    if target > api.compacted_revision() {
                        api.compact(target).unwrap();
                    }
                }
                _ => w = None, // disconnect; reconnect below from the last seen revision
            }
            // The watcher lags; now and then it (re)connects from the last revision it
            // saw and catches up.
            if rng.next(4) != 0 {
                continue;
            }
            let polled = match w.take() {
                Some(mut cur) => api.poll(&mut cur).map(|ev| (cur, ev)),
                None => api
                    .watch(None, last_seen)
                    .and_then(|mut cur| api.poll(&mut cur).map(|ev| (cur, ev))),
            };
            let (cur, events) = match polled {
                Ok(x) => x,
                Err(Error::TooOld { .. }) => {
                    relists += 1;
                    let (s, r) = listed(&api, None).unwrap();
                    view = s;
                    last_seen = r;
                    (api.watch(None, r).unwrap(), Vec::new())
                }
                Err(e) => panic!("seed {seed}: {e:?}"),
            };
            for e in events {
                // Every write is one revision, so an all-kinds watch sees every revision.
                assert_eq!(e.rev, last_seen + 1, "seed {seed}: gap or duplicate");
                last_seen = e.rev;
                let k = (e.kind.expect("watch events are kinded"), e.name.clone());
                match e.event_type {
                    EventType::Put => {
                        view.insert(k, e.object.unwrap());
                    }
                    EventType::Delete => {
                        assert!(
                            view.remove(&k).is_some(),
                            "seed {seed}: delete of unseen {k:?}"
                        );
                    }
                    EventType::Denied => panic!("watch polls never deliver denials"),
                }
            }
            assert_eq!(last_seen, api.current_revision(), "seed {seed}");
            assert_eq!(view, listed(&api, None).unwrap().0, "seed {seed}");
            w = Some(cur);
        }
        assert!(
            api.compacted_revision() > 0,
            "seed {seed}: compaction never ran"
        );
    }
    assert!(relists > 50, "too few re-lists exercised: {relists}");
}

fn lease(name: &str, renew_time_ms: u64) -> Lease {
    Lease {
        metadata: ObjectMeta {
            name: name.into(),
            ..Default::default()
        },
        spec: LeaseSpec { renew_time_ms },
    }
}

#[test]
fn lease_is_its_own_kind_and_renewal_is_a_cas_write_with_an_audit_actor() {
    let mut api = Api::new();
    api.create(node("n1"), who("admin")).unwrap();
    let l1 = api.create(lease("n1", 1000), who("agent-n1")).unwrap();
    // Same name as the Node, separate object.
    assert_eq!(l1.metadata.resource_version, 2);
    assert_eq!(
        api.get::<Node>("n1", None)
            .unwrap()
            .metadata
            .resource_version,
        1
    );

    let mut renewed = l1.clone();
    renewed.spec.renew_time_ms = 2000;
    let l2 = api.update(renewed, who("agent-n1")).unwrap();
    assert_eq!(
        api.get::<Lease>("n1", None).unwrap().spec.renew_time_ms,
        2000
    );
    // A stale writer loses the CAS.
    assert_eq!(
        api.update(l1.clone(), who("agent-n1")),
        Err(Error::Conflict {
            actual: l2.metadata.resource_version
        })
    );
    // Time travel sees the old renewal.
    let old: Lease = api.get("n1", Some(l1.metadata.resource_version)).unwrap();
    assert_eq!(old.spec.renew_time_ms, 1000);

    // The Node was not touched by renewals, and a Lease watch sees only Lease events.
    let mut w = api.watch(Some(Kind::Lease), 0).unwrap();
    let seen = api.poll(&mut w).unwrap();
    assert_eq!(seen.len(), 2);
    assert!(seen
        .iter()
        .all(|e| e.kind == Some(Kind::Lease) && e.audit.actor == "agent-n1"));
    assert_eq!(
        api.get::<Node>("n1", None)
            .unwrap()
            .metadata
            .resource_version,
        1
    );
}

#[test]
fn lease_validation_and_unknown_fields() {
    let mut api = Api::new();
    assert!(matches!(
        api.create(lease("Bad_Name", 1), who("a")),
        Err(Error::Invalid(_))
    ));
    assert!(
        from_json::<Lease>(r#"{"metadata":{"name":"n1"},"spec":{"renewTimeMs":1,"extra":1}}"#)
            .is_err()
    );
    assert!(from_json::<Lease>(r#"{"metadata":{"name":"n1"},"spec":{"renewTimeMs":-1}}"#).is_err());
    let l: Lease = from_json(r#"{"spec":{"renewTimeMs":7},"metadata":{"name":"n1"}}"#).unwrap();
    assert_eq!(
        to_canonical_json(&l),
        r#"{"metadata":{"name":"n1","labels":{},"resourceVersion":0,"createRevision":0,"uid":"","dependsOn":[],"owner":null},"spec":{"renewTimeMs":7}}"#
    );
}

#[test]
fn bind_second_bind_from_same_snapshot_is_a_conflict() {
    let mut api = Api::new();
    let n = api.create(node("n1"), who("t")).unwrap();
    let p1 = api.create(pod("p1", "img"), who("t")).unwrap();
    let p2 = api.create(pod("p2", "img"), who("t")).unwrap();
    let bound = api
        .bind(
            "p1",
            p1.metadata.resource_version,
            "n1",
            n.metadata.resource_version,
            who("sched"),
        )
        .unwrap();
    assert_eq!(bound.spec.node_name.as_deref(), Some("n1"));
    let stored: Pod = api.get("p1", None).unwrap();
    assert_eq!(stored, bound);
    // The Node's version moved in the same revision as the Pod's.
    let n_after: Node = api.get("n1", None).unwrap();
    assert_eq!(
        n_after.metadata.resource_version,
        bound.metadata.resource_version
    );
    // p2 was bound from the same snapshot: the stale Node version is rejected.
    let err = api
        .bind(
            "p2",
            p2.metadata.resource_version,
            "n1",
            n.metadata.resource_version,
            who("sched"),
        )
        .unwrap_err();
    assert_eq!(
        err,
        Error::Conflict {
            actual: n_after.metadata.resource_version
        }
    );
    // A fresh snapshot succeeds.
    api.bind(
        "p2",
        p2.metadata.resource_version,
        "n1",
        n_after.metadata.resource_version,
        who("sched"),
    )
    .unwrap();
}

#[test]
fn bind_failure_writes_nothing() {
    let mut api = Api::new();
    let n = api.create(node("n1"), who("t")).unwrap();
    let p = api.create(pod("p1", "img"), who("t")).unwrap();
    let rev = api.current_revision();
    let (pv, nv) = (p.metadata.resource_version, n.metadata.resource_version);
    for (pod_rv, node_rv) in [(pv + 100, nv), (pv, nv + 100)] {
        assert!(matches!(
            api.bind("p1", pod_rv, "n1", node_rv, who("s")),
            Err(Error::Conflict { .. })
        ));
    }
    assert_eq!(
        api.bind("p1", pv, "missing", nv, who("s")),
        Err(Error::NotFound)
    );
    assert_eq!(
        api.bind("nope", pv, "n1", nv, who("s")),
        Err(Error::NotFound)
    );
    assert_eq!(
        api.bind("p1", pv, "n1", nv, Audit::new(" ", None)),
        Err(Error::MissingActor)
    );
    assert_eq!(
        api.current_revision(),
        rev,
        "no failed bind wrote a revision"
    );
    assert_eq!(api.get::<Pod>("p1", None).unwrap(), p);
    assert_eq!(api.get::<Node>("n1", None).unwrap(), n);
}

#[test]
fn bind_rejects_an_already_bound_pod_and_emits_both_events_at_one_revision() {
    let mut api = Api::new();
    let n = api.create(node("n1"), who("t")).unwrap();
    let p = api.create(pod("p1", "img"), who("t")).unwrap();
    let mut w = api.watch(None, api.current_revision()).unwrap();
    let bound = api
        .bind(
            "p1",
            p.metadata.resource_version,
            "n1",
            n.metadata.resource_version,
            who("sched"),
        )
        .unwrap();
    let events = api.poll(&mut w).unwrap();
    assert_eq!(events.len(), 2);
    assert!(events
        .iter()
        .all(|e| e.rev == bound.metadata.resource_version
            && e.audit.actor == "sched"
            && e.event_type == EventType::Put));
    let n2: Node = api.get("n1", None).unwrap();
    let err = api
        .bind(
            "p1",
            bound.metadata.resource_version,
            "n1",
            n2.metadata.resource_version,
            who("s"),
        )
        .unwrap_err();
    assert_eq!(
        err,
        Error::Conflict {
            actual: bound.metadata.resource_version
        }
    );
}

fn volume(name: &str) -> Volume {
    Volume {
        metadata: ObjectMeta {
            name: name.into(),
            ..Default::default()
        },
        spec: VolumeSpec {
            size_bytes: 1 << 30,
            replicas: 3,
            access_mode: AccessMode::ReadWriteOnce,
            nodes: Some(vec!["n1".into(), "n2".into(), "n3".into()]),
        },
        status: VolumeStatus::default(),
    }
}

fn volume_claim(name: &str) -> VolumeClaim {
    VolumeClaim {
        metadata: ObjectMeta {
            name: name.into(),
            ..Default::default()
        },
        spec: VolumeClaimSpec {
            size_bytes: 1 << 20,
            access_mode: AccessMode::ReadWriteMany,
            volume_name: None,
        },
    }
}

#[test]
fn volume_and_claim_round_trip_through_create_get_and_watch() {
    let mut api = Api::new();
    let v = api.create(volume("data"), who("admin")).unwrap();
    // Same name, different kind: separate objects.
    let c = api.create(volume_claim("data"), who("admin")).unwrap();
    assert_eq!(v.metadata.resource_version, 1);
    assert_eq!(c.metadata.resource_version, 2);
    assert_eq!(api.get::<Volume>("data", None).unwrap(), v);
    assert_eq!(api.get::<VolumeClaim>("data", None).unwrap(), c);

    let mut w = api.watch(Some(Kind::Volume), 0).unwrap();
    let seen = api.poll(&mut w).unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].kind, Some(Kind::Volume));
    let mut w = api.watch(None, 0).unwrap();
    let kinds: Vec<Kind> = api
        .poll(&mut w)
        .unwrap()
        .iter()
        .map(|e| e.kind.expect("watch events are kinded"))
        .collect();
    assert_eq!(kinds, vec![Kind::Volume, Kind::VolumeClaim]);

    // Update, then time travel to the old spec.
    let mut bigger = v.clone();
    bigger.spec.size_bytes = 2 << 30;
    let v2 = api.update(bigger, who("admin")).unwrap();
    let old: Volume = api.get("data", Some(v.metadata.resource_version)).unwrap();
    assert_eq!(old.spec.size_bytes, 1 << 30);
    assert_eq!(v2.spec.size_bytes, 2 << 30);
}

#[test]
fn volume_cas_with_stale_resource_version_conflicts() {
    let mut api = Api::new();
    let v1 = api.create(volume("data"), who("a")).unwrap();
    let mut changed = v1.clone();
    changed.spec.access_mode = AccessMode::ReadWriteMany;
    let v2 = api.update(changed, who("a")).unwrap();
    let mut stale = v1.clone();
    stale.spec.size_bytes = 5;
    assert_eq!(
        api.update(stale, who("b")),
        Err(Error::Conflict {
            actual: v2.metadata.resource_version
        })
    );
    assert_eq!(api.get::<Volume>("data", None).unwrap(), v2);
}

#[test]
fn invalid_volume_objects_and_pods_are_rejected_on_create() {
    let mut api = Api::new();
    let mut v = volume("data");
    v.spec.replicas = 9;
    assert!(matches!(api.create(v, who("a")), Err(Error::Invalid(_))));
    let mut c = volume_claim("c");
    c.spec.size_bytes = 0;
    assert!(matches!(api.create(c, who("a")), Err(Error::Invalid(_))));

    let mut p = pod("p", "img");
    p.spec.volume_claims = vec!["c".into(), "c".into()];
    match api.create(p, who("a")) {
        Err(Error::Invalid(errs)) => assert!(errs
            .iter()
            .any(|e| e.path == "spec.volumeClaims[1]" && matches!(e.reason, Reason::Duplicate(_)))),
        other => panic!("expected Invalid, got {other:?}"),
    }
    // Nothing was stored by the rejected writes.
    assert_eq!(api.current_revision(), 0);
}

#[test]
fn absurd_replicas_are_rejected_on_create_and_update_without_a_write() {
    use fleetr_api::types::{Deployment, DeploymentSpec, PodTemplate, MAX_REPLICAS};
    let labels = BTreeMap::from([("app".to_string(), "web".to_string())]);
    let mut d = Deployment {
        metadata: ObjectMeta {
            name: "web".into(),
            ..Default::default()
        },
        spec: DeploymentSpec {
            replicas: 1_000_000_000_000,
            scale_to_zero: None,
            rollout: None,
            selector: labels.clone(),
            template: PodTemplate {
                labels,
                spec: pod("p", "img").spec,
            },
        },
        ..Default::default()
    };
    let mut api = Api::new();
    match api.create(d.clone(), who("a")) {
        Err(Error::Invalid(errs)) => assert!(errs.iter().any(|e| e.path == "spec.replicas"
            && matches!(e.reason, Reason::OutOfRange { max, .. } if max == MAX_REPLICAS))),
        other => panic!("expected Invalid, got {other:?}"),
    }
    assert_eq!(api.current_revision(), 0, "a rejected write stores nothing");

    d.spec.replicas = 3;
    let mut stored = api.create(d, who("a")).unwrap();
    stored.spec.replicas = 1_000_000_000_000;
    assert!(matches!(
        api.update(stored, who("a")),
        Err(Error::Invalid(_))
    ));
}

fn owned_pod(name: &str, owner_name: &str, incarnation: u64) -> Pod {
    let mut p = pod(name, "img");
    p.metadata.owner = Some(OwnerRef {
        kind: Kind::Deployment,
        name: owner_name.into(),
        incarnation,
    });
    p
}

#[test]
fn owner_round_trips_through_json_and_api() {
    let p = owned_pod("p1", "web", 7);
    let back: Pod = from_json(&to_canonical_json(&p)).unwrap();
    assert_eq!(back.metadata.owner, p.metadata.owner);

    let mut api = Api::new();
    let created = api.create(p.clone(), who("a")).unwrap();
    assert_eq!(created.metadata.owner, p.metadata.owner);
    let got: Pod = api.get("p1", None).unwrap();
    assert_eq!(got.metadata.owner, p.metadata.owner);
}

#[test]
fn json_without_owner_decodes_to_none() {
    let json =
        r#"{"metadata":{"name":"p1"},"spec":{"containers":[{"name":"main","image":"img"}]}}"#;
    let p: Pod = from_json(json).unwrap();
    assert_eq!(p.metadata.owner, None);
}

#[test]
fn update_changing_owner_is_rejected_but_same_owner_passes() {
    let mut api = Api::new();
    let created = api.create(owned_pod("p1", "web", 7), who("a")).unwrap();

    let mut changed = created.clone();
    changed.metadata.owner.as_mut().unwrap().incarnation = 8;
    let err = api.update(changed, who("a")).unwrap_err();
    assert!(matches!(&err, Error::Invalid(v)
        if v.iter().any(|e| e.path == "metadata.owner" && e.reason == Reason::Immutable)));

    let mut cleared = created.clone();
    cleared.metadata.owner = None;
    assert!(matches!(
        api.update(cleared, who("a")),
        Err(Error::Invalid(_))
    ));

    // Unchanged owner with an unrelated edit still updates.
    let mut same = created.clone();
    same.metadata.labels.insert("k".into(), "v".into());
    assert!(api.update(same, who("a")).is_ok());
}

#[test]
fn update_adopting_an_unowned_object_is_rejected() {
    let mut api = Api::new();
    let created = api.create(pod("p1", "img"), who("a")).unwrap();
    assert_eq!(created.metadata.owner, None);
    let mut adopted = created.clone();
    adopted.metadata.owner = owned_pod("p1", "web", 1).metadata.owner;
    let err = api.update(adopted, who("a")).unwrap_err();
    assert!(matches!(&err, Error::Invalid(v)
        if v.iter().any(|e| e.path == "metadata.owner" && e.reason == Reason::Immutable)));
}

#[test]
fn invalid_owner_name_is_rejected_on_create() {
    for bad in ["Bad_Name", ""] {
        let mut api = Api::new();
        let err = api.create(owned_pod("p1", bad, 1), who("a")).unwrap_err();
        assert!(
            matches!(&err, Error::Invalid(v) if v.iter().any(|e| e.path == "metadata.owner.name")),
            "{bad:?}: {err:?}"
        );
    }
}

#[test]
fn stale_update_that_changes_owner_is_a_conflict_not_invalid() {
    let mut api = Api::new();
    let created = api.create(owned_pod("p1", "web", 7), who("a")).unwrap();
    let mut fresh = created.clone();
    fresh.metadata.labels.insert("k".into(), "v".into());
    let updated = api.update(fresh, who("a")).unwrap();

    let mut stale = created.clone(); // old resourceVersion
    stale.metadata.owner.as_mut().unwrap().incarnation = 99;
    assert_eq!(
        api.update(stale, who("a")),
        Err(Error::Conflict {
            actual: updated.metadata.resource_version
        })
    );
}

#[test]
fn validate_update_reports_immutable_fields_without_writing() {
    use fleetr_api::types::{Deployment, DeploymentSpec, PodTemplate};

    let mut api = Api::new();
    let created = api.create(owned_pod("p1", "web", 7), who("a")).unwrap();

    // An owner change is Immutable at metadata.owner, with exactly the
    // error Api::update produces for the same pair.
    let mut changed = created.clone();
    changed.metadata.owner.as_mut().unwrap().incarnation = 8;
    let dry = validate_update(&created, &changed).unwrap_err();
    assert!(
        matches!(&dry, Error::Invalid(v)
            if v.len() == 1 && v[0].path == "metadata.owner" && v[0].reason == Reason::Immutable),
        "{dry:?}"
    );
    assert_eq!(api.update(changed, who("a")).unwrap_err(), dry);

    // Unchanged, and an unrelated edit, report no errors.
    assert_eq!(validate_update(&created, &created), Ok(()));
    let mut edited = created.clone();
    edited.metadata.labels.insert("k".into(), "v".into());
    assert_eq!(validate_update(&created, &edited), Ok(()));

    // A Pod nodeName change is still reported.
    let mut bound = created.clone();
    bound.spec.node_name = Some("n1".into());
    let mut moved = bound.clone();
    moved.spec.node_name = Some("n2".into());
    assert!(matches!(
        validate_update(&bound, &moved),
        Err(Error::Invalid(v))
            if v.len() == 1 && v[0].path == "spec.nodeName" && v[0].reason == Reason::Immutable
    ));
    // Both violations at once are both reported, kind rule first.
    moved.metadata.owner = None;
    assert!(matches!(
        validate_update(&bound, &moved),
        Err(Error::Invalid(v))
            if v.iter().map(|e| e.path.as_str()).collect::<Vec<_>>()
                == ["spec.nodeName", "metadata.owner"]
    ));

    // A Deployment selector change is still reported, and agrees with
    // Api::update on the same inputs.
    let labels = BTreeMap::from([("app".to_string(), "web".to_string())]);
    let deployment = Deployment {
        metadata: ObjectMeta {
            name: "web".into(),
            ..Default::default()
        },
        spec: DeploymentSpec {
            replicas: 1,
            scale_to_zero: None,
            rollout: None,
            selector: labels.clone(),
            template: PodTemplate {
                labels,
                spec: pod("t", "img").spec,
            },
        },
        ..Default::default()
    };
    let stored = api.create(deployment, who("a")).unwrap();
    let mut reselected = stored.clone();
    reselected.spec.selector.insert("tier".into(), "x".into());
    let dry = validate_update(&stored, &reselected).unwrap_err();
    assert!(matches!(&dry, Error::Invalid(v)
        if v.len() == 1 && v[0].path == "spec.selector" && v[0].reason == Reason::Immutable));
    assert_eq!(api.update(reselected, who("a")).unwrap_err(), dry);
    assert_eq!(validate_update(&stored, &stored), Ok(()));

    // Nothing above wrote: only the two creates consumed revisions.
    assert_eq!(api.current_revision(), 2);
}

#[test]
fn check_audit_rejects_empty_actor_and_accepts_named() {
    for bad in ["", " ", "\t\n"] {
        assert_eq!(
            check_audit(&Audit::new(bad, None)),
            Err(Error::MissingActor),
            "{bad:?}"
        );
    }
    assert_eq!(check_audit(&Audit::new("alice", None)), Ok(()));
    assert_eq!(check_audit(&who("alice")), Ok(()));
}

mod ownership {
    //! Field ownership: spec writes keep status, status writes keep spec (fleetr-api#43).
    use super::*;
    use fleetr_api::types::{
        Deployment, DeploymentRollbackStatus, DeploymentSpec, PodPhase, PodTemplate,
    };

    fn running(mut p: Pod) -> Pod {
        p.status.phase = PodPhase::Running;
        p.status.ready = true;
        p
    }

    fn immutable_at(e: Error, path: &str) -> bool {
        matches!(e, Error::Invalid(v)
            if v.iter().any(|x| x.path == path && x.reason == Reason::Immutable))
    }

    fn deployment(name: &str) -> Deployment {
        let labels = BTreeMap::from([("app".to_string(), name.to_string())]);
        Deployment {
            metadata: ObjectMeta {
                name: name.into(),
                ..Default::default()
            },
            spec: DeploymentSpec {
                replicas: 1,
                scale_to_zero: None,
                rollout: None,
                selector: labels.clone(),
                template: PodTemplate {
                    labels,
                    spec: pod("t", "img").spec,
                },
            },
            ..Default::default()
        }
    }

    #[test]
    fn create_discards_a_forged_status() {
        let mut api = Api::new();
        let p = api.create(running(pod("p", "a")), who("mallory")).unwrap();
        assert_eq!(p.status, Default::default());
        assert_eq!(
            api.get::<Pod>("p", None).unwrap().status,
            Default::default()
        );

        let mut n = node("n");
        n.status.ready = true;
        assert!(!api.create(n, who("mallory")).unwrap().status.ready);

        let mut d = deployment("d");
        d.status.ready_replicas = 9;
        assert_eq!(
            api.create(d, who("mallory")).unwrap().status,
            Default::default()
        );
    }

    #[test]
    fn volume_status_is_controller_owned() {
        // fleetr-api#117: a spec-route write cannot forge Volume status;
        // only the status path sets it, and a later spec write keeps it.
        let mut api = Api::new();
        let synced = VolumeStatus {
            ready: true,
            replicas: vec![VolumeReplicaStatus {
                node: "n1".into(),
                state: ReplicaSyncState::InSync,
                generation: 7,
                corrupt_extents: 0,
            }],
        };
        let mut forged = volume("data");
        forged.status = synced.clone();
        let created = api.create(forged, who("mallory")).unwrap();
        assert_eq!(created.status, VolumeStatus::default());

        let mut spec = created.clone();
        spec.status = synced.clone();
        spec.spec.size_bytes = 2 << 30;
        let after = api.update(spec, who("mallory")).unwrap();
        assert_eq!(after.status, VolumeStatus::default());

        let mut report = after.clone();
        report.status = synced.clone();
        let reported = api.update_status(report, who("ctrl")).unwrap();
        assert_eq!(reported.status, synced);

        let mut spec = reported.clone();
        spec.status = VolumeStatus::default();
        spec.spec.size_bytes = 3 << 30;
        let after = api.update(spec, who("alice")).unwrap();
        assert_eq!(after.status, synced, "stored status is carried over");
        assert_eq!(api.get::<Volume>("data", None).unwrap(), after);
    }

    #[test]
    fn deployment_rollback_status_is_controller_owned() {
        // fleetr-api#149: a spec-route write can neither forge nor
        // erase the persisted rollback state; only the status path
        // sets it, and a later spec write keeps it.
        let mut api = Api::new();
        let mut forged = deployment("web");
        let rollback = DeploymentRollbackStatus {
            template: forged.spec.template.clone(),
            revision: 42,
            state_revision: Some(42),
            breach_times_ms: vec![1_000, 2_000],
            decided: true,
            ..Default::default()
        };
        forged.status.rollback = Some(rollback.clone());
        let created = api.create(forged, who("mallory")).unwrap();
        assert_eq!(created.status.rollback, None);

        let mut spec = created.clone();
        spec.status.rollback = Some(rollback.clone());
        spec.spec.replicas = 2;
        let after = api.update(spec, who("mallory")).unwrap();
        assert_eq!(after.status.rollback, None);

        let mut report = after.clone();
        report.status.rollback = Some(rollback.clone());
        let reported = api.update_status(report, who("ctrl")).unwrap();
        assert_eq!(reported.status.rollback, Some(rollback.clone()));

        let mut spec = reported.clone();
        spec.status = Default::default();
        spec.spec.replicas = 3;
        let after = api.update(spec, who("alice")).unwrap();
        assert_eq!(
            after.status.rollback,
            Some(rollback),
            "stored rollback state is carried over"
        );
        assert_eq!(api.get::<Deployment>("web", None).unwrap(), after);
    }

    #[test]
    fn spec_update_cannot_forge_status_and_keeps_the_stored_one() {
        let mut api = Api::new();
        let created = api.create(pod("p", "a"), who("alice")).unwrap();
        // Forging ready=true through a spec write does not stick.
        let mut forged = running(created.clone());
        forged.spec.containers[0].image = "b".into();
        let after = api.update(forged, who("mallory")).unwrap();
        assert_eq!(after.spec.containers[0].image, "b");
        assert_eq!(after.status, Default::default());
        assert_eq!(
            api.get::<Pod>("p", None).unwrap().status,
            Default::default()
        );

        // The agent's status survives a later spec write that carries the stale status.
        let mut s = after.clone();
        s.status = running(pod("p", "x")).status;
        let s = api.update_status(s, who("agent")).unwrap();
        assert!(s.status.ready);
        let mut spec = s.clone();
        spec.status = Default::default();
        spec.spec.containers[0].image = "c".into();
        let after = api.update(spec, who("alice")).unwrap();
        assert!(after.status.ready, "stored status is carried over");
        assert_eq!(after.status.phase, PodPhase::Running);
        assert_eq!(api.get::<Pod>("p", None).unwrap(), after);
    }

    #[test]
    fn status_update_cannot_change_spec_or_metadata() {
        let mut api = Api::new();
        let mut p0 = pod("p", "a");
        p0.metadata.labels.insert("app".into(), "web".into());
        let created = api.create(p0, who("alice")).unwrap();
        let mut sneaky = running(created.clone());
        sneaky.spec.containers[0].image = "evil".into();
        sneaky.spec.node_name = Some("n1".into());
        sneaky.metadata.labels.clear();
        sneaky.metadata.owner = owned_pod("x", "web", 1).metadata.owner;
        let out = api.update_status(sneaky, who("agent")).unwrap();
        assert_eq!(
            out.metadata.resource_version,
            created.metadata.resource_version + 1
        );
        assert!(out.status.ready);
        let stored: Pod = api.get("p", None).unwrap();
        assert_eq!(stored, out);
        assert_eq!(stored.spec, created.spec);
        assert_eq!(stored.metadata.labels, created.metadata.labels);
        assert_eq!(stored.metadata.owner, None);
    }

    #[test]
    fn status_update_is_a_cas_on_the_stored_version() {
        let mut api = Api::new();
        let created = api.create(pod("p", "a"), who("alice")).unwrap();
        let mut bump = created.clone();
        bump.spec.containers[0].image = "b".into();
        let bumped = api.update(bump, who("alice")).unwrap();
        // A status write based on the old version loses, and writes nothing.
        let before = api.current_revision();
        assert_eq!(
            api.update_status(running(created), who("agent")),
            Err(Error::Conflict {
                actual: bumped.metadata.resource_version
            })
        );
        assert_eq!(api.current_revision(), before);
        // Missing object: NotFound.
        let mut ghost = running(pod("ghost", "x"));
        ghost.metadata.resource_version = 4;
        assert_eq!(api.update_status(ghost, who("agent")), Err(Error::NotFound));
    }

    #[test]
    fn status_path_rejects_spec_only_kinds() {
        let mut api = Api::new();
        let l = api
            .create(
                Lease {
                    metadata: ObjectMeta {
                        name: "l".into(),
                        ..Default::default()
                    },
                    spec: LeaseSpec { renew_time_ms: 1 },
                },
                who("a"),
            )
            .unwrap();
        let before = api.current_revision();
        assert!(matches!(
            api.update_status(l, who("a")),
            Err(Error::Rejected(m)) if m.contains("no status")
        ));
        assert_eq!(api.current_revision(), before);
    }

    #[test]
    fn pod_cidr_survives_create_and_spec_writes_but_in_process_status_sets_it() {
        // Over HTTP only Admin/Node-role status writes may set `status.podCidr`
        // (see the http/cluster_http ownership scenarios); the in-process Api is
        // trusted, so its status write may. Create and spec writes never can.
        let mut api = Api::new();
        let mut forged = node("n");
        forged.status.pod_cidr = Some("10.42.9.0/24".into());
        let created = api.create(forged, who("mallory")).unwrap();
        assert_eq!(created.status.pod_cidr, None);

        let mut alloc = created.clone();
        alloc.status.pod_cidr = Some("10.42.1.0/24".into());
        let allocated = api.update_status(alloc, who("ctrl")).unwrap();
        assert_eq!(allocated.status.pod_cidr.as_deref(), Some("10.42.1.0/24"));

        let mut spec = allocated.clone();
        spec.spec.unschedulable = true;
        spec.status.pod_cidr = Some("10.42.9.0/24".into());
        let after = api.update(spec, who("mallory")).unwrap();
        assert!(after.spec.unschedulable);
        assert_eq!(after.status.pod_cidr.as_deref(), Some("10.42.1.0/24"));
        assert_eq!(api.get::<Node>("n", None).unwrap(), after);
    }

    #[test]
    fn cluster_ip_survives_create_and_spec_writes_but_in_process_status_sets_it() {
        // Like `status.podCidr`: over HTTP only Admin/Node-role status writes
        // may set `status.clusterIp`; create and spec writes never can, so a
        // client-supplied cluster IP is never honoured. Endpoints ride the
        // same status write.
        let mut api = Api::new();
        let mut forged = Service {
            metadata: ObjectMeta {
                name: "web".into(),
                ..Default::default()
            },
            spec: ServiceSpec {
                selector: BTreeMap::from([("app".into(), "web".into())]),
                ports: vec![ServicePort {
                    name: "http".into(),
                    port: 80,
                    target_port: 8080,
                    protocol: Protocol::Tcp,
                }],
            },
            ..Default::default()
        };
        forged.status.cluster_ip = Some("10.96.9.9".into());
        let created = api.create(forged, who("mallory")).unwrap();
        assert_eq!(created.status.cluster_ip, None);
        assert!(created.status.endpoints.is_empty());

        let mut alloc = created.clone();
        alloc.status.cluster_ip = Some("10.96.0.1".into());
        alloc.status.endpoints = vec![Endpoint {
            pod: "web-0".into(),
            ip: "10.244.1.5".into(),
            node: Some("n1".into()),
        }];
        let allocated = api.update_status(alloc, who("ctrl")).unwrap();
        assert_eq!(allocated.status.cluster_ip.as_deref(), Some("10.96.0.1"));
        assert_eq!(allocated.status.endpoints.len(), 1);

        let mut spec = allocated.clone();
        spec.spec.ports[0].port = 8080;
        spec.status.cluster_ip = Some("10.96.9.9".into());
        spec.status.endpoints.clear();
        let after = api.update(spec, who("mallory")).unwrap();
        assert_eq!(after.spec.ports[0].port, 8080);
        assert_eq!(after.status.cluster_ip.as_deref(), Some("10.96.0.1"));
        assert_eq!(after.status.endpoints.len(), 1);
        assert_eq!(api.get::<Service>("web", None).unwrap(), after);
        // Watch/list see the new kind under its own key.
        let (items, _) = api.list::<Service>(None).unwrap();
        assert_eq!(items, vec![after]);
    }

    #[test]
    fn node_name_changes_only_through_bind() {
        let mut api = Api::new();
        let n = api.create(node("n1"), who("admin")).unwrap();
        let p = api.create(pod("p", "a"), who("alice")).unwrap();
        // Setting it by PUT is refused, for both write kinds.
        let mut set = p.clone();
        set.spec.node_name = Some("n1".into());
        assert!(immutable_at(
            api.update(set.clone(), who("mallory")).unwrap_err(),
            "spec.nodeName"
        ));
        // A status write cannot set it either: the stored spec wins.
        let out = api.update_status(set, who("mallory")).unwrap();
        assert_eq!(out.spec.node_name, None);
        // Bind sets it; afterwards neither changing nor clearing it is possible.
        let bound = api
            .bind(
                "p",
                out.metadata.resource_version,
                "n1",
                n.metadata.resource_version,
                who("sched"),
            )
            .unwrap();
        assert_eq!(bound.spec.node_name.as_deref(), Some("n1"));
        let mut moved = bound.clone();
        moved.spec.node_name = Some("n2".into());
        assert!(immutable_at(
            api.update(moved, who("mallory")).unwrap_err(),
            "spec.nodeName"
        ));
        let mut cleared = bound.clone();
        cleared.spec.node_name = None;
        assert!(immutable_at(
            api.update(cleared, who("mallory")).unwrap_err(),
            "spec.nodeName"
        ));
        // An unrelated spec edit with the same nodeName still works.
        let mut edit = bound.clone();
        edit.spec.containers[0].image = "b".into();
        let edited = api.update(edit, who("alice")).unwrap();
        assert_eq!(edited.spec.node_name.as_deref(), Some("n1"));
    }

    #[test]
    fn deployment_selector_is_immutable_but_replicas_and_status_round_trip() {
        let mut api = Api::new();
        let d = api.create(deployment("web"), who("alice")).unwrap();
        let mut sel = d.clone();
        sel.spec.selector.insert("tier".into(), "x".into());
        sel.spec.template.labels.insert("tier".into(), "x".into());
        assert!(immutable_at(
            api.update(sel, who("mallory")).unwrap_err(),
            "spec.selector"
        ));
        // Scaling is a normal spec edit and keeps the controller's status.
        let mut st = d.clone();
        st.status.replicas = 1;
        st.status.ready_replicas = 1;
        let st = api.update_status(st, who("ctrl")).unwrap();
        let mut scale = st.clone();
        scale.spec.replicas = 3;
        scale.status = Default::default();
        let scaled = api.update(scale, who("alice")).unwrap();
        assert_eq!(scaled.spec.replicas, 3);
        assert_eq!(
            (scaled.status.replicas, scaled.status.ready_replicas),
            (1, 1)
        );
    }
}

#[test]
fn create_revision_grows_across_delete_and_recreate() {
    let mut api = Api::new();
    let first = api.create(pod("web", "a"), who("alice")).unwrap();
    assert_eq!(first.metadata.create_revision, 1);
    assert_eq!(first.metadata.resource_version, 1);
    api.delete::<Pod>("web", None, who("alice")).unwrap();
    let second = api.create(pod("web", "a"), who("alice")).unwrap();
    assert!(
        second.metadata.create_revision > first.metadata.create_revision,
        "re-created incarnation must be distinguishable: {} vs {}",
        second.metadata.create_revision,
        first.metadata.create_revision
    );
    assert_eq!(
        second.metadata.create_revision,
        second.metadata.resource_version
    );
    // Time travel still sees the first incarnation with its own create revision.
    let old: Pod = api.get("web", Some(1)).unwrap();
    assert_eq!(old.metadata.create_revision, first.metadata.create_revision);
}

#[test]
fn create_revision_is_kept_across_updates() {
    let mut api = Api::new();
    let v1 = api.create(pod("web", "a"), who("alice")).unwrap();
    let mut edit = v1.clone();
    edit.spec.containers[0].image = "b".into();
    let v2 = api.update(edit, who("alice")).unwrap();
    assert_eq!(v2.metadata.create_revision, v1.metadata.create_revision);
    assert!(v2.metadata.resource_version > v2.metadata.create_revision);
    let mut st = v2.clone();
    st.status.ready = true;
    let v3 = api.update_status(st, who("agent")).unwrap();
    assert_eq!(v3.metadata.create_revision, v1.metadata.create_revision);
    // Bind moves resourceVersion but not createRevision.
    api.create(node("n1"), who("alice")).unwrap();
    let bound = api
        .bind(
            "web",
            v3.metadata.resource_version,
            "n1",
            api.get::<Node>("n1", None)
                .unwrap()
                .metadata
                .resource_version,
            who("sched"),
        )
        .unwrap();
    assert_eq!(bound.metadata.create_revision, v1.metadata.create_revision);
    assert_eq!(
        api.get::<Pod>("web", None)
            .unwrap()
            .metadata
            .create_revision,
        v1.metadata.create_revision
    );
}

#[test]
fn create_revision_agrees_across_get_list_and_watch() {
    let mut api = Api::new();
    api.create(pod("web", "a"), who("alice")).unwrap();
    api.create(pod("db", "a"), who("alice")).unwrap();
    let mut edit = api.get::<Pod>("web", None).unwrap();
    edit.spec.containers[0].image = "b".into();
    api.update(edit, who("alice")).unwrap();

    let got: Pod = api.get("web", None).unwrap();
    let (listed, _) = api.list::<Pod>(None).unwrap();
    let in_list = listed.iter().find(|p| p.metadata.name == "web").unwrap();
    assert_eq!(
        in_list.metadata.create_revision,
        got.metadata.create_revision
    );
    assert_eq!(got.metadata.create_revision, 1);

    let mut w = api.watch(Some(Kind::Pod), 0).unwrap();
    let events = api.poll(&mut w).unwrap();
    let web_puts: Vec<Pod> = events
        .iter()
        .filter(|e| e.name == "web")
        .map(|e| from_json(e.object.as_deref().unwrap()).unwrap())
        .collect();
    assert_eq!(web_puts.len(), 2, "create and update events");
    for p in &web_puts {
        assert_eq!(p.metadata.create_revision, got.metadata.create_revision);
    }
    assert_eq!(
        web_puts[1].metadata.resource_version,
        got.metadata.resource_version
    );
}

#[test]
fn create_revision_submitted_by_a_writer_is_ignored() {
    let mut api = Api::new();
    let mut forged = pod("web", "a");
    forged.metadata.create_revision = 999;
    let v1 = api.create(forged, who("mallory")).unwrap();
    assert_eq!(v1.metadata.create_revision, 1);
    let mut edit = v1.clone();
    edit.metadata.create_revision = 999;
    edit.spec.containers[0].image = "b".into();
    let v2 = api.update(edit, who("mallory")).unwrap();
    assert_eq!(v2.metadata.create_revision, 1);
    assert_eq!(
        api.get::<Pod>("web", None)
            .unwrap()
            .metadata
            .create_revision,
        1
    );
    // The persisted bytes carry 0, like resourceVersion: the store is the source.
    let kv = api.store().get(b"Pod/web", None).unwrap().expect("stored");
    let stored: Pod = from_json(std::str::from_utf8(&kv.value).unwrap()).unwrap();
    assert_eq!(stored.metadata.create_revision, 0);
    assert_eq!(kv.create_rev, 1);
}

#[test]
fn uid_is_assigned_on_create_and_kept_across_updates() {
    let mut api = Api::new();
    let v1 = api.create(pod("web", "a"), who("alice")).unwrap();
    assert_eq!(v1.metadata.create_revision, 1);
    assert_eq!(v1.metadata.uid, "Pod/web@1");
    // Get, list and watch all report the same uid for the incarnation.
    assert_eq!(
        api.get::<Pod>("web", None).unwrap().metadata.uid,
        v1.metadata.uid
    );
    let (listed, _) = api.list::<Pod>(None).unwrap();
    assert_eq!(listed[0].metadata.uid, v1.metadata.uid);
    let mut w = api.watch(Some(Kind::Pod), 0).unwrap();
    let events = api.poll(&mut w).unwrap();
    let watched: Pod = from_json(events[0].object.as_deref().unwrap()).unwrap();
    assert_eq!(watched.metadata.uid, v1.metadata.uid);
    // Spec update, status update and bind move resourceVersion, never the uid.
    let mut edit = v1.clone();
    edit.spec.containers[0].image = "b".into();
    let v2 = api.update(edit, who("alice")).unwrap();
    assert_eq!(v2.metadata.uid, v1.metadata.uid);
    let mut st = v2.clone();
    st.status.ready = true;
    let v3 = api.update_status(st, who("agent")).unwrap();
    assert_eq!(v3.metadata.uid, v1.metadata.uid);
    api.create(node("n1"), who("alice")).unwrap();
    let bound = api
        .bind(
            "web",
            v3.metadata.resource_version,
            "n1",
            api.get::<Node>("n1", None)
                .unwrap()
                .metadata
                .resource_version,
            who("sched"),
        )
        .unwrap();
    assert_eq!(bound.metadata.uid, v1.metadata.uid);
    assert_eq!(
        api.get::<Pod>("web", None).unwrap().metadata.uid,
        v1.metadata.uid
    );
}

#[test]
fn uid_differs_across_delete_and_recreate_and_time_travel_keeps_the_old_one() {
    let mut api = Api::new();
    let first = api.create(pod("web", "a"), who("alice")).unwrap();
    api.delete::<Pod>("web", None, who("alice")).unwrap();
    let second = api.create(pod("web", "a"), who("alice")).unwrap();
    assert!(!first.metadata.uid.is_empty());
    assert_ne!(
        second.metadata.uid, first.metadata.uid,
        "re-created incarnation must not reuse the uid"
    );
    assert_eq!(
        second.metadata.uid,
        format!("Pod/web@{}", second.metadata.create_revision)
    );
    // Time travel still sees the first incarnation with its own uid.
    let old: Pod = api
        .get("web", Some(first.metadata.resource_version))
        .unwrap();
    assert_eq!(old.metadata.uid, first.metadata.uid);
    assert_eq!(old.metadata.create_revision, first.metadata.create_revision);
}

#[test]
fn uid_submitted_by_a_writer_is_ignored() {
    let mut api = Api::new();
    let mut forged = pod("web", "a");
    forged.metadata.uid = "Pod/web@999".into();
    let v1 = api.create(forged, who("mallory")).unwrap();
    assert_eq!(v1.metadata.uid, "Pod/web@1");
    // An update cannot change the uid either: the submitted value is ignored,
    // like createRevision, so the field is never client-writable.
    let mut edit = v1.clone();
    edit.metadata.uid = "forged".into();
    edit.spec.containers[0].image = "b".into();
    let v2 = api.update(edit, who("mallory")).unwrap();
    assert_eq!(v2.metadata.uid, v1.metadata.uid);
    assert_eq!(
        api.get::<Pod>("web", None).unwrap().metadata.uid,
        v1.metadata.uid
    );
    // The persisted bytes carry an empty uid: the store is the source.
    let kv = api.store().get(b"Pod/web", None).unwrap().expect("stored");
    let stored: Pod = from_json(std::str::from_utf8(&kv.value).unwrap()).unwrap();
    assert_eq!(stored.metadata.uid, "");
}

#[test]
fn uids_are_distinct_for_objects_created_in_one_revision() {
    // Seeding creates every Role and Binding in one transaction, so they share
    // a createRevision; their uids must still differ.
    let mut api = Api::new();
    assert!(api.seed_policy(who("admin")).unwrap());
    let (roles, _) = api.list::<fleetr_api::types::Role>(None).unwrap();
    let (bindings, _) = api.list::<fleetr_api::types::Binding>(None).unwrap();
    let mut uids: Vec<&str> = roles
        .iter()
        .map(|r| r.metadata.uid.as_str())
        .chain(bindings.iter().map(|b| b.metadata.uid.as_str()))
        .collect();
    assert!(uids.len() > 1 && uids.iter().all(|u| !u.is_empty()));
    uids.sort_unstable();
    uids.dedup();
    assert_eq!(
        uids.len(),
        roles.len() + bindings.len(),
        "uids must be unique"
    );
}

#[test]
fn old_serialized_object_without_uid_or_create_revision_still_loads() {
    // A pre-uid stored object: neither field present.
    let old: Pod = from_json(
        r#"{"metadata":{"name":"web"},"spec":{"containers":[{"name":"c","image":"i"}]}}"#,
    )
    .unwrap();
    assert_eq!(old.metadata.uid, "");
    assert_eq!(old.metadata.create_revision, 0);
}
