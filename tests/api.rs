//! In-process clients against the transport-independent `Api`.

use fleetr_api::api::{Api, Audit, Error, EventType, Resource};
use fleetr_api::types::{from_json, Container, Kind, Node, ObjectMeta, Pod, PodSpec, Reason};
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
            node_name: None,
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
                let k = (e.kind, e.name.clone());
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
