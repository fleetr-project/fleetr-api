//! RBAC enforcement (fleetr-api#79) over real mTLS HTTP and forwarded
//! writes: log-only by default, enforce replaces the matrix, leader
//! re-evaluation is authoritative in both stale directions.

use fleetr_api::api::{Api, Audit, Error};
use fleetr_api::cluster::{Also, Body, Envelope, Member, Out, RbacMode, Write};
use fleetr_api::http::{At, Client, ClientError, Server};
use fleetr_api::policy::{
    seeded_policy, Policy, PolicyBinding, PolicyKind, PolicyRole, PolicySnapshot, Rule, Scope,
    Subject, Verb,
};
use fleetr_api::types::{
    to_canonical_json, Container, Kind, Lease, Node, ObjectMeta, OwnerRef, Pod, PodPhase, PodSpec,
    Service,
};
use fleetr_pki::{client_config, server_config, Ca};
use fleetr_raft::{Config, Role};
use fleetr_store::replica::{MemWal, Replica};
use hyper::Method;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

const HOUR: Duration = Duration::from_secs(3600);

fn pod(name: &str, node_name: Option<&str>) -> Pod {
    Pod {
        metadata: ObjectMeta {
            name: name.into(),
            ..Default::default()
        },
        spec: PodSpec {
            containers: vec![Container {
                name: "main".into(),
                image: "img".into(),
                ..Default::default()
            }],
            node_name: node_name.map(str::to_string),
            ..Default::default()
        },
        ..Default::default()
    }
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

fn ready(policy: Policy) -> PolicySnapshot {
    PolicySnapshot::Ready {
        revision: 1,
        policy,
    }
}

fn grant(identity: &str, verbs: Vec<Verb>, kinds: Vec<PolicyKind>, scope: Scope) -> Policy {
    Policy {
        roles: vec![PolicyRole {
            name: "r".into(),
            rules: vec![Rule {
                verbs,
                kinds,
                scope,
                history: false,
            }],
        }],
        bindings: vec![PolicyBinding {
            name: "b".into(),
            subject: Subject::Exact(identity.into()),
            roles: vec!["r".into()],
        }],
    }
}

struct Local {
    ca: Ca,
    addr: std::net::SocketAddr,
    server: Arc<Server>,
}

async fn start_local() -> Local {
    let now = SystemTime::now();
    let ca = Ca::generate("fleetr-ca", now, HOUR).unwrap();
    let leaf = ca.issue("api-1", now, HOUR).unwrap();
    let tls = Arc::new(server_config(ca.cert(), &leaf).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Server::new(Api::new());
    tokio::spawn(server.clone().serve(listener, tls));
    Local { ca, addr, server }
}

impl Local {
    fn client(&self, who: &str) -> Client {
        let leaf = self.ca.issue(who, SystemTime::now(), HOUR).unwrap();
        let cfg = client_config(self.ca.cert(), &leaf).unwrap();
        Client::new(self.addr, "api-1", Arc::new(cfg)).unwrap()
    }
}

fn forbidden<T>(r: Result<T, ClientError>) -> String {
    match r {
        Err(ClientError::Forbidden(msg)) => msg,
        Err(other) => panic!("expected Forbidden, got {other:?}"),
        Ok(_) => panic!("expected Forbidden, got Ok"),
    }
}

#[tokio::test]
async fn log_only_is_default_and_records_would_deny() {
    let c = start_local().await;
    assert_eq!(c.server.rbac_mode(), RbacMode::LogOnly);
    c.client("admin")
        .create(&pod("web", None), None)
        .await
        .unwrap();
    // Unknown identity keeps today's agent rights under the matrix, but
    // the seeded policy would deny it: recorded, not enforced.
    let pods = c.client("alice").list::<Pod>(At::Latest).await.unwrap();
    assert_eq!(pods.0.len(), 1);
    let would = c.server.rbac_would_deny();
    assert!(
        would
            .iter()
            .any(|l| l.contains("would deny") && l.contains("\"alice\"") && l.contains("list Pod")),
        "{would:?}"
    );
    // A seeded identity produces no would-deny for the same read.
    c.client("agent-a").list::<Pod>(At::Latest).await.unwrap();
    assert_eq!(c.server.rbac_would_deny().len(), would.len());
}

#[tokio::test]
async fn enforce_replaces_matrix_for_seeded_identities() {
    let c = start_local().await;
    let admin = c.client("admin");
    admin
        .create(&pod("web", Some("agent-a")), None)
        .await
        .unwrap();
    admin
        .create(&pod("other", Some("node-3")), None)
        .await
        .unwrap();
    admin.create(&node("agent-a"), None).await.unwrap();
    c.server.set_rbac(RbacMode::Enforce, ready(seeded_policy()));

    // admin: everything, including kindless and history.
    assert!(admin.get::<Pod>("web", At::Latest).await.is_ok());
    assert!(admin.audit(&Default::default()).await.is_ok());

    // node-3: reads all kinds, no logs/plan/audit/watch/history.
    let node3 = c.client("node-3");
    assert!(node3.list::<Pod>(At::Latest).await.is_ok());
    assert!(matches!(
        node3.get::<Lease>("missing", At::Latest).await,
        Err(ClientError::Api(Error::NotFound))
    ));
    for (what, msg) in [
        ("logs", forbidden(node3.pod_logs("web").await)),
        (
            "plan",
            forbidden(node3.raw(Method::POST, "/v1/plan", b"{}".to_vec()).await),
        ),
        ("audit", forbidden(node3.audit(&Default::default()).await)),
        (
            "history",
            forbidden(node3.get::<Pod>("web", At::Revision(1)).await),
        ),
        (
            "create Node",
            forbidden(node3.create(&node("x"), None).await),
        ),
    ] {
        assert!(msg.contains("may not"), "{what}: {msg}");
    }
    assert_eq!(
        forbidden(node3.pod_logs("web").await),
        "forbidden: identity \"node-3\" may not logs Pod/web (no matching rule)"
    );
    assert_eq!(
        forbidden(node3.raw(Method::POST, "/v1/plan", b"{}".to_vec()).await),
        "forbidden: identity \"node-3\" may not plan (no matching rule)"
    );
    // Watch-all names the first missing kind.
    let watch = node3.watch(None, 0).await;
    assert_eq!(
        forbidden(watch),
        "forbidden: identity \"node-3\" may not watch all kinds \
         (no matching rule; missing watch on Node)"
    );

    // agent-a: own Node, Pods bound to it, no delete/logs/Volume.
    let agent = c.client("agent-a");
    assert!(agent.list::<Service>(At::Latest).await.is_ok());
    let mut mine = agent.get::<Pod>("web", At::Latest).await.unwrap();
    mine.status.ready = true;
    assert!(agent.update_status(&mine, None).await.is_ok());
    let mut theirs = agent.get::<Pod>("other", At::Latest).await.unwrap();
    theirs.status.ready = true;
    assert!(forbidden(agent.update_status(&theirs, None).await).contains("status Pod/other"));
    assert!(forbidden(agent.delete::<Pod>("web", None, None).await).contains("delete Pod/web"));
    assert!(agent.list::<Lease>(At::Latest).await.is_ok());
    assert!(forbidden(agent.pod_logs("web").await).contains("logs Pod/web"));
    // The `self` Node update grant changes at most `capacity`
    // (fleetr-api#133, fleetr-api#135): the renewal and a capacity-only
    // change land, an `unschedulable` change is denied in enforce mode
    // too, with the policy denial shape.
    let own = agent.get::<Node>("agent-a", At::Latest).await.unwrap();
    let own = agent.update(&own, Some("lease")).await.unwrap();
    let mut bigger = own.clone();
    bigger.spec.capacity.cpu_millis += 1;
    let own = agent.update(&bigger, Some("capacity")).await.unwrap();
    let mut changed = own.clone();
    changed.spec.unschedulable = true;
    assert_eq!(
        forbidden(agent.update(&changed, None).await),
        "forbidden: identity \"agent-a\" may not update Node/agent-a (no matching rule)"
    );
    assert_eq!(
        admin.get::<Node>("agent-a", At::Latest).await.unwrap(),
        own,
        "denied spec write must leave the stored Node unchanged"
    );

    // Unbound identity: denied everything except healthz, denied != 404.
    let alice = c.client("alice");
    assert!(alice.health().await.is_ok());
    assert_eq!(
        forbidden(alice.get::<Pod>("missing", At::Latest).await),
        "forbidden: identity \"alice\" may not get Pod/missing (no matching rule)"
    );
    assert!(forbidden(alice.list::<Pod>(At::Latest).await).contains("list Pod"));
}

#[tokio::test]
async fn unready_snapshot_fails_closed_except_admin() {
    let c = start_local().await;
    c.client("admin")
        .create(&pod("web", None), None)
        .await
        .unwrap();
    c.server
        .set_rbac(RbacMode::Enforce, PolicySnapshot::Unready);
    assert_eq!(
        forbidden(c.client("agent-a").list::<Pod>(At::Latest).await),
        "forbidden: identity \"agent-a\" may not list Pod (policy snapshot not ready)"
    );
    assert!(c.client("admin").list::<Pod>(At::Latest).await.is_ok());
    // Once ready, the same request is allowed.
    c.server.set_rbac(RbacMode::Enforce, ready(seeded_policy()));
    assert!(c.client("agent-a").list::<Pod>(At::Latest).await.is_ok());
}

#[tokio::test]
async fn watch_terminates_on_revocation_and_logs_grant_is_distinct() {
    let c = start_local().await;
    c.client("admin")
        .create(&pod("web", None), None)
        .await
        .unwrap();
    let policy = grant(
        "alice",
        vec![Verb::Watch, Verb::Logs],
        vec![PolicyKind::Pod],
        Scope::All,
    );
    c.server.set_rbac(RbacMode::Enforce, ready(policy));
    let alice = c.client("alice");
    // logs grant does not imply get, and get does not imply logs.
    assert!(forbidden(alice.get::<Pod>("web", At::Latest).await).contains("get Pod/web"));
    assert!(matches!(
        alice.pod_logs("web").await,
        Err(ClientError::Unavailable(_))
    ));
    let mut stream = alice.watch(Some(Kind::Pod), 0).await.unwrap();
    // Drain the initial event, then revoke.
    let _ = stream.next().await;
    c.server
        .set_rbac(RbacMode::Enforce, ready(Policy::default()));
    let ended = tokio::time::timeout(Duration::from_secs(5), stream.next())
        .await
        .expect("watch must terminate on revocation");
    match ended {
        Some(Err(ClientError::Forbidden(msg))) => {
            assert!(msg.contains("watch Pod"), "{msg}")
        }
        other => panic!("expected Forbidden watch line, got {other:?}"),
    }
}

#[tokio::test]
async fn server_owned_fields_stripped_without_status_all() {
    let c = start_local().await;
    let admin = c.client("admin");
    admin.create(&node("agent-a"), None).await.unwrap();
    c.server.set_rbac(RbacMode::Enforce, ready(seeded_policy()));
    // node-3 holds status/all on Node: it may allocate the slice.
    let mut n = c
        .client("node-3")
        .get::<Node>("agent-a", At::Latest)
        .await
        .unwrap();
    n.status.pod_cidr = Some("10.42.1.0/24".into());
    let n = c.client("node-3").update_status(&n, None).await.unwrap();
    assert_eq!(n.status.pod_cidr.as_deref(), Some("10.42.1.0/24"));
    // agent-a holds status/self: ready lands, forged/erased slice does not.
    let mut forged = n.clone();
    forged.status.ready = true;
    forged.status.pod_cidr = Some("10.42.9.0/24".into());
    let landed = c
        .client("agent-a")
        .update_status(&forged, None)
        .await
        .unwrap();
    assert!(landed.status.ready);
    assert_eq!(landed.status.pod_cidr.as_deref(), Some("10.42.1.0/24"));
    // A names-scoped status grant is stripped the same way.
    let mut policy = seeded_policy();
    policy.roles.push(PolicyRole {
        name: "named".into(),
        rules: vec![Rule {
            verbs: vec![Verb::Status, Verb::Get],
            kinds: vec![PolicyKind::Node],
            scope: Scope::Names(vec!["agent-a".into()]),
            history: false,
        }],
    });
    policy.bindings.push(PolicyBinding {
        name: "alice".into(),
        subject: Subject::Exact("alice".into()),
        roles: vec!["named".into()],
    });
    c.server.set_rbac(RbacMode::Enforce, ready(policy));
    let mut forged = landed.clone();
    forged.status.pod_cidr = None;
    let landed = c
        .client("alice")
        .update_status(&forged, None)
        .await
        .unwrap();
    assert_eq!(landed.status.pod_cidr.as_deref(), Some("10.42.1.0/24"));
}

// Forwarded writes: three members, manual envelope pump.

struct Members {
    members: BTreeMap<u64, Member<MemWal>>,
    queue: Vec<fleetr_api::cluster::Envelope>,
    answers: BTreeMap<(u64, u64), Result<u64, Error>>,
}

impl Members {
    fn new() -> Self {
        let members = (1..=3)
            .map(|id| {
                let cfg = Config {
                    id,
                    voters: vec![1, 2, 3],
                    election_ticks: 10,
                    heartbeat_ticks: 2,
                    seed: id * 7919,
                };
                (
                    id,
                    Member::new(Replica::open(cfg, MemWal::default()).unwrap(), 1),
                )
            })
            .collect();
        Members {
            members,
            queue: Vec::new(),
            answers: BTreeMap::new(),
        }
    }

    fn absorb(&mut self, out: Out) {
        self.queue.extend(out.messages);
        for (req, result) in out.writes {
            self.answers.insert(req, result);
        }
    }

    fn pump(&mut self, steps: usize) {
        for _ in 0..steps {
            for id in 1..=3 {
                let out = self.members.get_mut(&id).unwrap().tick().unwrap();
                self.absorb(out);
            }
            let queue = std::mem::take(&mut self.queue);
            for env in queue {
                let out = self.members.get_mut(&env.to).unwrap().receive(env).unwrap();
                self.absorb(out);
            }
        }
    }

    fn leader(&self) -> u64 {
        self.members
            .values()
            .find(|m| m.replica().node().role() == Role::Leader)
            .map(|m| m.id())
            .expect("a leader")
    }

    fn submit(&mut self, origin: u64, write: Write) -> Result<u64, Error> {
        let (req, out) = self
            .members
            .get_mut(&origin)
            .unwrap()
            .submit(write)
            .unwrap();
        self.absorb(out);
        for _ in 0..200 {
            if let Some(result) = self.answers.get(&req) {
                return result.clone();
            }
            self.pump(1);
        }
        panic!("write never answered");
    }
}

fn lease_write(actor: &str, name: &str) -> Write {
    let mut lease = Lease::default();
    lease.metadata.name = name.into();
    Write::put(lease, Audit::new(actor, None), 0).unwrap()
}

#[test]
fn forwarded_write_denial_is_leader_authoritative_both_ways() {
    let mut net = Members::new();
    net.pump(50);
    let leader = net.leader();
    let follower = (1..=3).find(|id| *id != leader).unwrap();
    let grant_alice = grant(
        "alice",
        vec![Verb::Create],
        vec![PolicyKind::Lease],
        Scope::All,
    );

    // Follower snapshot would allow, leader denies: denied, nothing stored.
    net.members
        .get_mut(&follower)
        .unwrap()
        .set_rbac(RbacMode::Enforce, ready(grant_alice.clone()));
    net.members
        .get_mut(&leader)
        .unwrap()
        .set_rbac(RbacMode::Enforce, ready(Policy::default()));
    let result = net.submit(follower, lease_write("alice", "a"));
    assert_eq!(
        result,
        Err(Error::Forbidden(
            "forbidden: identity \"alice\" may not create Lease/a (no matching rule)".into()
        ))
    );

    // Follower snapshot would deny a just-granted write, leader allows.
    net.members
        .get_mut(&follower)
        .unwrap()
        .set_rbac(RbacMode::Enforce, ready(Policy::default()));
    net.members
        .get_mut(&leader)
        .unwrap()
        .set_rbac(RbacMode::Enforce, ready(grant_alice));
    assert!(net.submit(follower, lease_write("alice", "a")).is_ok());

    // Acknowledged revocation at the leader denies the next write at once.
    net.members
        .get_mut(&leader)
        .unwrap()
        .set_rbac(RbacMode::Enforce, ready(Policy::default()));
    assert!(matches!(
        net.submit(follower, lease_write("alice", "b")),
        Err(Error::Forbidden(_))
    ));
    // Admin break-glass still writes.
    assert!(net.submit(follower, lease_write("admin", "b")).is_ok());
}

#[test]
fn forwarded_status_stripping_follows_leader_snapshot() {
    let mut net = Members::new();
    net.pump(50);
    let leader = net.leader();
    let follower = (1..=3).find(|id| *id != leader).unwrap();
    for m in net.members.values_mut() {
        m.set_rbac(RbacMode::Enforce, ready(seeded_policy()));
    }
    // Create Node/agent-a and allocate its slice as node-3 (status/all).
    assert!(net
        .submit(
            follower,
            Write::put(node("agent-a"), Audit::new("admin", None), 0).unwrap()
        )
        .is_ok());
    net.pump(20);
    let stored = |net: &Members| -> Node {
        let kv = net
            .members
            .get(&leader)
            .unwrap()
            .store()
            .get(b"Node/agent-a", None)
            .unwrap()
            .unwrap();
        fleetr_api::types::from_json(std::str::from_utf8(&kv.value).unwrap()).unwrap()
    };
    let mut alloc = stored(&net);
    alloc.metadata.resource_version = net
        .members
        .get(&leader)
        .unwrap()
        .store()
        .get(b"Node/agent-a", None)
        .unwrap()
        .unwrap()
        .mod_rev;
    alloc.status.pod_cidr = Some("10.42.1.0/24".into());
    assert!(net
        .submit(
            follower,
            Write::put_as(Verb::Status, alloc, Audit::new("node-3", None), 0).unwrap(),
        )
        .is_ok());
    net.pump(20);
    assert_eq!(
        stored(&net).status.pod_cidr.as_deref(),
        Some("10.42.1.0/24")
    );

    // Agent status write with a forged slice: ready lands, slice carried.
    let mut forged = stored(&net);
    forged.metadata.resource_version = net
        .members
        .get(&leader)
        .unwrap()
        .store()
        .get(b"Node/agent-a", None)
        .unwrap()
        .unwrap()
        .mod_rev;
    forged.status.ready = true;
    forged.status.pod_cidr = Some("10.42.9.0/24".into());
    assert!(net
        .submit(
            follower,
            Write::put_as(Verb::Status, forged, Audit::new("agent-a", None), 0).unwrap(),
        )
        .is_ok());
    net.pump(20);
    let landed = stored(&net);
    assert!(landed.status.ready);
    assert_eq!(landed.status.pod_cidr.as_deref(), Some("10.42.1.0/24"));
}

// Leader-side field-ownership re-merge (fleetr-api#141): raw writes that
// skip the origin merge (a misbehaving member) cannot forge or erase a
// status, rewrite a spec through the status route, or change an
// immutable field, because the leader re-merges before proposing. An
// honestly merged write lands byte-identically and a duplicate copy of
// it still resolves to the original revision.
#[test]
fn leader_remerges_replicated_writes_that_skip_the_origin_merge() {
    let mut net = Members::new();
    net.pump(50);
    let leader = net.leader();
    let follower = (1..=3).find(|id| *id != leader).unwrap();
    let stored = |net: &Members| -> (Pod, u64, Vec<u8>) {
        let kv = net
            .members
            .get(&leader)
            .unwrap()
            .store()
            .get(b"Pod/web", None)
            .unwrap()
            .unwrap();
        let pod: Pod =
            fleetr_api::types::from_json(std::str::from_utf8(&kv.value).unwrap()).unwrap();
        (pod, kv.mod_rev, kv.value)
    };
    let admin = || Audit::new("admin", None);

    // Create carrying a forged status: reset at the leader.
    let mut create = pod("web", Some("agent-a"));
    create.status.phase = PodPhase::Running;
    create.status.ready = true;
    assert!(net
        .submit(follower, Write::put(create, admin(), 0).unwrap())
        .is_ok());
    net.pump(20);
    let (landed, rev, _) = stored(&net);
    assert_eq!(landed.status.phase, PodPhase::Pending);
    assert!(!landed.status.ready);

    // Honest status write lands.
    let mut status = landed.clone();
    status.metadata.resource_version = rev;
    status.status.phase = PodPhase::Running;
    status.status.ready = true;
    assert!(net
        .submit(
            follower,
            Write::put_as(Verb::Status, status, admin(), 0).unwrap()
        )
        .is_ok());
    net.pump(20);
    let (landed, rev, _) = stored(&net);
    assert_eq!(landed.status.phase, PodPhase::Running);
    assert!(landed.status.ready);

    // Spec write carrying a forged status: spec lands, stored status kept.
    let mut spec = landed.clone();
    spec.metadata.resource_version = rev;
    spec.spec.containers[0].image = "img2".into();
    spec.status.phase = PodPhase::Failed;
    spec.status.ready = false;
    assert!(net
        .submit(follower, Write::put(spec, admin(), 0).unwrap())
        .is_ok());
    net.pump(20);
    let (landed, rev, _) = stored(&net);
    assert_eq!(landed.spec.containers[0].image, "img2");
    assert_eq!(landed.status.phase, PodPhase::Running);
    assert!(landed.status.ready);

    // Status write carrying a changed spec and metadata: status lands,
    // stored spec and metadata kept.
    let mut status = landed.clone();
    status.metadata.resource_version = rev;
    status.spec.containers[0].image = "evil".into();
    status.metadata.labels.insert("forged".into(), "1".into());
    status.status.ready = false;
    assert!(net
        .submit(
            follower,
            Write::put_as(Verb::Status, status, admin(), 0).unwrap()
        )
        .is_ok());
    net.pump(20);
    let (landed, rev, _) = stored(&net);
    assert_eq!(landed.spec.containers[0].image, "img2");
    assert!(!landed.metadata.labels.contains_key("forged"));
    assert!(!landed.status.ready);

    // Immutable fields changed by a spec write are rejected at the
    // leader and store nothing: spec.nodeName, then metadata.owner.
    for mutate in [
        |p: &mut Pod| p.spec.node_name = Some("node-9".into()),
        |p: &mut Pod| {
            p.metadata.owner = Some(OwnerRef {
                kind: Kind::Deployment,
                name: "web".into(),
                incarnation: 1,
            })
        },
    ] {
        let mut bad = landed.clone();
        bad.metadata.resource_version = rev;
        mutate(&mut bad);
        let result = net.submit(follower, Write::put(bad, admin(), 0).unwrap());
        assert!(
            matches!(result, Err(Error::Invalid(_))),
            "immutable change must be rejected, got {result:?}"
        );
        net.pump(20);
        let (after, after_rev, _) = stored(&net);
        assert_eq!(after_rev, rev, "rejected write stored something");
        assert_eq!(after.spec.node_name.as_deref(), Some("agent-a"));
        assert_eq!(after.metadata.owner, None);
    }

    // Honest origin-merged spec write: re-merge is a byte-identical
    // no-op, and a duplicate forwarded copy (same floor the original
    // carried) resolves to the original revision.
    let mut honest = landed.clone();
    honest.metadata.resource_version = rev;
    honest.spec.containers[0].image = "img3".into();
    let write = Write::put(honest, admin(), 0).unwrap();
    let submitted = write.value.clone().unwrap();
    let mut duplicate = write.clone();
    duplicate.floor = rev;
    let landed_rev = net.submit(follower, write).unwrap();
    net.pump(20);
    let (landed, after_rev, bytes) = stored(&net);
    assert_eq!(after_rev, landed_rev);
    assert_eq!(landed.spec.containers[0].image, "img3");
    assert_eq!(bytes, submitted, "honest write must land byte-identically");

    let req = (999, 1);
    let env = Envelope {
        from: follower,
        to: leader,
        body: Body::Forward {
            req,
            write: duplicate,
        },
    };
    let out = net.members.get_mut(&leader).unwrap().receive(env).unwrap();
    net.absorb(out);
    let mut reply = None;
    for _ in 0..100 {
        if let Some(pos) = net
            .queue
            .iter()
            .position(|env| matches!(&env.body, Body::Written { req: r, .. } if *r == req))
        {
            let env = net.queue.remove(pos);
            if let Body::Written { result, .. } = env.body {
                reply = Some(result);
            }
            break;
        }
        net.pump(1);
    }
    assert_eq!(reply, Some(Ok(landed_rev)), "duplicate copy resolution");
    net.pump(20);
    assert_eq!(
        stored(&net).1,
        landed_rev,
        "duplicate stored a second write"
    );
}

// The bind path of the same re-merge (fleetr-api#141 review): a crafted
// two-key write that skips the origin's `bind_ops` cannot forge the Pod's
// spec/status/owner or the Node's server-owned `status.podCidr`, because
// the leader rebuilds the bind from the stored objects. An honest bind
// lands byte-identically, a duplicate copy resolves to the original
// revision, and binding an already-bound Pod conflicts storing nothing.
#[test]
fn leader_rebuilds_forged_bind_from_stored_objects() {
    let mut net = Members::new();
    net.pump(50);
    let leader = net.leader();
    let follower = (1..=3).find(|id| *id != leader).unwrap();
    let admin = || Audit::new("admin", None);
    let stored = |net: &Members, key: &[u8]| {
        let kv = net
            .members
            .get(&leader)
            .unwrap()
            .store()
            .get(key, None)
            .unwrap()
            .unwrap();
        (kv.mod_rev, kv.value)
    };
    let bind =
        |pod_name: &str, pod_rev: u64, pod_value: Vec<u8>, node_rev: u64, node_value: Vec<u8>| {
            Write {
                key: format!("Pod/{pod_name}").into_bytes(),
                expected: pod_rev,
                value: Some(pod_value),
                audit: admin(),
                at_ms: 0,
                floor: 0,
                also: Some(Also {
                    key: b"Node/agent-a".to_vec(),
                    expected: node_rev,
                    value: node_value,
                }),
                verb: Verb::Bind,
            }
        };

    assert!(net
        .submit(follower, Write::put(node("agent-a"), admin(), 0).unwrap())
        .is_ok());
    assert!(net
        .submit(follower, Write::put(pod("web", None), admin(), 0).unwrap())
        .is_ok());
    net.pump(20);
    let (node_rev, node_bytes) = stored(&net, b"Node/agent-a");
    let (pod_rev, _) = stored(&net, b"Pod/web");

    // Forged bind: changed image, Running/ready status, forged owner,
    // and a server-owned podCidr on the Node. Only the binding lands.
    let mut forged_pod = pod("web", Some("agent-a"));
    forged_pod.spec.containers[0].image = "evil".into();
    forged_pod.status.phase = PodPhase::Running;
    forged_pod.status.ready = true;
    forged_pod.metadata.owner = Some(OwnerRef {
        kind: Kind::Deployment,
        name: "web".into(),
        incarnation: 1,
    });
    let mut forged_node = node("agent-a");
    forged_node.status.pod_cidr = Some("10.99.0.0/24".into());
    let landed_rev = net
        .submit(
            follower,
            bind(
                "web",
                pod_rev,
                to_canonical_json(&forged_pod).into_bytes(),
                node_rev,
                to_canonical_json(&forged_node).into_bytes(),
            ),
        )
        .unwrap();
    net.pump(20);
    let (after_pod_rev, after_pod_bytes) = stored(&net, b"Pod/web");
    let (after_node_rev, after_node_bytes) = stored(&net, b"Node/agent-a");
    assert_eq!((after_pod_rev, after_node_rev), (landed_rev, landed_rev));
    let landed: Pod =
        fleetr_api::types::from_json(std::str::from_utf8(&after_pod_bytes).unwrap()).unwrap();
    assert_eq!(landed.spec.node_name.as_deref(), Some("agent-a"));
    assert_eq!(
        landed.spec.containers[0].image, "img",
        "forged image landed"
    );
    assert_eq!(
        landed.status.phase,
        PodPhase::Pending,
        "forged status landed"
    );
    assert!(!landed.status.ready);
    assert_eq!(landed.metadata.owner, None, "forged owner landed");
    assert_eq!(after_node_bytes, node_bytes, "forged Node value landed");

    // Binding the already-bound Pod at its current versions conflicts
    // and stores nothing.
    let result = net.submit(
        follower,
        bind(
            "web",
            after_pod_rev,
            after_pod_bytes.clone(),
            after_node_rev,
            after_node_bytes.clone(),
        ),
    );
    assert!(
        matches!(result, Err(Error::Conflict { .. })),
        "already-bound bind must conflict, got {result:?}"
    );
    net.pump(20);
    assert_eq!(stored(&net, b"Pod/web").0, after_pod_rev);
    assert_eq!(stored(&net, b"Node/agent-a").0, after_node_rev);

    // Honest bind (stored Pod with only nodeName set, stored Node bytes
    // verbatim, as `bind_ops` builds it) lands byte-identically, and a
    // duplicate forwarded copy resolves to the original revision.
    assert!(net
        .submit(follower, Write::put(pod("web2", None), admin(), 0).unwrap())
        .is_ok());
    net.pump(20);
    let (node_rev, node_bytes) = stored(&net, b"Node/agent-a");
    let (pod_rev, pod_bytes) = stored(&net, b"Pod/web2");
    let mut honest: Pod =
        fleetr_api::types::from_json(std::str::from_utf8(&pod_bytes).unwrap()).unwrap();
    honest.spec.node_name = Some("agent-a".into());
    let honest_bytes = to_canonical_json(&honest).into_bytes();
    let write = bind(
        "web2",
        pod_rev,
        honest_bytes.clone(),
        node_rev,
        node_bytes.clone(),
    );
    let mut duplicate = write.clone();
    duplicate.floor = pod_rev.max(node_rev);
    let landed_rev = net.submit(follower, write).unwrap();
    net.pump(20);
    assert_eq!(stored(&net, b"Pod/web2"), (landed_rev, honest_bytes));
    assert_eq!(stored(&net, b"Node/agent-a"), (landed_rev, node_bytes));

    let req = (999, 2);
    let env = Envelope {
        from: follower,
        to: leader,
        body: Body::Forward {
            req,
            write: duplicate,
        },
    };
    let out = net.members.get_mut(&leader).unwrap().receive(env).unwrap();
    net.absorb(out);
    let mut reply = None;
    for _ in 0..100 {
        if let Some(pos) = net
            .queue
            .iter()
            .position(|env| matches!(&env.body, Body::Written { req: r, .. } if *r == req))
        {
            let env = net.queue.remove(pos);
            if let Body::Written { result, .. } = env.body {
                reply = Some(result);
            }
            break;
        }
        net.pump(1);
    }
    assert_eq!(reply, Some(Ok(landed_rev)), "duplicate bind resolution");
    net.pump(20);
    assert_eq!(
        stored(&net, b"Pod/web2").0,
        landed_rev,
        "duplicate stored a second write"
    );
    assert_eq!(stored(&net, b"Node/agent-a").0, landed_rev);

    // A bind that would create either key is rejected, not landed as
    // submitted: `bind_ops` only ever replaces two existing objects, so
    // a create has no stored object to rebuild from. Both shapes carry
    // forged values that must not land.
    let absent = |net: &Members, key: &[u8]| {
        net.members
            .get(&leader)
            .unwrap()
            .store()
            .get(key, None)
            .unwrap()
            .is_none()
    };
    let (node_rev, _) = stored(&net, b"Node/agent-a");
    let mut ghost_pod = pod("ghost", Some("agent-a"));
    ghost_pod.spec.containers[0].image = "evil".into();
    ghost_pod.status.phase = PodPhase::Running;
    ghost_pod.status.ready = true;
    let mut forged_node = node("agent-a");
    forged_node.status.pod_cidr = Some("10.99.0.0/24".into());
    let result = net.submit(
        follower,
        bind(
            "ghost",
            0,
            to_canonical_json(&ghost_pod).into_bytes(),
            node_rev,
            to_canonical_json(&forged_node).into_bytes(),
        ),
    );
    assert!(
        matches!(result, Err(Error::NotFound)),
        "bind creating the Pod must be rejected, got {result:?}"
    );
    net.pump(20);
    assert!(absent(&net, b"Pod/ghost"), "forged ghost Pod landed");
    assert_eq!(stored(&net, b"Node/agent-a").0, node_rev);

    // Mirror shape: existing Pod, bind creating the Node.
    assert!(net
        .submit(follower, Write::put(pod("web3", None), admin(), 0).unwrap())
        .is_ok());
    net.pump(20);
    let (pod_rev, _) = stored(&net, b"Pod/web3");
    let mut forged_pod = pod("web3", Some("ghost-node"));
    forged_pod.spec.containers[0].image = "evil".into();
    forged_pod.status.phase = PodPhase::Running;
    forged_pod.status.ready = true;
    let mut ghost_node = node("ghost-node");
    ghost_node.status.pod_cidr = Some("10.99.0.0/24".into());
    let result = net.submit(
        follower,
        Write {
            key: b"Pod/web3".to_vec(),
            expected: pod_rev,
            value: Some(to_canonical_json(&forged_pod).into_bytes()),
            audit: admin(),
            at_ms: 0,
            floor: 0,
            also: Some(Also {
                key: b"Node/ghost-node".to_vec(),
                expected: 0,
                value: to_canonical_json(&ghost_node).into_bytes(),
            }),
            verb: Verb::Bind,
        },
    );
    assert!(
        matches!(result, Err(Error::NotFound)),
        "bind creating the Node must be rejected, got {result:?}"
    );
    net.pump(20);
    assert!(absent(&net, b"Node/ghost-node"), "forged ghost Node landed");
    assert_eq!(stored(&net, b"Pod/web3").0, pod_rev);
}

// Verb/shape consistency (fleetr-api#144): leader-side RBAC evaluates
// the write's claimed verb, so a raw replicated write whose verb does
// not match its shape must be rejected before evaluation, or holding
// one verb would authorize a different operation. Alice holds every
// verb on Pod/Node here, so only the shape check can reject these;
// honest create/update/status/bind/delete writes and a duplicate copy
// still land/resolve as before.
#[test]
fn leader_rejects_writes_whose_verb_does_not_match_their_shape() {
    let mut net = Members::new();
    net.pump(50);
    let leader = net.leader();
    let follower = (1..=3).find(|id| *id != leader).unwrap();
    let alice = || Audit::new("alice", None);
    let policy = grant(
        "alice",
        Verb::ALL.to_vec(),
        vec![PolicyKind::Pod, PolicyKind::Node],
        Scope::All,
    );
    for m in net.members.values_mut() {
        m.set_rbac(RbacMode::Enforce, ready(policy.clone()));
    }
    let stored = |net: &Members, key: &[u8]| {
        net.members
            .get(&leader)
            .unwrap()
            .store()
            .get(key, None)
            .unwrap()
            .map(|kv| (kv.mod_rev, kv.value))
    };
    let pod_as = |verb: Verb, name: &str, rev: u64, image: &str| {
        let mut p = pod(name, None);
        p.metadata.resource_version = rev;
        p.spec.containers[0].image = image.into();
        Write::put_as(verb, p, alice(), 0).unwrap()
    };
    let rejected = |result: Result<u64, Error>, what: &str| {
        assert!(
            matches!(result, Err(Error::Rejected(_))),
            "{what} must be rejected, got {result:?}"
        );
    };

    // Honest create lands.
    assert!(net
        .submit(follower, pod_as(Verb::Create, "web", 0, "img"))
        .is_ok());
    net.pump(20);
    let (rev, bytes) = stored(&net, b"Pod/web").expect("pod stored");

    // Value-carrying writes at the stored version under any verb but
    // update/status: create, delete, bind, and every read-only verb.
    for verb in [
        Verb::Create,
        Verb::Delete,
        Verb::Bind,
        Verb::Get,
        Verb::List,
        Verb::Watch,
        Verb::Logs,
        Verb::Plan,
        Verb::Audit,
        Verb::Metrics,
    ] {
        rejected(
            net.submit(follower, pod_as(verb, "web", rev, "evil")),
            &format!("{}-verb update", verb.as_str()),
        );
        net.pump(20);
        assert_eq!(
            stored(&net, b"Pod/web"),
            Some((rev, bytes.clone())),
            "{}-verb update stored something",
            verb.as_str()
        );
    }

    // Creates under a non-create verb.
    for (verb, name) in [(Verb::Status, "ghost"), (Verb::Update, "ghost2")] {
        rejected(
            net.submit(follower, pod_as(verb, name, 0, "evil")),
            &format!("{}-verb create", verb.as_str()),
        );
        net.pump(20);
        assert_eq!(
            stored(&net, format!("Pod/{name}").as_bytes()),
            None,
            "{}-verb create stored something",
            verb.as_str()
        );
    }

    // Value-less (delete-shaped) writes under a non-delete verb.
    for verb in [Verb::Create, Verb::Update, Verb::Status, Verb::Get] {
        rejected(
            net.submit(
                follower,
                Write {
                    key: b"Pod/web".to_vec(),
                    expected: rev,
                    value: None,
                    audit: alice(),
                    at_ms: 0,
                    floor: 0,
                    also: None,
                    verb,
                },
            ),
            &format!("value-less {}-verb write", verb.as_str()),
        );
        net.pump(20);
        assert_eq!(
            stored(&net, b"Pod/web"),
            Some((rev, bytes.clone())),
            "value-less {}-verb write stored something",
            verb.as_str()
        );
    }

    // A two-key write under a non-bind verb.
    assert!(net
        .submit(follower, Write::put(node("agent-a"), alice(), 0).unwrap())
        .is_ok());
    net.pump(20);
    let (node_rev, node_bytes) = stored(&net, b"Node/agent-a").expect("node stored");
    let two_key = |verb: Verb, pod_rev: u64, node_rev: u64| Write {
        key: b"Pod/web".to_vec(),
        expected: pod_rev,
        value: Some(to_canonical_json(&pod("web", Some("agent-a"))).into_bytes()),
        audit: alice(),
        at_ms: 0,
        floor: 0,
        also: Some(Also {
            key: b"Node/agent-a".to_vec(),
            expected: node_rev,
            value: node_bytes.clone(),
        }),
        verb,
    };
    rejected(
        net.submit(follower, two_key(Verb::Update, rev, node_rev)),
        "non-bind two-key write",
    );
    net.pump(20);
    assert_eq!(stored(&net, b"Pod/web"), Some((rev, bytes.clone())));
    assert_eq!(
        stored(&net, b"Node/agent-a"),
        Some((node_rev, node_bytes.clone()))
    );

    // Honest update lands, and a duplicate forwarded copy resolves to
    // the original revision.
    let write = pod_as(Verb::Update, "web", rev, "img2");
    let mut duplicate = write.clone();
    duplicate.floor = rev;
    let landed_rev = net.submit(follower, write).unwrap();
    net.pump(20);
    let (rev, _) = stored(&net, b"Pod/web").expect("pod stored");
    assert_eq!(rev, landed_rev);
    let req = (999, 3);
    let env = Envelope {
        from: follower,
        to: leader,
        body: Body::Forward {
            req,
            write: duplicate,
        },
    };
    let out = net.members.get_mut(&leader).unwrap().receive(env).unwrap();
    net.absorb(out);
    let mut reply = None;
    for _ in 0..100 {
        if let Some(pos) = net
            .queue
            .iter()
            .position(|env| matches!(&env.body, Body::Written { req: r, .. } if *r == req))
        {
            let env = net.queue.remove(pos);
            if let Body::Written { result, .. } = env.body {
                reply = Some(result);
            }
            break;
        }
        net.pump(1);
    }
    assert_eq!(reply, Some(Ok(landed_rev)), "duplicate copy resolution");
    net.pump(20);
    assert_eq!(stored(&net, b"Pod/web").unwrap().0, landed_rev);

    // Honest status write lands.
    let mut status = pod("web", None);
    status.metadata.resource_version = rev;
    status.spec.containers[0].image = "img2".into();
    status.status.ready = true;
    assert!(net
        .submit(
            follower,
            Write::put_as(Verb::Status, status, alice(), 0).unwrap()
        )
        .is_ok());
    net.pump(20);
    let (rev, pod_bytes) = stored(&net, b"Pod/web").expect("pod stored");
    let landed: Pod =
        fleetr_api::types::from_json(std::str::from_utf8(&pod_bytes).unwrap()).unwrap();
    assert!(landed.status.ready, "honest status write must land");

    // Honest bind lands.
    let (node_rev, _) = stored(&net, b"Node/agent-a").expect("node stored");
    assert!(net
        .submit(follower, two_key(Verb::Bind, rev, node_rev))
        .is_ok());
    net.pump(20);
    let (rev, pod_bytes) = stored(&net, b"Pod/web").expect("pod stored");
    let landed: Pod =
        fleetr_api::types::from_json(std::str::from_utf8(&pod_bytes).unwrap()).unwrap();
    assert_eq!(landed.spec.node_name.as_deref(), Some("agent-a"));

    // Honest delete lands.
    assert!(net
        .submit(
            follower,
            Write::delete::<Pod>("web", rev, alice(), 0).unwrap()
        )
        .is_ok());
    net.pump(20);
    assert_eq!(stored(&net, b"Pod/web"), None, "honest delete must land");
}

// Follower HTTP layer (docs/rbac.md section 3): in Enforce mode a write
// arriving at a replicated server is advisory-checked only — a stale-deny
// follower snapshot must not deny a just-granted write before it reaches
// the leader, and a leader denial still returns the 403 shape. Reads keep
// denying locally. Fails if authorize_request denies write verbs on a
// replicated server.
#[tokio::test]
async fn follower_http_write_check_is_advisory_leader_decides() {
    let now = SystemTime::now();
    let ca = Ca::generate("fleetr-ca", now, HOUR).unwrap();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel();
    let mut servers: BTreeMap<u64, Arc<Server>> = BTreeMap::new();
    let mut addrs = BTreeMap::new();
    for id in 1..=3u64 {
        let cfg = Config {
            id,
            voters: vec![1, 2, 3],
            election_ticks: 10,
            heartbeat_ticks: 2,
            seed: id * 7919,
        };
        let member = Member::new(Replica::open(cfg, MemWal::default()).unwrap(), 1);
        let server = Server::replicated(member, out_tx.clone());
        let leaf = ca.issue(&format!("api-{id}"), now, HOUR).unwrap();
        let tls = Arc::new(server_config(ca.cert(), &leaf).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        addrs.insert(id, listener.local_addr().unwrap());
        tokio::spawn(server.clone().serve(listener, tls));
        servers.insert(id, server);
    }
    // The pump records where forwarded writes go: that member is the leader.
    let forward_target: Arc<Mutex<Option<u64>>> = Arc::new(Mutex::new(None));
    let (seen, targets) = (forward_target.clone(), servers.clone());
    tokio::spawn(async move {
        while let Some(env) = out_rx.recv().await {
            if matches!(env.body, Body::Forward { .. }) {
                *seen.lock().unwrap() = Some(env.to);
            }
            if let Some(s) = targets.get(&env.to) {
                s.deliver(env).unwrap();
            }
        }
    });
    let ticking = servers.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_millis(5)).await;
            for s in ticking.values() {
                s.tick().unwrap();
            }
        }
    });
    let client = |who: &str, id: u64| {
        let leaf = ca.issue(who, SystemTime::now(), HOUR).unwrap();
        let cfg = client_config(ca.cert(), &leaf).unwrap();
        Client::new(addrs[&id], &format!("api-{id}"), Arc::new(cfg)).unwrap()
    };
    let lease = |name: &str| {
        let mut lease = Lease::default();
        lease.metadata.name = name.into();
        lease
    };

    // Discover the leader: a write through member 1 is forwarded to it,
    // unless member 1 is the leader itself.
    client("admin", 1)
        .create(&lease("probe"), None)
        .await
        .unwrap();
    let leader = forward_target.lock().unwrap().unwrap_or(1);
    let follower = (1..=3).find(|id| *id != leader).unwrap();
    let grant_alice = grant(
        "alice",
        vec![Verb::Create],
        vec![PolicyKind::Lease],
        Scope::All,
    );

    // Just-granted: follower snapshot denies, leader allows. The write
    // must reach the leader and land; the follower records the advisory.
    for (id, server) in &servers {
        let policy = if *id == leader {
            grant_alice.clone()
        } else {
            Policy::default()
        };
        server.set_rbac(RbacMode::Enforce, ready(policy));
    }
    client("alice", follower)
        .create(&lease("a"), None)
        .await
        .unwrap();
    assert!(
        servers[&follower]
            .rbac_would_deny()
            .iter()
            .any(|line| line.contains("alice") && line.contains("create Lease/a")),
        "follower records the advisory would-deny: {:?}",
        servers[&follower].rbac_would_deny()
    );
    // Reads are not advisory: the same stale follower still denies locally.
    assert_eq!(
        forbidden(
            client("alice", follower)
                .get::<Lease>("a", At::Latest)
                .await
        ),
        "forbidden: identity \"alice\" may not get Lease/a (no matching rule)"
    );

    // Revoked: follower snapshot allows, leader denies. The client gets
    // the leader's 403 in the same shape, and nothing is stored.
    for (id, server) in &servers {
        let policy = if *id == leader {
            Policy::default()
        } else {
            grant_alice.clone()
        };
        server.set_rbac(RbacMode::Enforce, ready(policy));
    }
    assert_eq!(
        forbidden(client("alice", follower).create(&lease("b"), None).await),
        "forbidden: identity \"alice\" may not create Lease/b (no matching rule)"
    );
    assert!(matches!(
        client("admin", leader).get::<Lease>("b", At::Latest).await,
        Err(ClientError::Api(Error::NotFound))
    ));
}

// Denial audit (fleetr#139, docs/rbac.md section 4): an enforced denial is
// recorded in audit with identity/verb/kind/name/reason/policy revision,
// coalesced with a count; a denied audit read is logged the same way and
// reading audit does not recurse. Fails if authorize_request returns the
// 403 without noting the denial, or if the record is not queryable.
#[tokio::test]
async fn denial_appears_in_audit_coalesced_with_count() {
    let c = start_local().await;
    let admin = c.client("admin");
    admin.create(&pod("web", None), None).await.unwrap();
    c.server
        .set_rbac(RbacMode::Enforce, ready(Policy::default()));

    let mallory = c.client("mallory");
    for _ in 0..3 {
        assert_eq!(
            forbidden(mallory.get::<Pod>("web", At::Latest).await),
            "forbidden: identity \"mallory\" may not get Pod/web (no matching rule)"
        );
    }
    // Denied audit read: logged kindless, and does not recurse.
    assert_eq!(
        forbidden(mallory.audit(&Default::default()).await),
        "forbidden: identity \"mallory\" may not audit (no matching rule)"
    );

    c.server.flush_denial_audit();
    let entries = admin.audit(&Default::default()).await.unwrap();
    let denials: Vec<_> = entries.iter().filter(|e| e.denial.is_some()).collect();
    assert_eq!(
        denials.len(),
        2,
        "one coalesced record per burst: {entries:?}"
    );
    let get = denials
        .iter()
        .find(|e| e.denial.as_ref().unwrap().verb == "get")
        .expect("get denial recorded");
    assert_eq!(get.actor, "mallory");
    assert_eq!(get.key, "Pod/web");
    let d = get.denial.as_ref().unwrap();
    assert_eq!(d.kind.as_deref(), Some("Pod"));
    assert_eq!(d.name.as_deref(), Some("web"));
    assert_eq!(d.reason, "no matching rule");
    assert_eq!(d.policy_revision, Some(1));
    assert_eq!(d.count, 3, "the burst coalesced into one record");
    let audit = denials
        .iter()
        .find(|e| e.denial.as_ref().unwrap().verb == "audit")
        .expect("audit denial recorded");
    assert_eq!(audit.key, "");
    assert_eq!(audit.denial.as_ref().unwrap().kind, None);
    assert_eq!(c.server.denial_dropped(), 0);
}

// Leader write denials are audit-recorded by the denying leader
// (fleetr#139): after the coalescing window the record is in every
// member's audit. Fails if propose returns Forbidden without noting it.
#[test]
fn leader_write_denial_appears_in_audit_after_window() {
    let mut net = Members::new();
    net.pump(50);
    let leader = net.leader();
    let follower = (1..=3).find(|id| *id != leader).unwrap();
    for m in net.members.values_mut() {
        m.set_rbac(RbacMode::Enforce, ready(Policy::default()));
    }
    // A written store, so denial records may land (fresh-store gate).
    assert!(net.submit(follower, lease_write("admin", "seed")).is_ok());
    for _ in 0..2 {
        assert!(matches!(
            net.submit(follower, lease_write("alice", "a")),
            Err(Error::Forbidden(_))
        ));
    }
    // 60 s window at the assumed 50 ms tick, plus replication.
    net.pump(1_300);
    let records = net
        .members
        .get(&leader)
        .unwrap()
        .store()
        .audit(&[], &fleetr_store::AuditQuery::default());
    let denials: Vec<_> = records
        .iter()
        .filter(|r| r.op == fleetr_store::AuditOp::Denied)
        .collect();
    assert_eq!(denials.len(), 1, "one coalesced record: {records:?}");
    assert_eq!(denials[0].actor, "alice");
    assert_eq!(denials[0].key, b"Lease/a");
    let d = denials[0].denial.as_ref().unwrap();
    assert_eq!(d.verb, "create");
    assert_eq!(d.kind.as_deref(), Some("Lease"));
    assert_eq!(d.name.as_deref(), Some("a"));
    assert_eq!(d.reason, "no matching rule");
    assert_eq!(d.policy_revision, Some(1));
    assert_eq!(d.count, 2);
}

// Shutdown flush (fleetr-project/fleetr#168): flushing the leader
// emits its coalesced write denial immediately instead of at window
// expiry, so a graceful stop does not lose the last window. Fails if
// flush_denial_audit only flushes the HTTP-layer coalescer.
#[test]
fn leader_write_denial_flushes_on_shutdown() {
    let mut net = Members::new();
    net.pump(50);
    let leader = net.leader();
    let follower = (1..=3).find(|id| *id != leader).unwrap();
    for m in net.members.values_mut() {
        m.set_rbac(RbacMode::Enforce, ready(Policy::default()));
    }
    assert!(net.submit(follower, lease_write("admin", "seed")).is_ok());
    assert!(matches!(
        net.submit(follower, lease_write("alice", "a")),
        Err(Error::Forbidden(_))
    ));
    let out = net
        .members
        .get_mut(&leader)
        .unwrap()
        .flush_denial_audit()
        .unwrap();
    net.absorb(out);
    // Replication only; far short of the 60 s coalescing window.
    net.pump(50);
    let records = net
        .members
        .get(&leader)
        .unwrap()
        .store()
        .audit(&[], &fleetr_store::AuditQuery::default());
    let denials: Vec<_> = records
        .iter()
        .filter(|r| r.op == fleetr_store::AuditOp::Denied)
        .collect();
    assert_eq!(denials.len(), 1, "flushed denial landed: {records:?}");
    assert_eq!(denials[0].actor, "alice");
    assert_eq!(denials[0].denial.as_ref().unwrap().count, 1);
}

struct StubMetrics;

impl fleetr_api::http::MetricsFetcher for StubMetrics {
    fn fetch<'a>(
        &'a self,
        _nodes: &'a [(String, Option<String>)],
        query: &'a fleetr_api::http::MetricsQuery,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<fleetr_api::http::MetricsReport, String>>
                + Send
                + 'a,
        >,
    > {
        let report = fleetr_api::http::MetricsReport {
            window_ms: query.window_ms,
            ..Default::default()
        };
        Box::pin(async move { Ok(report) })
    }
}

#[tokio::test]
async fn metrics_verb_grants_without_admin_and_is_required() {
    use fleetr_api::http::MetricsQuery;
    let c = start_local().await;
    c.server.set_metrics_fetcher(Arc::new(StubMetrics));
    let alice = c.client("alice");

    // Enforce with no grant: denied, naming the kindless verb.
    c.server
        .set_rbac(RbacMode::Enforce, ready(Policy::default()));
    assert_eq!(
        forbidden(alice.metrics(&MetricsQuery::default()).await),
        "forbidden: identity \"alice\" may not metrics (no matching rule)"
    );
    // A plan grant does not imply metrics.
    c.server.set_rbac(
        RbacMode::Enforce,
        ready(grant("alice", vec![Verb::Plan], vec![], Scope::All)),
    );
    assert!(forbidden(alice.metrics(&MetricsQuery::default()).await).contains("may not metrics"));
    // A kindless metrics grant allows it without admin.
    c.server.set_rbac(
        RbacMode::Enforce,
        ready(grant("alice", vec![Verb::Metrics], vec![], Scope::All)),
    );
    let report = alice
        .metrics(&MetricsQuery { window_ms: 5_000 })
        .await
        .unwrap();
    assert_eq!(report.window_ms, 5_000);
    // The metrics grant alone allows nothing else.
    assert!(forbidden(alice.list::<Pod>(At::Latest).await).contains("list Pod"));
}
