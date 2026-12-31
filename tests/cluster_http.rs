//! Three replicated members, each behind a real HTTPS server, joined by an in-memory
//! message pump (no Raft sockets).

use fleetr_api::api::{Error, EventType};
use fleetr_api::cluster::{Body, Member};
use fleetr_api::http::{At, Client, ClientError, Server};
use fleetr_api::types::{Container, Kind, Node, ObjectMeta, Pod, PodSpec};
use fleetr_pki::{client_config, server_config, Ca};
use fleetr_raft::Config;
use fleetr_store::replica::{MemWal, Replica};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

const HOUR: Duration = Duration::from_secs(3600);
const IDS: [u64; 3] = [1, 2, 3];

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

struct Cluster {
    ca: Ca,
    addrs: BTreeMap<u64, std::net::SocketAddr>,
    /// Envelopes carrying a forwarded write, as seen by the pump.
    forwards: Arc<AtomicUsize>,
}

async fn start() -> Cluster {
    let now = SystemTime::now();
    let ca = Ca::generate("fleetr-ca", now, HOUR).unwrap();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel();
    let mut servers = BTreeMap::new();
    let mut addrs = BTreeMap::new();
    for id in IDS {
        let cfg = Config {
            id,
            voters: IDS.to_vec(),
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
    // The network: deliver every envelope to its target member.
    let forwards = Arc::new(AtomicUsize::new(0));
    let (fw, targets) = (forwards.clone(), servers.clone());
    tokio::spawn(async move {
        while let Some(env) = out_rx.recv().await {
            if matches!(env.body, Body::Forward { .. }) {
                fw.fetch_add(1, Ordering::SeqCst);
            }
            if let Some(s) = targets.get(&env.to) {
                s.deliver(env).unwrap();
            }
        }
    });
    // The clock.
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_millis(5)).await;
            for s in servers.values() {
                s.tick().unwrap();
            }
        }
    });
    Cluster {
        ca,
        addrs,
        forwards,
    }
}

impl Cluster {
    /// A client with a certificate for `who`, talking to member `id`.
    fn client(&self, who: &str, id: u64) -> Client {
        let leaf = self.ca.issue(who, SystemTime::now(), HOUR).unwrap();
        let cfg = client_config(self.ca.cert(), &leaf).unwrap();
        Client::new(self.addrs[&id], &format!("api-{id}"), Arc::new(cfg)).unwrap()
    }
}

#[tokio::test]
async fn https_write_on_follower_is_visible_on_leader() {
    let c = start().await;
    // Watch on the third member before anything is written.
    let mut stream = c
        .client("admin", 3)
        .watch(Some(Kind::Pod), 0)
        .await
        .unwrap();

    // One write through each member: at least two of them are followers, whichever
    // member won the election.
    for (i, id) in IDS.into_iter().enumerate() {
        let name = format!("web-{i}");
        let created = c
            .client("admin", id)
            .create(&pod(&name, "img"), Some("deploy"))
            .await
            .unwrap();
        assert!(created.metadata.resource_version > 0);
    }
    assert!(
        c.forwards.load(Ordering::SeqCst) >= 2,
        "writes on followers must travel through Raft to the leader"
    );

    // Every member, leader included, serves every pod at the version the writer was told.
    for id in IDS {
        let reader = c.client("node-7", id);
        let (pods, _) = reader.list::<Pod>(At::Latest).await.unwrap();
        let names: Vec<_> = pods.iter().map(|p| p.metadata.name.as_str()).collect();
        assert_eq!(names, ["web-0", "web-1", "web-2"], "member {id}");
        let got: Pod = reader.get("web-1", At::Latest).await.unwrap();
        assert_eq!(got.spec.containers[0].image, "img");
    }

    // The watch on member 3 sees all three writes, attributed to the client certificate.
    for i in 0..3 {
        let ev = tokio::time::timeout(Duration::from_secs(10), stream.next())
            .await
            .expect("watch event in time")
            .expect("stream open")
            .unwrap();
        assert_eq!(ev.name, format!("web-{i}"));
        assert_eq!(ev.event_type, EventType::Put);
        assert_eq!(ev.audit.actor, "admin");
        assert_eq!(ev.audit.reason.as_deref(), Some("deploy"));
    }
}

#[tokio::test]
async fn replicated_cas_and_delete_semantics_match_the_single_node_api() {
    let c = start().await;
    let a = c.client("admin", 1);
    let b = c.client("node-7", 2);

    let v1 = a.create(&pod("p", "v1"), None).await.unwrap();
    assert_eq!(
        b.create(&pod("p", "other"), None).await.unwrap_err(),
        ClientError::Api(Error::AlreadyExists)
    );

    // An update at a stale version conflicts and reports the real version.
    let mut stale = v1.clone();
    stale.spec.containers[0].image = "v2".into();
    let v2 = b.update(&stale, Some("bump")).await.unwrap();
    assert!(v2.metadata.resource_version > v1.metadata.resource_version);
    // createRevision names the incarnation: set at create, kept across the update,
    // and the same on a read from another member.
    assert_eq!(v1.metadata.create_revision, v1.metadata.resource_version);
    assert_eq!(v2.metadata.create_revision, v1.metadata.create_revision);
    assert_eq!(
        a.get::<Pod>("p", At::Latest)
            .await
            .unwrap()
            .metadata
            .create_revision,
        v1.metadata.create_revision
    );
    assert_eq!(
        a.update(&stale, None).await.unwrap_err(),
        ClientError::Api(Error::Conflict {
            actual: v2.metadata.resource_version
        })
    );
    // Version 0 never updates; a missing object is NotFound.
    let mut zero = v2.clone();
    zero.metadata.resource_version = 0;
    assert_eq!(
        a.update(&zero, None).await.unwrap_err(),
        ClientError::Api(Error::Conflict {
            actual: v2.metadata.resource_version
        })
    );
    let mut ghost = pod("ghost", "x");
    ghost.metadata.resource_version = 3;
    assert_eq!(
        a.update(&ghost, None).await.unwrap_err(),
        ClientError::Api(Error::NotFound)
    );

    // Update at version 0 of a missing object: NotFound, and nothing is created.
    let mut z = pod("zero", "x");
    z.metadata.resource_version = 0;
    assert_eq!(
        a.update(&z, None).await.unwrap_err(),
        ClientError::Api(Error::NotFound)
    );
    assert_eq!(
        a.get::<Pod>("zero", At::Latest).await.unwrap_err(),
        ClientError::Api(Error::NotFound)
    );
    // Delete with precondition 0 of a missing object: NotFound, no revision written.
    let (_, before) = a.list::<Pod>(At::Latest).await.unwrap();
    assert_eq!(
        a.delete::<Pod>("none", Some(0), None).await.unwrap_err(),
        ClientError::Api(Error::NotFound)
    );
    let (_, after) = a.list::<Pod>(At::Latest).await.unwrap();
    assert_eq!(before, after);
    // Create ignores a client-sent resourceVersion.
    let mut rv = pod("rv", "x");
    rv.metadata.resource_version = 7;
    a.create(&rv, None).await.unwrap();

    // Delete with precondition 0 of an existing object: Conflict, and the object stays.
    assert_eq!(
        b.delete::<Pod>("p", Some(0), None).await.unwrap_err(),
        ClientError::Api(Error::Conflict {
            actual: v2.metadata.resource_version
        })
    );
    assert_eq!(
        a.get::<Pod>("p", At::Latest)
            .await
            .unwrap()
            .metadata
            .resource_version,
        v2.metadata.resource_version
    );
    // Delete with a non-zero precondition of a missing object: NotFound.
    assert_eq!(
        a.delete::<Pod>("none", Some(5), None).await.unwrap_err(),
        ClientError::Api(Error::NotFound)
    );

    // Delete honours its precondition, then removes the object everywhere.
    assert_eq!(
        b.delete::<Pod>("p", Some(v1.metadata.resource_version), None)
            .await
            .unwrap_err(),
        ClientError::Api(Error::Conflict {
            actual: v2.metadata.resource_version
        })
    );
    let rev = b.delete::<Pod>("p", None, Some("cleanup")).await.unwrap();
    assert!(rev > v2.metadata.resource_version);
    for id in IDS {
        assert_eq!(
            c.client("admin", id)
                .get::<Pod>("p", At::Latest)
                .await
                .unwrap_err(),
            ClientError::Api(Error::NotFound)
        );
    }
    assert_eq!(
        a.delete::<Pod>("p", None, None).await.unwrap_err(),
        ClientError::Api(Error::NotFound)
    );

    // Audit on any member names who did what.
    let audit = c
        .client("admin", 3)
        .audit(&fleetr_api::http::AuditFilter {
            prefix: "Pod/p".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let who: Vec<_> = audit.iter().map(|e| (e.actor.as_str(), e.delete)).collect();
    assert_eq!(who, [("admin", false), ("node-7", false), ("node-7", true)]);
}

/// Field ownership over HTTP (fleetr-api#43): forged status does not stick on create or
/// spec update, the status route keeps the spec, and `nodeName` is immutable.
async fn field_ownership_scenario(alice: &Client, agent: &Client) {
    use fleetr_api::types::{Lease, LeaseSpec, PodPhase, Reason};
    let mut forged = pod("p", "a");
    // Bound to the agent's Node: only then may the agent write its status.
    forged.spec.node_name = Some("agent".into());
    forged.status.ready = true;
    let v1 = alice.create(&forged, None).await.unwrap();
    assert!(!v1.status.ready, "status forged on create is discarded");
    assert!(
        !agent
            .get::<Pod>("p", At::Latest)
            .await
            .unwrap()
            .status
            .ready
    );

    // The agent writes status; the spec it sends along is ignored.
    let mut st = v1.clone();
    st.status.ready = true;
    st.status.phase = PodPhase::Running;
    st.spec.containers[0].image = "evil".into();
    let v2 = agent.update_status(&st, Some("probe")).await.unwrap();
    assert!(v2.status.ready);
    assert_eq!(v2.spec.containers[0].image, "a");
    assert_eq!(agent.get::<Pod>("p", At::Latest).await.unwrap(), v2);

    // A user spec write that claims not-ready (or ready) cannot move the stored status.
    let mut spec = v2.clone();
    spec.status = Default::default();
    spec.spec.containers[0].image = "b".into();
    let v3 = alice.update(&spec, None).await.unwrap();
    assert_eq!(v3.spec.containers[0].image, "b");
    assert!(v3.status.ready && v3.status.phase == PodPhase::Running);
    assert_eq!(alice.get::<Pod>("p", At::Latest).await.unwrap(), v3);

    // nodeName changes only through bind.
    let mut bind = v3.clone();
    bind.spec.node_name = Some("n1".into());
    match alice.update(&bind, None).await.unwrap_err() {
        ClientError::Api(Error::Invalid(v)) => {
            assert!(v
                .iter()
                .any(|e| e.path == "spec.nodeName" && e.reason == Reason::Immutable))
        }
        e => panic!("unexpected {e:?}"),
    }
    // A stale status write loses the compare-and-swap.
    assert_eq!(
        agent.update_status(&v2, None).await.unwrap_err(),
        ClientError::Api(Error::Conflict {
            actual: v3.metadata.resource_version
        })
    );
    // Spec-only kinds have no status route.
    let lease = Lease {
        metadata: ObjectMeta {
            name: "l".into(),
            ..Default::default()
        },
        spec: LeaseSpec { renew_time_ms: 1 },
    };
    let lease = alice.create(&lease, None).await.unwrap();
    assert!(matches!(
        alice.update_status(&lease, None).await.unwrap_err(),
        ClientError::Api(Error::Rejected(_))
    ));
}

#[tokio::test]
async fn field_ownership_holds_when_writes_forward_through_raft() {
    let c = start().await;
    // Both clients talk to followers or leader alike; the merge reads a linearizable point.
    field_ownership_scenario(&c.client("admin", 1), &c.client("agent", 2)).await;
}

/// `status.podCidr` is server-owned: only Admin/Node-role status writes set it.
/// The agent's own status writes land `ready`/`logAddress` but cannot set, change
/// or clear the slice, and neither create nor a spec update can forge it. Fails
/// if a status write replaces the whole status unchecked.
async fn pod_cidr_ownership_scenario(admin: &Client, agent: &Client, controller: &Client) {
    let node = |name: &str| Node {
        metadata: ObjectMeta {
            name: name.into(),
            ..Default::default()
        },
        ..Default::default()
    };
    // Create discards a forged slice (and the rest of the status).
    let mut forged = node("agent-a");
    forged.status.ready = true;
    forged.status.pod_cidr = Some("10.42.9.0/24".into());
    let v1 = agent.create(&forged, Some("register")).await.unwrap();
    assert!(!v1.status.ready);
    assert_eq!(v1.status.pod_cidr, None);

    // The agent reports ready/logAddress; its forged slice is ignored.
    let mut st = v1.clone();
    st.status.ready = true;
    st.status.log_address = Some("127.0.0.1:7443".into());
    st.status.pod_cidr = Some("10.42.9.0/24".into());
    let v2 = agent.update_status(&st, Some("ready")).await.unwrap();
    assert!(v2.status.ready);
    assert_eq!(v2.status.log_address.as_deref(), Some("127.0.0.1:7443"));
    assert_eq!(v2.status.pod_cidr, None, "agent cannot set its own slice");

    // The controller (Node role) allocates the slice.
    let mut alloc = v2.clone();
    alloc.status.pod_cidr = Some("10.42.1.0/24".into());
    let v3 = controller
        .update_status(&alloc, Some("allocate"))
        .await
        .unwrap();
    assert_eq!(v3.status.pod_cidr.as_deref(), Some("10.42.1.0/24"));
    assert!(v3.status.ready);

    // The agent can neither change nor clear it; the rest of its write lands.
    let mut change = v3.clone();
    change.status.log_address = Some("127.0.0.1:7444".into());
    change.status.pod_cidr = Some("10.42.9.0/24".into());
    let v4 = agent.update_status(&change, Some("ready")).await.unwrap();
    assert_eq!(v4.status.log_address.as_deref(), Some("127.0.0.1:7444"));
    assert_eq!(v4.status.pod_cidr.as_deref(), Some("10.42.1.0/24"));
    let mut clear = v4.clone();
    clear.status.pod_cidr = None;
    let v5 = agent.update_status(&clear, Some("ready")).await.unwrap();
    assert_eq!(v5.status.pod_cidr.as_deref(), Some("10.42.1.0/24"));

    // A spec update cannot forge it either. The agent may not change its
    // own Node's `unschedulable` (fleetr-api#133, fleetr-api#135), so its drain
    // attempt is denied; the controller's spec change lands and still
    // cannot forge the slice.
    let mut spec = v5.clone();
    spec.spec.unschedulable = true;
    spec.status.pod_cidr = Some("10.42.9.0/24".into());
    assert!(
        matches!(
            agent.update(&spec, Some("drain")).await,
            Err(ClientError::Forbidden(_))
        ),
        "agent spec change must be denied"
    );
    let v6 = controller.update(&spec, Some("drain")).await.unwrap();
    assert!(v6.spec.unschedulable);
    assert_eq!(v6.status.pod_cidr.as_deref(), Some("10.42.1.0/24"));

    // Admin may reassign it.
    let mut reassign = v6.clone();
    reassign.status.pod_cidr = Some("10.42.2.0/24".into());
    let v7 = admin
        .update_status(&reassign, Some("allocate"))
        .await
        .unwrap();
    assert_eq!(v7.status.pod_cidr.as_deref(), Some("10.42.2.0/24"));
    assert_eq!(admin.get::<Node>("agent-a", At::Latest).await.unwrap(), v7);
}

#[tokio::test]
async fn pod_cidr_is_server_owned_when_writes_forward_through_raft() {
    let c = start().await;
    pod_cidr_ownership_scenario(
        &c.client("admin", 1),
        &c.client("agent-a", 2),
        &c.client("node-1", 3),
    )
    .await;
}

#[tokio::test]
async fn replicated_bind_is_atomic_and_conflicts_like_the_single_node_api() {
    let c = start().await;
    let admin = c.client("admin", 1);
    // The scheduler binds through a follower, wherever the leader is.
    let sched = c.client("node-7", 2);
    let n = admin
        .create(
            &Node {
                metadata: ObjectMeta {
                    name: "n1".into(),
                    ..Default::default()
                },
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    let p1 = admin.create(&pod("p1", "img"), None).await.unwrap();
    let p2 = admin.create(&pod("p2", "img"), None).await.unwrap();
    let (n_rv, p1_rv, p2_rv) = (
        n.metadata.resource_version,
        p1.metadata.resource_version,
        p2.metadata.resource_version,
    );
    let mut stream = c.client("admin", 3).watch(None, p2_rv).await.unwrap();

    let bound = sched
        .bind("p1", p1_rv, "n1", n_rv, Some("schedule"))
        .await
        .unwrap();
    assert_eq!(bound.spec.node_name.as_deref(), Some("n1"));
    // Pod and Node moved in one revision, visible on every member.
    for id in IDS {
        let r = c.client("admin", id);
        let got: Pod = r.get("p1", At::Latest).await.unwrap();
        assert_eq!(got, bound, "member {id}");
        let node: Node = r.get("n1", At::Latest).await.unwrap();
        assert_eq!(
            node.metadata.resource_version,
            bound.metadata.resource_version
        );
    }
    // The watch shows both objects at the bind revision, attributed to the scheduler.
    let mut seen = Vec::new();
    for _ in 0..2 {
        let ev = tokio::time::timeout(Duration::from_secs(10), stream.next())
            .await
            .expect("watch event in time")
            .expect("stream open")
            .unwrap();
        assert_eq!(ev.rev, bound.metadata.resource_version);
        assert_eq!(ev.audit.actor, "node-7");
        assert_eq!(ev.audit.reason.as_deref(), Some("schedule"));
        seen.push(ev.name);
    }
    seen.sort();
    assert_eq!(seen, ["n1", "p1"]);

    // Same snapshot, other Pod: Conflict on the Node, nothing written.
    let rev = c
        .client("admin", 3)
        .get::<Pod>("p2", At::Latest)
        .await
        .unwrap();
    assert_eq!(
        sched.bind("p2", p2_rv, "n1", n_rv, None).await.unwrap_err(),
        ClientError::Api(Error::Conflict {
            actual: bound.metadata.resource_version
        })
    );
    assert_eq!(rev.spec.node_name, None);
    // Bound already: a Conflict on the Pod. A deleted Node: NotFound.
    assert_eq!(
        sched
            .bind("p1", bound.metadata.resource_version, "n1", n_rv, None)
            .await
            .unwrap_err(),
        ClientError::Api(Error::Conflict {
            actual: bound.metadata.resource_version
        })
    );
    assert_eq!(
        sched.bind("p2", p2_rv, "ghost", 1, None).await.unwrap_err(),
        ClientError::Api(Error::NotFound)
    );
}
