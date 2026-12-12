//! Three replicated members, each behind a real HTTPS server, joined by an in-memory
//! message pump (no Raft sockets).

use fleetr_api::api::{Error, EventType};
use fleetr_api::cluster::{Body, Member};
use fleetr_api::http::{At, Client, ClientError, Server};
use fleetr_api::types::{Container, Kind, ObjectMeta, Pod, PodSpec};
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
        .client("watcher", 3)
        .watch(Some(Kind::Pod), 0)
        .await
        .unwrap();

    // One write through each member: at least two of them are followers, whichever
    // member won the election.
    for (i, id) in IDS.into_iter().enumerate() {
        let name = format!("web-{i}");
        let created = c
            .client("alice", id)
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
        let reader = c.client("bob", id);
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
        assert_eq!(ev.audit.actor, "alice");
        assert_eq!(ev.audit.reason.as_deref(), Some("deploy"));
    }
}

#[tokio::test]
async fn replicated_cas_and_delete_semantics_match_the_single_node_api() {
    let c = start().await;
    let a = c.client("alice", 1);
    let b = c.client("bob", 2);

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
            c.client("carol", id)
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
        .client("carol", 3)
        .audit(&fleetr_api::http::AuditFilter {
            prefix: "Pod/p".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let who: Vec<_> = audit.iter().map(|e| (e.actor.as_str(), e.delete)).collect();
    assert_eq!(who, [("alice", false), ("bob", false), ("bob", true)]);
}
