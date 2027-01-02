//! The Api over HTTPS with mutual TLS, on real sockets.

use fleetr_api::api::{Api, Error, Event, EventType};
use fleetr_api::http::{
    At, AuditFilter, Client, ClientError, LogQuery, Plan, PlanRequest, PlannedBind, PlannedPod,
    Planner, ServeLimits, Server, Snapshot, WatchStream,
};
use fleetr_api::pod_csr::PodCsrIssuer;
use fleetr_api::types::{
    Container, Deployment, DeploymentSpec, Kind, Lease, LeaseSpec, Node, ObjectMeta, Pod, PodSpec,
    PodTemplate, Resources,
};
use fleetr_pki::{client_config, server_config, Ca, Leaf, PodIdentity, Trust};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::net::TcpListener;

const HOUR: Duration = Duration::from_secs(3600);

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

fn node(name: &str) -> Node {
    Node {
        metadata: ObjectMeta {
            name: name.into(),
            ..Default::default()
        },
        ..Default::default()
    }
}

fn deployment(name: &str, replicas: i64) -> Deployment {
    let labels = std::collections::BTreeMap::from([("app".to_string(), name.to_string())]);
    Deployment {
        metadata: ObjectMeta {
            name: name.into(),
            ..Default::default()
        },
        spec: DeploymentSpec {
            replicas,
            scale_to_zero: None,
            rollout: None,
            selector: labels.clone(),
            template: PodTemplate {
                labels,
                spec: PodSpec {
                    containers: vec![Container {
                        name: "main".into(),
                        image: "img".into(),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
            },
        },
        ..Default::default()
    }
}

struct Cluster {
    ca: Ca,
    addr: SocketAddr,
    server: Arc<Server>,
}

// Handshakes check expiry against the real clock, so certs are issued at the real now.
async fn start() -> Cluster {
    start_with(ServeLimits::default()).await
}

async fn start_with(limits: ServeLimits) -> Cluster {
    let now = SystemTime::now();
    let ca = Ca::generate("fleetr-ca", now, HOUR).unwrap();
    let leaf = ca.issue("api-1", now, HOUR).unwrap();
    let tls = Arc::new(server_config(ca.cert(), &leaf).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Server::new(Api::new());
    tokio::spawn(server.clone().serve_with(listener, tls, limits));
    Cluster { ca, addr, server }
}

impl Cluster {
    fn leaf(&self, who: &str) -> Leaf {
        self.ca.issue(who, SystemTime::now(), HOUR).unwrap()
    }

    fn client(&self, who: &str) -> Client {
        let cfg = client_config(self.ca.cert(), &self.leaf(who)).unwrap();
        Client::new(self.addr, "api-1", Arc::new(cfg)).unwrap()
    }
}

#[tokio::test]
async fn crud_with_cert_subject_as_audit_actor() {
    let c = start().await;
    let alice = c.client("admin");
    let bob = c.client("node-7");

    let v1 = alice
        .create(&pod("web", "a"), Some("deploy"))
        .await
        .unwrap();
    assert_eq!(v1.metadata.resource_version, 1);
    assert_eq!(
        bob.create(&pod("web", "b"), None).await,
        Err(ClientError::Api(Error::AlreadyExists))
    );
    let got: Pod = bob.get("web", At::Latest).await.unwrap();
    assert_eq!(got, v1);

    let mut v2 = v1.clone();
    v2.spec.containers[0].image = "b".into();
    let v2 = bob.update(&v2, Some("bump")).await.unwrap();
    assert_eq!(v2.metadata.resource_version, 2);
    // A client still holding v1 loses the compare-and-swap.
    assert_eq!(
        alice.update(&v1, None).await,
        Err(ClientError::Api(Error::Conflict { actual: 2 }))
    );

    // Time travel by revision.
    let old: Pod = alice.get("web", At::Revision(1)).await.unwrap();
    assert_eq!(old.spec.containers[0].image, "a");

    alice.create(&node("n1"), None).await.unwrap();
    let (pods, rev) = alice.list::<Pod>(At::Latest).await.unwrap();
    assert_eq!((pods.len(), rev), (1, 3));

    assert_eq!(
        alice.delete::<Pod>("web", Some(1), None).await,
        Err(ClientError::Api(Error::Conflict { actual: 2 }))
    );
    assert_eq!(
        alice.delete::<Pod>("web", Some(2), Some("gone")).await,
        Ok(4)
    );
    assert_eq!(
        alice.get::<Pod>("web", At::Latest).await,
        Err(ClientError::Api(Error::NotFound))
    );

    // Invalid objects come back as validation errors, not transport failures.
    assert!(matches!(
        alice.create(&pod("Bad_Name", "a"), None).await,
        Err(ClientError::Api(Error::Invalid(_)))
    ));

    let audit = alice
        .audit(&AuditFilter {
            prefix: "Pod/".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let who: Vec<_> = audit
        .iter()
        .map(|a| (a.revision, a.actor.as_str(), a.reason.as_deref(), a.delete))
        .collect();
    assert_eq!(
        who,
        vec![
            (1, "admin", Some("deploy"), false),
            (2, "node-7", Some("bump"), false),
            (4, "admin", Some("gone"), true),
        ]
    );
    let by_bob = alice
        .audit(&AuditFilter {
            actor: Some("node-7".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(by_bob.len(), 1);
}

#[tokio::test]
async fn get_at_time() {
    let c = start().await;
    let alice = c.client("admin");
    let before = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
        - 1;
    alice.create(&pod("web", "a"), None).await.unwrap();
    // Before the first write the object did not exist.
    assert_eq!(
        alice.get::<Pod>("web", At::TimeMs(before)).await,
        Err(ClientError::Api(Error::NotFound))
    );
    let later = before + 3_600_000;
    let got: Pod = alice.get("web", At::TimeMs(later)).await.unwrap();
    assert_eq!(got.metadata.resource_version, 1);
}

#[tokio::test]
async fn missing_or_foreign_client_cert_is_rejected() {
    let c = start().await;

    // Certificate from another CA (the client still trusts the real server).
    let now = SystemTime::now();
    let other = Ca::generate("fleetr-ca", now, HOUR).unwrap();
    let foreign = other.issue("mallory", now, HOUR).unwrap();
    let cfg = client_config(c.ca.cert(), &foreign).unwrap();
    let mallory = Client::new(c.addr, "api-1", Arc::new(cfg)).unwrap();
    assert!(matches!(
        mallory.create(&pod("web", "a"), None).await,
        Err(ClientError::Transport(_))
    ));

    // No client certificate at all.
    let mut roots = rustls::RootCertStore::empty();
    roots.add(c.ca.cert().clone()).unwrap();
    let anon = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let anon = Client::new(c.addr, "api-1", Arc::new(anon)).unwrap();
    assert!(matches!(
        anon.get::<Pod>("web", At::Latest).await,
        Err(ClientError::Transport(_))
    ));

    // Neither wrote anything.
    let (pods, _) = c.client("admin").list::<Pod>(At::Latest).await.unwrap();
    assert!(pods.is_empty());
}

async fn next(w: &mut WatchStream) -> Event {
    tokio::time::timeout(Duration::from_secs(5), w.next())
        .await
        .expect("event within 5s")
        .expect("stream open")
        .expect("no error")
}

#[tokio::test]
async fn watch_streams_and_reconnects_from_a_revision() {
    let c = start().await;
    let alice = c.client("admin");

    alice.create(&pod("a", "x"), None).await.unwrap();
    let mut w = alice.watch(Some(Kind::Pod), 0).await.unwrap();
    // History before the watch started is replayed.
    let e = next(&mut w).await;
    assert_eq!((e.rev, e.name.as_str()), (1, "a"));
    assert_eq!(e.audit.actor, "admin");

    // Live writes are pushed; other kinds are filtered out.
    alice.create(&node("n1"), None).await.unwrap();
    alice.create(&pod("b", "x"), None).await.unwrap();
    let e = next(&mut w).await;
    assert_eq!((e.rev, e.name.as_str()), (3, "b"));
    assert_eq!(w.last, 3);

    // Disconnect, write while away, reconnect from the last seen revision: nothing lost,
    // nothing repeated.
    let last = w.last;
    drop(w);
    alice.delete::<Pod>("a", None, None).await.unwrap();
    alice.create(&pod("c", "x"), None).await.unwrap();
    let mut w = alice.watch(Some(Kind::Pod), last).await.unwrap();
    let e = next(&mut w).await;
    assert_eq!((e.rev, e.event_type), (4, EventType::Delete));
    let e = next(&mut w).await;
    assert_eq!((e.rev, e.name.as_str()), (5, "c"));

    // After compaction an old start revision is refused: the client must re-list.
    c.server.with_api(|a| a.compact(5)).unwrap();
    assert!(matches!(
        alice.watch(None, 2).await,
        Err(ClientError::Api(Error::TooOld { compacted: 5 }))
    ));
}

#[tokio::test]
async fn reads_and_watch_across_compaction() {
    let c = start().await;
    let alice = c.client("admin");

    let v1 = alice.create(&pod("web", "a"), None).await.unwrap();
    // `from` is the last revision seen, so the stream starts after rev 1.
    let mut w = alice.watch(None, 1).await.unwrap();

    let mut v2 = v1.clone();
    v2.spec.containers[0].image = "b".into();
    alice.update(&v2, None).await.unwrap();
    let e = next(&mut w).await;
    assert_eq!(
        (e.rev, e.event_type, e.name.as_str()),
        (2, EventType::Put, "web")
    );

    // Compacted and future revisions round-trip through the HTTP status mapping.
    c.server.with_api(|a| a.compact(2)).unwrap();
    assert!(matches!(
        alice.get::<Pod>("web", At::Revision(1)).await,
        Err(ClientError::Api(Error::TooOld { .. }))
    ));
    assert!(matches!(
        alice.get::<Pod>("web", At::Revision(99)).await,
        Err(ClientError::Api(Error::FutureRevision { .. }))
    ));

    // The watch opened before compaction survives it and sees the next write.
    alice.delete::<Pod>("web", None, None).await.unwrap();
    let e = next(&mut w).await;
    assert_eq!(
        (e.rev, e.event_type, e.name.as_str()),
        (3, EventType::Delete, "web")
    );
}

#[tokio::test]
async fn lease_routes_work_over_mtls() {
    let c = start().await;
    let agent = c.client("admin");
    let l = Lease {
        metadata: ObjectMeta {
            name: "n1".into(),
            ..Default::default()
        },
        spec: LeaseSpec { renew_time_ms: 5 },
    };
    let mut l = agent.create(&l, Some("register")).await.unwrap();
    l.spec.renew_time_ms = 6;
    agent.update(&l, Some("renew")).await.unwrap();
    let (items, _) = agent.list::<Lease>(At::Latest).await.unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].spec.renew_time_ms, 6);
    let audit = agent
        .audit(&AuditFilter {
            prefix: "Lease/".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(audit.len(), 2);
    assert!(audit.iter().all(|a| a.actor == "admin"));
    let mut w = agent.watch(Some(Kind::Lease), 0).await.unwrap();
    assert_eq!(next(&mut w).await.kind, Some(Kind::Lease));
}

const SHORT: Duration = Duration::from_millis(300);

/// Fails the test instead of hanging it when the client's own timeout regresses.
async fn within<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(5), f)
        .await
        .expect("client call outlived its own request timeout")
}

fn assert_timed_out(e: ClientError) {
    // Exact variant and duration: a timeout reported as `Transport` (the old
    // behavior) or carrying some other duration fails here.
    assert_eq!(e, ClientError::Timeout(SHORT));
}

#[tokio::test]
async fn silent_tcp_server_times_out_during_handshake() {
    let c = start().await;
    // Accepts the TCP connection and never speaks TLS.
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = silent.local_addr().unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((s, _)) = silent.accept().await {
            held.push(s);
        }
    });
    let cfg = client_config(c.ca.cert(), &c.leaf("admin")).unwrap();
    let client = Client::new(addr, "api-1", Arc::new(cfg))
        .unwrap()
        .with_timeout(SHORT);
    let started = std::time::Instant::now();
    let err = within(client.get::<Pod>("web", At::Latest))
        .await
        .unwrap_err();
    assert_timed_out(err);
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[tokio::test]
async fn server_that_never_answers_after_tls_times_out() {
    let c = start().await;
    let leaf = c.ca.issue("api-1", SystemTime::now(), HOUR).unwrap();
    let tls = tokio_rustls::TlsAcceptor::from(Arc::new(server_config(c.ca.cert(), &leaf).unwrap()));
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = silent.local_addr().unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((s, _)) = silent.accept().await {
            // Complete the handshake, then read nothing and answer nothing.
            if let Ok(t) = tls.accept(s).await {
                held.push(t);
            }
        }
    });
    let cfg = client_config(c.ca.cert(), &c.leaf("admin")).unwrap();
    let client = Client::new(addr, "api-1", Arc::new(cfg))
        .unwrap()
        .with_timeout(SHORT);
    assert_timed_out(within(client.list::<Pod>(At::Latest)).await.unwrap_err());
    assert_timed_out(within(client.watch(None, 0)).await.err().unwrap());
}

#[tokio::test]
async fn request_timeout_does_not_kill_an_idle_watch() {
    let c = start().await;
    let agent = Client::new(
        c.addr,
        "api-1",
        Arc::new(client_config(c.ca.cert(), &c.leaf("admin")).unwrap()),
    )
    .unwrap()
    .with_timeout(SHORT);
    let mut w = agent.watch(Some(Kind::Pod), 0).await.unwrap();
    // Stay idle for twice the request timeout, then write: the stream must still deliver.
    tokio::time::sleep(SHORT * 2).await;
    agent.create(&pod("web", "img"), Some("t")).await.unwrap();
    assert_eq!(next(&mut w).await.kind, Some(Kind::Pod));
}

#[tokio::test]
async fn stalled_response_body_times_out() {
    use tokio::io::AsyncWriteExt;
    let c = start().await;
    let leaf = c.ca.issue("api-1", SystemTime::now(), HOUR).unwrap();
    let tls = tokio_rustls::TlsAcceptor::from(Arc::new(server_config(c.ca.cert(), &leaf).unwrap()));
    let stalled = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = stalled.local_addr().unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((s, _)) = stalled.accept().await {
            if let Ok(mut t) = tls.accept(s).await {
                // A success head promising 100 body bytes, one byte sent, then silence.
                let _ = t
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\n{")
                    .await;
                let _ = t.flush().await;
                held.push(t);
            }
        }
    });
    let cfg = client_config(c.ca.cert(), &c.leaf("admin")).unwrap();
    let client = Client::new(addr, "api-1", Arc::new(cfg))
        .unwrap()
        .with_timeout(SHORT);
    assert_timed_out(within(client.list::<Pod>(At::Latest)).await.unwrap_err());
}

#[tokio::test]
async fn healthz_reports_liveness_and_revision() {
    let c = start().await;
    let alice = c.client("admin");
    let h0 = alice.health().await.unwrap();
    assert_eq!((h0.status.as_str(), h0.revision), ("ok", 0));
    alice.create(&node("n1"), None).await.unwrap();
    let h1 = alice.health().await.unwrap();
    assert_eq!(h1.revision, 1);
    alice.create(&node("n2"), None).await.unwrap();
    assert_eq!(alice.health().await.unwrap().revision, 2);
    // Health is a read: it consumes no revision and writes no audit row.
    let audit = alice.audit(&AuditFilter::default()).await.unwrap();
    assert_eq!(audit.len(), 2);
}

#[tokio::test]
async fn healthz_requires_a_client_certificate() {
    let c = start().await;
    let other = Ca::generate("other-ca", SystemTime::now(), HOUR).unwrap();
    let leaf = other.issue("mallory", SystemTime::now(), HOUR).unwrap();
    let cfg = client_config(c.ca.cert(), &leaf).unwrap();
    let bad = Client::new(c.addr, "api-1", Arc::new(cfg)).unwrap();
    assert!(bad.health().await.is_err());
}

/// Echoes what it was given, so tests can see exactly which snapshot and proposal arrived.
#[derive(Default)]
struct Stub {
    calls: AtomicUsize,
}

impl Planner for Stub {
    fn plan(&self, snapshot: &Snapshot, proposed: &PlanRequest) -> Plan {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let first_node = snapshot.nodes.first().map(|n| n.metadata.name.clone());
        Plan {
            created: (proposed.pods.iter())
                .map(|p| PlannedPod {
                    pod: p.metadata.name.clone(),
                    node: first_node.clone(),
                })
                .collect(),
            // Echo each snapshot Deployment as (name, replicas) so tests can see them.
            bound: (snapshot.deployments.iter())
                .map(|d| PlannedBind {
                    pod: d.metadata.name.clone(),
                    node: d.spec.replicas.to_string(),
                })
                .collect(),
            deleted: (snapshot.pods.iter())
                .map(|p| p.metadata.name.clone())
                .collect(),
            nodes_not_ready: (snapshot.nodes.iter())
                .map(|n| n.metadata.name.clone())
                .collect(),
            converged: true,
            ..Plan::default()
        }
    }
}

#[tokio::test]
async fn plan_returns_the_plan_and_snapshot_revision_without_writing() {
    let c = start().await;
    let stub = Arc::new(Stub::default());
    c.server.set_planner(stub.clone());
    let alice = c.client("admin");
    alice.create(&node("n1"), None).await.unwrap();
    alice.create(&pod("p1", "img"), None).await.unwrap();
    alice.create(&deployment("web", 3), None).await.unwrap();
    let before = alice.health().await.unwrap().revision;
    let objects_before = alice.list::<Pod>(At::Latest).await.unwrap();
    let audit_before = alice.audit(&AuditFilter::default()).await.unwrap();

    let req = PlanRequest {
        pods: vec![pod("p2", "img")],
        ..PlanRequest::default()
    };
    let got = alice.plan(&req).await.unwrap();

    assert_eq!(got.revision, before);
    assert_eq!(got.plan.deleted, ["p1"]);
    assert_eq!(got.plan.nodes_not_ready, ["n1"]);
    assert_eq!(
        got.plan.created,
        [PlannedPod {
            pod: "p2".into(),
            node: Some("n1".into())
        }]
    );
    // The snapshot carries Deployments (the real planner is driven by them).
    assert_eq!(
        got.plan.bound,
        [PlannedBind {
            pod: "web".into(),
            node: "3".into()
        }]
    );
    assert!(got.plan.converged);
    assert_eq!(stub.calls.load(Ordering::SeqCst), 1);
    // Read-only: no revision consumed, no object changed, no audit row, proposal not stored.
    assert_eq!(alice.health().await.unwrap().revision, before);
    assert_eq!(alice.list::<Pod>(At::Latest).await.unwrap(), objects_before);
    assert_eq!(
        alice.audit(&AuditFilter::default()).await.unwrap(),
        audit_before
    );
    assert!(matches!(
        alice.get::<Pod>("p2", At::Latest).await,
        Err(ClientError::Api(Error::NotFound))
    ));
}

#[tokio::test]
async fn plan_rejects_an_invalid_proposed_object_of_every_kind() {
    let c = start().await;
    let stub = Arc::new(Stub::default());
    c.server.set_planner(stub.clone());
    let alice = c.client("admin");
    let bad_requests = [
        PlanRequest {
            pods: vec![pod("", "img")],
            ..PlanRequest::default()
        },
        PlanRequest {
            deployments: vec![deployment("", 1)],
            ..PlanRequest::default()
        },
        PlanRequest {
            nodes: vec![node("")],
            ..PlanRequest::default()
        },
    ];
    for req in &bad_requests {
        assert!(matches!(
            alice.plan(req).await,
            Err(ClientError::Api(Error::Invalid(_)))
        ));
    }
    assert_eq!(stub.calls.load(Ordering::SeqCst), 0);
    // A valid proposal of each kind does reach the planner.
    let ok = PlanRequest {
        deployments: vec![deployment("web", 1)],
        pods: vec![pod("p", "img")],
        nodes: vec![node("n")],
    };
    alice.plan(&ok).await.unwrap();
    assert_eq!(stub.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn plan_without_a_planner_is_unavailable() {
    let c = start().await;
    let alice = c.client("admin");
    assert!(matches!(
        alice.plan(&PlanRequest::default()).await,
        Err(ClientError::Unavailable(_))
    ));
    // Other routes are unaffected.
    assert_eq!(alice.health().await.unwrap().status, "ok");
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
async fn field_ownership_over_mtls() {
    let c = start().await;
    field_ownership_scenario(&c.client("admin"), &c.client("agent")).await;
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
    forbidden(agent.update(&spec, Some("drain")).await);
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
async fn pod_cidr_is_server_owned_over_mtls() {
    let c = start().await;
    pod_cidr_ownership_scenario(
        &c.client("admin"),
        &c.client("agent-a"),
        &c.client("node-1"),
    )
    .await;
}

// ---- authorization (fleetr-api#44) ----

fn forbidden<T: std::fmt::Debug>(r: Result<T, ClientError>) {
    assert!(matches!(r, Err(ClientError::Forbidden(_))), "{r:?}");
}

#[tokio::test]
async fn agent_may_renew_and_report_but_not_administer() {
    let c = start().await;
    let admin = c.client("admin");
    let agent = c.client("agent-a");
    let mut web = pod("web", "img");
    web.spec.node_name = Some("agent-a".into());
    admin.create(&web, None).await.unwrap();
    admin.create(&deployment("d", 1), None).await.unwrap();

    // What the agent needs: register and renew its own Node and Lease, read, report Pod status.
    let n = agent
        .create(&node("agent-a"), Some("register"))
        .await
        .unwrap();
    agent.update(&n, Some("lease")).await.unwrap();
    let l = Lease {
        metadata: ObjectMeta {
            name: "agent-a".into(),
            ..Default::default()
        },
        spec: LeaseSpec { renew_time_ms: 1 },
    };
    let mut l = agent.create(&l, None).await.unwrap();
    l.spec.renew_time_ms = 2;
    agent.update(&l, None).await.unwrap();
    let (pods, _) = agent.list::<Pod>(At::Latest).await.unwrap();
    let mut p = pods[0].clone();
    p.status.ready = true;
    assert!(
        agent
            .update_status(&p, Some("probe"))
            .await
            .unwrap()
            .status
            .ready
    );
    agent.get::<Node>("agent-a", At::Latest).await.unwrap();
    agent.get::<Deployment>("d", At::Latest).await.unwrap();
    agent.list::<Lease>(At::Latest).await.unwrap();
    let before = admin.audit(&AuditFilter::default()).await.unwrap().len();

    // What it must not do.
    forbidden(agent.create(&deployment("evil", 9), None).await);
    forbidden(agent.create(&pod("evil", "img"), None).await);
    let d: Deployment = agent.get("d", At::Latest).await.unwrap();
    forbidden(agent.update(&d, None).await);
    forbidden(agent.update_status(&d, None).await);
    forbidden(agent.update(&pods[0], None).await);
    forbidden(agent.delete::<Deployment>("d", None, None).await);
    forbidden(agent.delete::<Pod>("web", None, None).await);
    forbidden(agent.audit(&AuditFilter::default()).await);
    forbidden(agent.get::<Pod>("web", At::Revision(1)).await);
    forbidden(agent.get::<Pod>("web", At::TimeMs(u64::MAX / 2)).await);
    forbidden(agent.list::<Pod>(At::Revision(1)).await);
    forbidden(agent.watch(None, 0).await.map(|_| ()));
    forbidden(agent.plan(&PlanRequest::default()).await);
    // Another node's Node and Lease are not its own.
    forbidden(agent.create(&node("agent-b"), None).await);
    let other = Lease {
        metadata: ObjectMeta {
            name: "agent-b".into(),
            ..Default::default()
        },
        spec: LeaseSpec { renew_time_ms: 1 },
    };
    forbidden(agent.create(&other, None).await);
    let b = admin.create(&node("agent-b"), None).await.unwrap();
    forbidden(agent.update(&b, None).await);
    forbidden(agent.update_status(&b, None).await);

    // Denied requests wrote nothing and left no audit entry; admin is unaffected.
    assert_eq!(
        admin.audit(&AuditFilter::default()).await.unwrap().len(),
        before + 1, // the admin's own create of agent-b
    );
    admin.get::<Pod>("web", At::Revision(1)).await.unwrap();
    admin
        .delete::<Deployment>("d", None, Some("cleanup"))
        .await
        .unwrap();
}

/// An Agent writes Pod status only for Pods bound to its own Node
/// (fleetr-api#100): another Node's Pod, an unbound Pod and a missing Pod
/// are all Forbidden and stay unchanged. Fails on the old matrix, which
/// let an Agent write any Pod's status. Other roles are unaffected.
#[tokio::test]
async fn agent_pod_status_only_for_pods_bound_to_its_own_node() {
    let c = start().await;
    let admin = c.client("admin");
    let agent = c.client("agent-a");
    let bound = |name: &str, node_name: Option<&str>| {
        let mut p = pod(name, "img");
        p.spec.node_name = node_name.map(str::to_string);
        p
    };
    let mine = admin
        .create(&bound("mine", Some("agent-a")), None)
        .await
        .unwrap();
    let theirs = admin
        .create(&bound("theirs", Some("agent-b")), None)
        .await
        .unwrap();
    let unbound = admin.create(&bound("unbound", None), None).await.unwrap();

    let mut write = mine.clone();
    write.status.ready = true;
    assert!(
        agent
            .update_status(&write, Some("probe"))
            .await
            .unwrap()
            .status
            .ready
    );

    for stored in [&theirs, &unbound] {
        let mut write = stored.clone();
        write.status.ready = true;
        forbidden(agent.update_status(&write, Some("probe")).await);
        assert_eq!(
            admin
                .get::<Pod>(&stored.metadata.name, At::Latest)
                .await
                .unwrap(),
            *stored,
            "denied status write must leave the stored Pod unchanged"
        );
    }
    // The binding is read from the stored Pod, not the submitted body:
    // claiming the Pod is bound to agent-a does not help.
    let mut forged = theirs.clone();
    forged.spec.node_name = Some("agent-a".into());
    forged.status.ready = true;
    forbidden(agent.update_status(&forged, None).await);
    // A missing Pod is denied to Agents, not answered 404.
    forbidden(
        agent
            .update_status(&bound("ghost", Some("agent-a")), None)
            .await,
    );

    // Admin and Node roles keep writing any Pod's status.
    let mut write = theirs.clone();
    write.status.ready = true;
    admin.update_status(&write, None).await.unwrap();
    let mut write = unbound.clone();
    write.status.ready = true;
    c.client("node-1")
        .update_status(&write, None)
        .await
        .unwrap();
}

/// An Agent registers its own Node and may then change only its capacity
/// through the spec route (fleetr-api#133, fleetr-api#135): rewriting it
/// unchanged or with a new capacity lands, changing `unschedulable` (with
/// or without a capacity change) is Forbidden and leaves the stored Node
/// unchanged, another Node and a missing own Node are Forbidden, and
/// Admin/Node roles keep changing Node specs. Fails if any spec change by
/// an Agent is allowed, and on the fleetr-api#133 rule that denied the
/// capacity change.
#[tokio::test]
async fn agent_can_change_only_its_own_node_capacity_after_registration() {
    let c = start().await;
    let admin = c.client("admin");
    let agent = c.client("agent-a");

    // Registration sets the spec; the identical rewrite renews it, and a
    // capacity-only change lands (the agent's configured capacity moved).
    let mut registered = node("agent-a");
    registered.spec.capacity = Resources {
        cpu_millis: 2000,
        memory_bytes: 1 << 30,
    };
    let stored = agent.create(&registered, Some("register")).await.unwrap();
    let stored = agent.update(&stored, Some("lease")).await.unwrap();
    let mut bigger = stored.clone();
    bigger.spec.capacity.cpu_millis += 1;
    let stored = agent.update(&bigger, Some("capacity")).await.unwrap();
    let audit_before = admin.audit(&AuditFilter::default()).await.unwrap().len();

    // `unschedulable` changes are denied, alone or with a capacity
    // change, and change nothing.
    let mut drained = stored.clone();
    drained.spec.unschedulable = true;
    forbidden(agent.update(&drained, None).await);
    let mut drained_bigger = drained.clone();
    drained_bigger.spec.capacity.cpu_millis += 1;
    forbidden(agent.update(&drained_bigger, None).await);
    assert_eq!(
        admin.get::<Node>("agent-a", At::Latest).await.unwrap(),
        stored,
        "denied spec writes must leave the stored Node unchanged"
    );
    // Another Node is denied even for a capacity-only change, and a
    // missing own Node cannot be updated into existence with a chosen spec.
    let other = admin.create(&node("agent-b"), None).await.unwrap();
    let mut other_bigger = other.clone();
    other_bigger.spec.capacity.cpu_millis += 1;
    forbidden(agent.update(&other_bigger, None).await);
    forbidden(c.client("agent-c").update(&node("agent-c"), None).await);
    // Denied requests wrote nothing and left no audit entry (the admin's
    // create of agent-b is the only new one).
    assert_eq!(
        admin.audit(&AuditFilter::default()).await.unwrap().len(),
        audit_before + 1
    );

    // Admin and Node roles still change the spec; after an admin resize
    // the agent renews against the new stored spec.
    let mut resized = stored.clone();
    resized.spec.capacity.memory_bytes *= 2;
    let resized = admin.update(&resized, Some("resize")).await.unwrap();
    let renewed = agent.update(&resized, Some("lease")).await.unwrap();
    let mut cordoned = renewed.clone();
    cordoned.spec.unschedulable = true;
    c.client("node-1")
        .update(&cordoned, Some("drain"))
        .await
        .unwrap();
}

#[tokio::test]
async fn node_identity_runs_controllers_but_not_audit_or_time_travel() {
    let c = start().await;
    let admin = c.client("admin");
    let node1 = c.client("node-1");
    admin.create(&deployment("d", 1), None).await.unwrap();
    admin.create(&node("n1"), None).await.unwrap();

    // What the control loop does: list, create/bind/delete Pods, rewrite a Node.
    node1.list::<Deployment>(At::Latest).await.unwrap();
    let (nodes, _) = node1.list::<Node>(At::Latest).await.unwrap();
    node1.update(&nodes[0], Some("controller")).await.unwrap();
    let p = node1
        .create(&pod("p", "img"), Some("controller"))
        .await
        .unwrap();
    node1.update(&p, Some("controller")).await.unwrap();
    node1
        .delete::<Pod>("p", None, Some("controller"))
        .await
        .unwrap();

    forbidden(node1.create(&deployment("x", 1), None).await);
    forbidden(node1.create(&node("x"), None).await);
    forbidden(node1.delete::<Node>("n1", None, None).await);
    forbidden(node1.audit(&AuditFilter::default()).await);
    forbidden(node1.get::<Pod>("p", At::Revision(1)).await);
    forbidden(node1.watch(None, 0).await.map(|_| ()));
    forbidden(node1.plan(&PlanRequest::default()).await);
}

#[tokio::test]
async fn node_identity_spec_and_status_cells() {
    let c = start().await;
    let admin = c.client("admin");
    let node1 = c.client("node-1");
    let d = admin.create(&deployment("d", 1), None).await.unwrap();
    let n = admin.create(&node("n1"), None).await.unwrap();
    let p = admin.create(&pod("p", "img"), None).await.unwrap();
    let l = Lease {
        metadata: ObjectMeta {
            name: "l".into(),
            ..Default::default()
        },
        spec: LeaseSpec { renew_time_ms: 1 },
    };
    let l = admin.create(&l, None).await.unwrap();

    // Spec updates: only Pod and Node. Deployment and Lease are denied and stay unchanged.
    let mut d2 = d.clone();
    d2.spec.replicas = 5;
    forbidden(node1.update(&d2, None).await);
    let mut l2 = l.clone();
    l2.spec.renew_time_ms = 9;
    forbidden(node1.update(&l2, None).await);
    assert_eq!(admin.get::<Deployment>("d", At::Latest).await.unwrap(), d);
    assert_eq!(admin.get::<Lease>("l", At::Latest).await.unwrap(), l);
    node1.update(&p, None).await.unwrap();
    node1.update(&n, None).await.unwrap();

    // Status updates: Pod, Node and Deployment are allowed; a Lease is outside the set.
    let p = admin.get::<Pod>("p", At::Latest).await.unwrap();
    node1.update_status(&p, None).await.unwrap();
    let n = admin.get::<Node>("n1", At::Latest).await.unwrap();
    node1.update_status(&n, None).await.unwrap();
    node1.update_status(&d, None).await.unwrap();
    forbidden(node1.update_status(&l, None).await);
    // Admin reaches the Lease route and is refused by the Api itself, not by authorization.
    assert!(matches!(
        admin.update_status(&l, None).await,
        Err(ClientError::Api(Error::Rejected(_)))
    ));
}

#[tokio::test]
async fn unknown_identity_gets_agent_rights_and_empty_identity_none() {
    let c = start().await;
    // "node-" without digits and "node-1x" are not members: they get the Agent role.
    for who in ["node-", "node-1x", "mallory"] {
        let cl = c.client(who);
        forbidden(cl.create(&deployment("d", 1), None).await);
        forbidden(cl.audit(&AuditFilter::default()).await);
        cl.list::<Pod>(At::Latest).await.unwrap();
    }
    // A certificate whose subject has no common name has no access at all, not even reads.
    let cl = c.client("");
    forbidden(cl.list::<Pod>(At::Latest).await);
    forbidden(cl.health().await.map(|_| ()));
}

/// True when the server closed `sock` within `within`: a read yields EOF or a reset.
async fn closed_within(sock: &mut tokio::net::TcpStream, within: Duration) -> bool {
    use tokio::io::AsyncReadExt;
    let mut buf = [0u8; 16];
    match tokio::time::timeout(within, sock.read(&mut buf)).await {
        Ok(Ok(0)) | Ok(Err(_)) => true,
        Ok(Ok(_)) => false,
        Err(_) => false,
    }
}

/// An authenticated (handshake-complete) connection held open without sending a request.
async fn authenticated(c: &Cluster) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
    let cfg = client_config(c.ca.cert(), &c.leaf("admin")).unwrap();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    let tcp = tokio::net::TcpStream::connect(c.addr).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from("api-1").unwrap();
    connector.connect(name, tcp).await.unwrap()
}

/// One raw `GET /healthz` over an already-authenticated connection; returns the response text.
async fn health_over(tls: &mut tokio_rustls::client::TlsStream<tokio::net::TcpStream>) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    tls.write_all(b"GET /healthz HTTP/1.1\r\nhost: api-1\r\n\r\n")
        .await
        .unwrap();
    let mut text = String::new();
    let mut buf = [0u8; 1024];
    while !text.contains("\"ok\"") {
        let n = tokio::time::timeout(Duration::from_secs(5), tls.read(&mut buf))
            .await
            .expect("health response timed out")
            .unwrap();
        assert!(n > 0, "connection closed before health response: {text:?}");
        text.push_str(&String::from_utf8_lossy(&buf[..n]));
    }
    text
}

#[tokio::test]
async fn connection_cap_drops_the_excess_and_frees_permits() {
    let c = start_with(ServeLimits {
        max_connections: 1,
        handshake_timeout: Duration::from_secs(60),
        header_timeout: Duration::from_secs(60),
        ..ServeLimits::default()
    })
    .await;
    // An authenticated connection takes the only connection permit and stays idle.
    let first = authenticated(&c).await;
    // A real client handshakes but is then dropped: the connection cap is full.
    let client = c.client("admin").with_timeout(Duration::from_secs(2));
    assert!(client.get::<Pod>("x", At::Latest).await.is_err());
    // Once the holder goes away the permit is freed and clients get in again.
    drop(first);
    let mut got = None;
    for _ in 0..50 {
        match client.create(&pod("web", "a"), None).await {
            Ok(p) => {
                got = Some(p);
                break;
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    }
    assert!(
        got.is_some(),
        "permit was not released after the connection closed"
    );
}

#[tokio::test]
async fn handshake_cap_drops_excess_silent_peer_and_authenticated_keeps_working() {
    let c = start_with(ServeLimits {
        max_handshakes: 1,
        handshake_timeout: Duration::from_secs(60),
        header_timeout: Duration::from_secs(60),
        ..ServeLimits::default()
    })
    .await;
    // Already authenticated before the silent peers arrive.
    let mut auth = authenticated(&c).await;
    // One silent peer takes the only handshake slot ...
    let mut first = tokio::net::TcpStream::connect(c.addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    // ... so a second silent peer is dropped at once, long before any timeout.
    let mut second = tokio::net::TcpStream::connect(c.addr).await.unwrap();
    assert!(closed_within(&mut second, Duration::from_secs(5)).await);
    // The first silent peer is untouched, and the authenticated connection still works
    // while the handshake pool is full of unauthenticated peers.
    assert!(!closed_within(&mut first, Duration::from_millis(300)).await);
    let resp = health_over(&mut auth).await;
    assert!(
        resp.contains("200"),
        "health over auth connection: {resp:?}"
    );
}

#[tokio::test]
async fn handshake_permit_is_released_after_the_handshake() {
    let c = start_with(ServeLimits {
        max_handshakes: 1,
        handshake_timeout: Duration::from_secs(60),
        header_timeout: Duration::from_secs(60),
        ..ServeLimits::default()
    })
    .await;
    // Hold one authenticated connection open. If its handshake permit were held for the
    // connection's whole life, no further client could ever handshake (cap is 1).
    let _auth = authenticated(&c).await;
    let client = c.client("admin").with_timeout(Duration::from_secs(5));
    client.create(&pod("web", "a"), None).await.unwrap();
    assert_eq!(client.health().await.unwrap().status, "ok");
}

#[tokio::test]
async fn silent_peer_counts_only_against_the_handshake_cap() {
    let c = start_with(ServeLimits {
        max_connections: 1,
        max_handshakes: 1,
        handshake_timeout: Duration::from_secs(60),
        header_timeout: Duration::from_secs(60),
    })
    .await;
    // The connection cap is fully held by an authenticated client ...
    let _auth = authenticated(&c).await;
    // ... yet a silent peer is not dropped at once: it counts only against the
    // handshake cap, which still has its one slot free.
    let mut first = tokio::net::TcpStream::connect(c.addr).await.unwrap();
    assert!(!closed_within(&mut first, Duration::from_millis(300)).await);
    // A second silent peer exceeds the handshake cap and is dropped at once.
    let mut second = tokio::net::TcpStream::connect(c.addr).await.unwrap();
    assert!(closed_within(&mut second, Duration::from_secs(5)).await);
}

#[tokio::test]
async fn silent_peer_is_disconnected_after_the_handshake_timeout() {
    let c = start_with(ServeLimits {
        handshake_timeout: Duration::from_millis(200),
        ..ServeLimits::default()
    })
    .await;
    let mut silent = tokio::net::TcpStream::connect(c.addr).await.unwrap();
    // Not closed before the timeout ...
    assert!(!closed_within(&mut silent, Duration::from_millis(50)).await);
    // ... closed soon after it.
    assert!(closed_within(&mut silent, Duration::from_secs(5)).await);
}

#[tokio::test]
async fn idle_connection_after_handshake_is_closed_by_the_header_timeout() {
    use tokio::io::AsyncReadExt;
    let c = start_with(ServeLimits {
        header_timeout: Duration::from_millis(300),
        ..ServeLimits::default()
    })
    .await;
    let cfg = client_config(c.ca.cert(), &c.leaf("admin")).unwrap();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    let tcp = tokio::net::TcpStream::connect(c.addr).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from("api-1").unwrap();
    let mut tls = connector.connect(name, tcp).await.unwrap();
    // The handshake succeeded; sending no request leaves the connection to the header timeout.
    let mut buf = [0u8; 16];
    let read = tokio::time::timeout(Duration::from_secs(5), tls.read(&mut buf)).await;
    assert!(
        matches!(read, Ok(Ok(0)) | Ok(Err(_))),
        "idle connection was not closed: {read:?}"
    );
}

#[tokio::test]
async fn bind_route_binds_atomically_and_reports_conflicts() {
    let c = start().await;
    let admin = c.client("admin");
    let sched = c.client("node-1");
    let n = admin.create(&node("n1"), None).await.unwrap();
    let p1 = admin.create(&pod("p1", "img"), None).await.unwrap();
    let p2 = admin.create(&pod("p2", "img"), None).await.unwrap();
    let (n_rv, p1_rv, p2_rv) = (
        n.metadata.resource_version,
        p1.metadata.resource_version,
        p2.metadata.resource_version,
    );

    let bound = sched
        .bind("p1", p1_rv, "n1", n_rv, Some("schedule"))
        .await
        .unwrap();
    assert_eq!(bound.spec.node_name.as_deref(), Some("n1"));
    let stored: Pod = admin.get("p1", At::Latest).await.unwrap();
    assert_eq!(stored, bound);
    // One revision moved both objects.
    let n_after: Node = admin.get("n1", At::Latest).await.unwrap();
    assert_eq!(
        n_after.metadata.resource_version,
        bound.metadata.resource_version
    );
    let audit = admin.audit(&AuditFilter::default()).await.unwrap();
    let at_bind: Vec<_> = audit
        .iter()
        .filter(|e| e.revision == bound.metadata.resource_version)
        .collect();
    assert_eq!(at_bind.len(), 2, "{audit:?}");
    assert!(at_bind
        .iter()
        .all(|e| e.actor == "node-1" && e.reason.as_deref() == Some("schedule")));

    // The same snapshot again: another Pod to the same Node conflicts on the Node, and the
    // same Pod again conflicts on the Pod (already bound).
    assert_eq!(
        sched.bind("p2", p2_rv, "n1", n_rv, None).await.unwrap_err(),
        ClientError::Api(Error::Conflict {
            actual: n_after.metadata.resource_version
        })
    );
    assert_eq!(
        sched
            .bind("p1", bound.metadata.resource_version, "n1", n_rv, None)
            .await
            .unwrap_err(),
        ClientError::Api(Error::Conflict {
            actual: bound.metadata.resource_version
        })
    );
    let p2_now: Pod = admin.get("p2", At::Latest).await.unwrap();
    assert_eq!(p2_now.spec.node_name, None, "a failed bind writes nothing");
    // A fresh snapshot succeeds; a missing Pod or Node is NotFound.
    sched
        .bind("p2", p2_rv, "n1", n_after.metadata.resource_version, None)
        .await
        .unwrap();
    assert_eq!(
        sched.bind("p2", 1, "ghost", 1, None).await.unwrap_err(),
        ClientError::Api(Error::NotFound)
    );
}

#[tokio::test]
async fn bind_route_is_pod_only_and_not_open_to_agents() {
    let c = start().await;
    let admin = c.client("admin");
    let n = admin.create(&node("n1"), None).await.unwrap();
    let p = admin.create(&pod("p1", "img"), None).await.unwrap();
    let (n_rv, p_rv) = (n.metadata.resource_version, p.metadata.resource_version);
    // An agent (and an identity-less client) may not bind, and nothing is written.
    forbidden(c.client("agent-a").bind("p1", p_rv, "n1", n_rv, None).await);
    let rev = c.server.with_api(|a| a.current_revision());
    // Only Pods have a bind route: the same shape on another kind is no route.
    let body = serde_json::to_vec(&fleetr_api::http::BindRequest {
        node_name: "n1".into(),
        expected_pod_version: n_rv,
        expected_node_version: n_rv,
    })
    .unwrap();
    let err = admin
        .raw(hyper::Method::POST, "/v1/Node/n1/bind", body)
        .await
        .unwrap_err();
    assert!(matches!(err, ClientError::BadRequest(_)), "{err:?}");
    // A body with an unknown field is a bad request, not a silent partial bind.
    let err = admin
        .raw(
            hyper::Method::POST,
            "/v1/Pod/p1/bind",
            br#"{"nodeName":"n1","expectedPodVersion":1,"expectedNodeVersion":1,"x":1}"#.to_vec(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, ClientError::BadRequest(_)), "{err:?}");
    assert_eq!(c.server.with_api(|a| a.current_revision()), rev);
    c.client("node-1")
        .bind("p1", p_rv, "n1", n_rv, None)
        .await
        .unwrap();
}

/// Records every fetch and answers with a scripted result, so tests see exactly
/// which (node, address, pod) the route resolved.
#[derive(Default)]
struct StubFetcher {
    calls: std::sync::Mutex<Vec<(String, String, String)>>,
    queries: std::sync::Mutex<Vec<LogQuery>>,
    answer: std::sync::Mutex<Option<Result<String, String>>>,
    /// Per-Node scripted answers for the deleted-Pod fan-out; a Node absent
    /// here answers like an agent holding nothing for the Pod: empty.
    by_node: std::sync::Mutex<std::collections::BTreeMap<String, Result<String, String>>>,
}

impl fleetr_api::http::LogFetcher for StubFetcher {
    fn fetch<'a>(
        &'a self,
        node: &'a str,
        address: &'a str,
        pod: &'a str,
        query: &'a LogQuery,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<String, String>> + Send + 'a>>
    {
        self.calls
            .lock()
            .unwrap()
            .push((node.into(), address.into(), pod.into()));
        self.queries.lock().unwrap().push(query.clone());
        let answer = match self.by_node.lock().unwrap().get(node) {
            Some(scripted) => scripted.clone(),
            None if !query.is_empty() && self.answer.lock().unwrap().is_none() => Ok(String::new()),
            None => self
                .answer
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| Ok("hello from the container\n".into())),
        };
        Box::pin(async move { answer })
    }
}

/// A Node `n1` whose agent registered `address` (or none) and a Pod `p1` bound to it.
async fn bound_pod(c: &Cluster, address: Option<&str>) {
    let admin = c.client("admin");
    let mut n = admin.create(&node("n1"), None).await.unwrap();
    if let Some(addr) = address {
        n.status.log_address = Some(addr.into());
        n = admin.update_status(&n, Some("ready")).await.unwrap();
    }
    let p = admin.create(&pod("p1", "img"), None).await.unwrap();
    admin
        .bind(
            "p1",
            p.metadata.resource_version,
            "n1",
            n.metadata.resource_version,
            Some("schedule"),
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn pod_logs_route_fetches_from_the_bound_nodes_agent() {
    let c = start().await;
    let fetcher = Arc::new(StubFetcher::default());
    c.server.set_log_fetcher(fetcher.clone());
    bound_pod(&c, Some("127.0.0.1:7443")).await;
    let admin = c.client("admin");
    let before = admin.health().await.unwrap().revision;

    assert_eq!(
        admin.pod_logs("p1").await.unwrap(),
        "hello from the container\n"
    );
    // The route resolved Pod -> Node -> registered address, exactly once.
    assert_eq!(
        *fetcher.calls.lock().unwrap(),
        [("n1".into(), "127.0.0.1:7443".into(), "p1".into())]
    );
    // Read-only: no revision consumed.
    assert_eq!(admin.health().await.unwrap().revision, before);
}

#[tokio::test]
async fn pod_logs_errors_are_distinct_and_never_fetch() {
    let c = start().await;
    let fetcher = Arc::new(StubFetcher::default());
    let admin = c.client("admin");

    // No fetcher installed yet: Unavailable naming that, even for a missing Pod.
    let err = admin.pod_logs("ghost").await.unwrap_err();
    assert!(
        matches!(&err, ClientError::Unavailable(m) if m.contains("no log fetcher")),
        "{err:?}"
    );
    c.server.set_log_fetcher(fetcher.clone());

    // Unknown Pod: NotFound.
    assert_eq!(
        admin.pod_logs("ghost").await.unwrap_err(),
        ClientError::Api(Error::NotFound)
    );
    // Unscheduled Pod: distinct Unavailable.
    admin.create(&pod("pending", "img"), None).await.unwrap();
    let err = admin.pod_logs("pending").await.unwrap_err();
    assert!(
        matches!(&err, ClientError::Unavailable(m) if m.contains("not scheduled")),
        "{err:?}"
    );
    // Bound, but the Node registered no log address.
    bound_pod(&c, None).await;
    let err = admin.pod_logs("p1").await.unwrap_err();
    assert!(
        matches!(&err, ClientError::Unavailable(m) if m.contains("no log address") || m.contains("not registered a log address")),
        "{err:?}"
    );
    assert!(
        fetcher.calls.lock().unwrap().is_empty(),
        "no fetch attempted"
    );

    // A failed fetch surfaces its reason with the Pod, Node and address.
    let mut n: Node = admin.get("n1", At::Latest).await.unwrap();
    n.status.log_address = Some("127.0.0.1:7443".into());
    admin.update_status(&n, Some("ready")).await.unwrap();
    *fetcher.answer.lock().unwrap() = Some(Err("logs already reclaimed".into()));
    let err = admin.pod_logs("p1").await.unwrap_err();
    assert!(
        matches!(&err, ClientError::Unavailable(m)
            if m.contains("Pod p1") && m.contains("Node n1")
                && m.contains("127.0.0.1:7443") && m.contains("logs already reclaimed")),
        "{err:?}"
    );
}

#[tokio::test]
async fn pod_logs_route_is_admin_only() {
    let c = start().await;
    let fetcher = Arc::new(StubFetcher::default());
    c.server.set_log_fetcher(fetcher.clone());
    bound_pod(&c, Some("127.0.0.1:7443")).await;
    forbidden(c.client("agent-a").pod_logs("p1").await);
    forbidden(c.client("node-1").pod_logs("p1").await);
    assert!(
        fetcher.calls.lock().unwrap().is_empty(),
        "no fetch attempted"
    );
    assert!(c.client("admin").pod_logs("p1").await.is_ok());
}

#[tokio::test]
async fn pod_logs_query_reaches_the_fetcher_verbatim() {
    let c = start().await;
    let fetcher = Arc::new(StubFetcher::default());
    c.server.set_log_fetcher(fetcher.clone());
    bound_pod(&c, Some("127.0.0.1:7443")).await;
    let admin = c.client("admin");
    // Label values carrying `=`, `/` and a space survive percent-encoding.
    let query = LogQuery {
        since_ms: Some(1_000),
        until_ms: Some(2_000),
        labels: std::collections::BTreeMap::from([
            ("app".to_string(), "web".to_string()),
            ("example.com/team".to_string(), "a=b c".to_string()),
        ]),
    };
    *fetcher.answer.lock().unwrap() = Some(Ok("stored\n".into()));
    assert_eq!(
        admin.pod_logs_query("p1", &query).await.unwrap(),
        "stored\n"
    );
    assert_eq!(*fetcher.queries.lock().unwrap(), [query]);
    // An inverted window is rejected client-side, before any fetch.
    let bad = LogQuery {
        since_ms: Some(3_000),
        until_ms: Some(2_000),
        ..Default::default()
    };
    let err = admin.pod_logs_query("p1", &bad).await.unwrap_err();
    assert!(
        matches!(&err, ClientError::BadRequest(m) if m.contains("since_ms")),
        "{err:?}"
    );
    assert_eq!(fetcher.calls.lock().unwrap().len(), 1, "no second fetch");
}

#[tokio::test]
async fn deleted_pod_log_query_fans_out_to_every_node() {
    let c = start().await;
    let fetcher = Arc::new(StubFetcher::default());
    c.server.set_log_fetcher(fetcher.clone());
    let admin = c.client("admin");
    // Two Nodes with log addresses, one without; no Pod "gone" anywhere.
    for (name, address) in [
        ("n2", Some("127.0.0.1:7444")),
        ("n1", Some("127.0.0.1:7443")),
        ("n3", None),
    ] {
        let mut n = admin.create(&node(name), None).await.unwrap();
        if let Some(address) = address {
            n.status.log_address = Some(address.into());
            admin.update_status(&n, Some("ready")).await.unwrap();
        }
    }
    fetcher
        .by_node
        .lock()
        .unwrap()
        .insert("n2".into(), Ok("from n2\n".into()));
    let query = LogQuery {
        since_ms: Some(1_000),
        ..Default::default()
    };
    // n1 holds nothing (empty), n2 holds the deleted Pod's stored logs;
    // concatenated in Node-name order, n3 (no address) never asked.
    assert_eq!(
        admin.pod_logs_query("gone", &query).await.unwrap(),
        "from n2\n"
    );
    let calls = fetcher.calls.lock().unwrap().clone();
    assert_eq!(
        calls,
        [
            ("n1".into(), "127.0.0.1:7443".into(), "gone".into()),
            ("n2".into(), "127.0.0.1:7444".into(), "gone".into()),
        ]
    );
    // No match anywhere: empty answer, not NotFound.
    fetcher.by_node.lock().unwrap().clear();
    assert_eq!(admin.pod_logs_query("gone", &query).await.unwrap(), "");
    // A plain (query-less) fetch of the same missing Pod stays NotFound.
    assert_eq!(
        admin.pod_logs("gone").await.unwrap_err(),
        ClientError::Api(Error::NotFound)
    );
    // A Node that fails the fan-out fetch is Unavailable, never a silent
    // partial history.
    fetcher
        .by_node
        .lock()
        .unwrap()
        .insert("n1".into(), Err("agent unreachable".into()));
    let err = admin.pod_logs_query("gone", &query).await.unwrap_err();
    assert!(
        matches!(&err, ClientError::Unavailable(m)
            if m.contains("stored logs of Pod gone") && m.contains("Node n1")),
        "{err:?}"
    );
}

/// Records every metrics fetch and answers with a scripted report, so tests
/// see exactly which Nodes and window the route resolved.
type MetricsCall = (
    Vec<(String, Option<String>)>,
    fleetr_api::http::MetricsQuery,
);

#[derive(Default)]
struct StubMetricsFetcher {
    calls: std::sync::Mutex<Vec<MetricsCall>>,
    answer: std::sync::Mutex<Option<Result<fleetr_api::http::MetricsReport, String>>>,
}

impl fleetr_api::http::MetricsFetcher for StubMetricsFetcher {
    fn fetch<'a>(
        &'a self,
        nodes: &'a [(String, Option<String>)],
        query: &'a fleetr_api::http::MetricsQuery,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<fleetr_api::http::MetricsReport, String>>
                + Send
                + 'a,
        >,
    > {
        self.calls.lock().unwrap().push((nodes.to_vec(), *query));
        let answer = self.answer.lock().unwrap().clone().unwrap_or_else(|| {
            Ok(fleetr_api::http::MetricsReport {
                generated_at_ms: 1_700_000_000_000,
                window_ms: query.window_ms,
                pods: vec![fleetr_api::http::PodUsage {
                    pod: "p1".into(),
                    node: "n1".into(),
                    cpu_millis: Some(250.5),
                    memory_bytes: Some(1_048_576.0),
                    memory_mean_bytes: Some(900_000.0),
                    restarts: Some(2.0),
                    sample_age_ms: Some(5_000),
                    stale: true,
                }],
                nodes: vec![fleetr_api::http::NodeUsage {
                    node: "n1".into(),
                    cpu_capacity_millis: Some(4_000.0),
                    memory_capacity_bytes: Some(8_589_934_592.0),
                    memory_bytes: Some(2_147_483_648.0),
                    pods_running: Some(3.0),
                    sample_age_ms: Some(1_000),
                    stale: false,
                }],
                unavailable: vec!["n2".into()],
            })
        });
        Box::pin(async move { answer })
    }
}

#[tokio::test]
async fn metrics_route_forwards_window_and_nodes_and_round_trips_report() {
    use fleetr_api::http::MetricsQuery;
    let c = start().await;
    let fetcher = Arc::new(StubMetricsFetcher::default());
    c.server.set_metrics_fetcher(fetcher.clone());
    let admin = c.client("admin");
    // Created out of name order; n2 registered no log address.
    for (name, address) in [("n2", None), ("n1", Some("127.0.0.1:7443"))] {
        let mut n = admin.create(&node(name), None).await.unwrap();
        if let Some(address) = address {
            n.status.log_address = Some(address.into());
            admin.update_status(&n, Some("ready")).await.unwrap();
        }
    }
    let before = admin.health().await.unwrap().revision;

    let report = admin
        .metrics(&MetricsQuery { window_ms: 30_000 })
        .await
        .unwrap();
    // The exact window reached the fetcher, with Nodes sorted by name and
    // their registered addresses (None when unregistered).
    assert_eq!(
        *fetcher.calls.lock().unwrap(),
        [(
            vec![
                ("n1".to_string(), Some("127.0.0.1:7443".to_string())),
                ("n2".to_string(), None),
            ],
            MetricsQuery { window_ms: 30_000 },
        )]
    );
    // The report round-trips verbatim, stale flag and unavailable included.
    assert_eq!(report.window_ms, 30_000);
    assert_eq!(report.generated_at_ms, 1_700_000_000_000);
    assert_eq!(report.pods.len(), 1);
    assert_eq!(report.pods[0].pod, "p1");
    assert_eq!(report.pods[0].cpu_millis, Some(250.5));
    assert_eq!(report.pods[0].sample_age_ms, Some(5_000));
    assert!(report.pods[0].stale);
    assert_eq!(report.nodes[0].pods_running, Some(3.0));
    assert!(!report.nodes[0].stale);
    assert_eq!(report.unavailable, ["n2"]);
    // Read-only: no revision consumed.
    assert_eq!(admin.health().await.unwrap().revision, before);

    // No window_ms on the route means the 60s default reaches the fetcher.
    admin
        .raw(hyper::Method::GET, "/v1/metrics", Vec::new())
        .await
        .unwrap();
    assert_eq!(
        fetcher.calls.lock().unwrap()[1].1,
        MetricsQuery { window_ms: 60_000 }
    );
}

#[tokio::test]
async fn metrics_route_rejects_bad_windows_and_never_fetches() {
    use fleetr_api::http::MetricsQuery;
    let c = start().await;
    let fetcher = Arc::new(StubMetricsFetcher::default());
    c.server.set_metrics_fetcher(fetcher.clone());
    let admin = c.client("admin");
    for path in [
        "/v1/metrics?window_ms=0",
        "/v1/metrics?window_ms=999",
        "/v1/metrics?window_ms=3600001",
        "/v1/metrics?window_ms=soon",
        "/v1/metrics?window=60000",
        "/v1/metrics?window_ms=60000&window_ms=30000",
    ] {
        let err = admin
            .raw(hyper::Method::GET, path, Vec::new())
            .await
            .unwrap_err();
        assert!(
            matches!(&err, ClientError::BadRequest(_)),
            "{path}: {err:?}"
        );
    }
    // The typed client rejects an out-of-range window before any fetch.
    let err = admin
        .metrics(&MetricsQuery { window_ms: 500 })
        .await
        .unwrap_err();
    assert!(
        matches!(&err, ClientError::BadRequest(m) if m.contains("window_ms")),
        "{err:?}"
    );
    assert!(
        fetcher.calls.lock().unwrap().is_empty(),
        "no fetch attempted"
    );
    // The boundary windows are accepted.
    for window_ms in [1_000, 3_600_000] {
        admin.metrics(&MetricsQuery { window_ms }).await.unwrap();
    }
    assert_eq!(fetcher.calls.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn metrics_without_fetcher_or_on_fetcher_error_is_unavailable() {
    use fleetr_api::http::MetricsQuery;
    let c = start().await;
    let admin = c.client("admin");
    // No fetcher installed: Unavailable, never an empty report.
    let err = admin.metrics(&MetricsQuery::default()).await.unwrap_err();
    assert!(
        matches!(&err, ClientError::Unavailable(m) if m.contains("no metrics fetcher")),
        "{err:?}"
    );
    // A fetcher error is Unavailable carrying its reason.
    let fetcher = Arc::new(StubMetricsFetcher::default());
    *fetcher.answer.lock().unwrap() = Some(Err("agent scrape failed".into()));
    c.server.set_metrics_fetcher(fetcher);
    let err = admin.metrics(&MetricsQuery::default()).await.unwrap_err();
    assert!(
        matches!(&err, ClientError::Unavailable(m) if m.contains("agent scrape failed")),
        "{err:?}"
    );
}

#[tokio::test]
async fn metrics_route_is_admin_only() {
    use fleetr_api::http::MetricsQuery;
    let c = start().await;
    let fetcher = Arc::new(StubMetricsFetcher::default());
    c.server.set_metrics_fetcher(fetcher.clone());
    forbidden(c.client("agent-a").metrics(&MetricsQuery::default()).await);
    forbidden(c.client("node-1").metrics(&MetricsQuery::default()).await);
    assert!(
        fetcher.calls.lock().unwrap().is_empty(),
        "no fetch attempted"
    );
    assert!(c
        .client("admin")
        .metrics(&MetricsQuery::default())
        .await
        .is_ok());
}

/// A counting TCP proxy in front of the real server: TLS passes through untouched,
/// so the accept count is exactly how many connections the client opened. Arming it
/// makes it forward the next client bytes, then drop the connection before any
/// response can reach the client.
struct Proxy {
    addr: SocketAddr,
    accepts: Arc<AtomicUsize>,
    armed: Arc<std::sync::atomic::AtomicBool>,
}

async fn start_proxy(target: SocketAddr) -> Proxy {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (accepts_task, armed_task) = (accepts.clone(), armed.clone());
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            accepts_task.fetch_add(1, Ordering::SeqCst);
            let armed = armed_task.clone();
            tokio::spawn(async move {
                let Ok(server) = tokio::net::TcpStream::connect(target).await else {
                    return;
                };
                let (mut client_read, mut client_write) = client.into_split();
                let (mut server_read, mut server_write) = server.into_split();
                let armed_to_client = armed.clone();
                let to_client = tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    loop {
                        match server_read.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if armed_to_client.load(Ordering::SeqCst) {
                                    break;
                                }
                                if client_write.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    let _ = client_write.shutdown().await;
                });
                let mut buf = [0u8; 8192];
                loop {
                    match client_read.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if server_write.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                            let _ = server_write.flush().await;
                            if armed.load(Ordering::SeqCst) {
                                break;
                            }
                        }
                    }
                }
                let _ = server_write.shutdown().await;
                to_client.abort();
            });
        }
    });
    Proxy {
        addr,
        accepts,
        armed,
    }
}

fn client_at(c: &Cluster, addr: SocketAddr, who: &str) -> Client {
    let cfg = client_config(c.ca.cert(), &c.leaf(who)).unwrap();
    Client::new(addr, "api-1", Arc::new(cfg)).unwrap()
}

#[tokio::test]
async fn sequential_requests_reuse_one_pooled_connection() {
    let c = start().await;
    let proxy = start_proxy(c.addr).await;
    let admin = client_at(&c, proxy.addr, "admin");

    admin.health().await.unwrap();
    admin.health().await.unwrap();
    // Clones share the pool.
    admin.clone().health().await.unwrap();
    // Writes reuse it too, and so does a request after an error status (its body
    // was read in full, so the connection is reusable).
    admin.create(&pod("web", "img"), None).await.unwrap();
    assert_eq!(
        admin.get::<Pod>("missing", At::Latest).await,
        Err(ClientError::Api(Error::NotFound))
    );
    let got: Pod = admin.get("web", At::Latest).await.unwrap();
    assert_eq!(got.metadata.resource_version, 1);
    assert_eq!(proxy.accepts.load(Ordering::SeqCst), 1);

    // A watch opens its own connection and leaves the pool intact.
    let mut w = admin.watch(Some(Kind::Pod), 0).await.unwrap();
    assert_eq!(next(&mut w).await.kind, Some(Kind::Pod));
    assert_eq!(proxy.accepts.load(Ordering::SeqCst), 2);
    admin.health().await.unwrap();
    assert_eq!(proxy.accepts.load(Ordering::SeqCst), 2);
    drop(w);

    // A watch on a client with an empty pool does not fill it: the next request
    // still has to open its own connection.
    let fresh = client_at(&c, proxy.addr, "admin");
    let mut w = fresh.watch(Some(Kind::Pod), 0).await.unwrap();
    assert_eq!(next(&mut w).await.kind, Some(Kind::Pod));
    assert_eq!(proxy.accepts.load(Ordering::SeqCst), 3);
    fresh.health().await.unwrap();
    assert_eq!(proxy.accepts.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn request_after_server_closes_idle_pooled_connection_opens_a_fresh_one() {
    // The server closes idle keep-alive connections after 200ms.
    let c = start_with(ServeLimits {
        header_timeout: Duration::from_millis(200),
        ..ServeLimits::default()
    })
    .await;
    let proxy = start_proxy(c.addr).await;
    let admin = client_at(&c, proxy.addr, "admin");

    admin.health().await.unwrap();
    assert_eq!(proxy.accepts.load(Ordering::SeqCst), 1);
    tokio::time::sleep(Duration::from_millis(700)).await;
    // The pooled connection is dead; the GET transparently opens a fresh one.
    admin.health().await.unwrap();
    assert_eq!(proxy.accepts.load(Ordering::SeqCst), 2);

    // Same for a write: the dead pooled connection is detected before anything
    // is written, so the create is sent exactly once, on the fresh connection.
    tokio::time::sleep(Duration::from_millis(700)).await;
    let created = admin.create(&pod("web", "img"), None).await.unwrap();
    assert_eq!(created.metadata.resource_version, 1);
    assert_eq!(proxy.accepts.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn write_on_a_pooled_connection_that_dies_mid_request_is_not_retried() {
    let c = start().await;
    let proxy = start_proxy(c.addr).await;
    let admin = client_at(&c, proxy.addr, "admin");

    // Pool one connection, then let any post-handshake TLS bytes settle before
    // arming the proxy to drop the connection mid-request.
    admin.health().await.unwrap();
    assert_eq!(proxy.accepts.load(Ordering::SeqCst), 1);
    tokio::time::sleep(Duration::from_millis(200)).await;
    proxy.armed.store(true, Ordering::SeqCst);

    // The create is forwarded, then the connection dies before the response.
    // A POST may already have reached the server, so the client must surface
    // the error instead of retrying on a fresh connection.
    let err = within(admin.create(&pod("web", "img"), None))
        .await
        .unwrap_err();
    assert!(matches!(err, ClientError::Transport(_)), "{err:?}");
    assert_eq!(proxy.accepts.load(Ordering::SeqCst), 1);
    proxy.armed.store(false, Ordering::SeqCst);

    // Written at most once: absent, or present at its first version.
    match admin.get::<Pod>("web", At::Latest).await {
        Err(ClientError::Api(Error::NotFound)) => {}
        Ok(got) => assert_eq!(got.metadata.resource_version, 1),
        other => panic!("unexpected get result: {other:?}"),
    }
}

#[tokio::test]
async fn aborting_serve_closes_pooled_connections_and_client_recovers_on_rebind() {
    // Regression test for fleetr-api#139: connection tasks used to be detached
    // `tokio::spawn`s holding `Arc<Server>`, so aborting the serve task and
    // dropping the host's `Server` left a pooled client being served by the
    // dropped server forever, never reaching a restarted server on the same
    // address.
    let now = SystemTime::now();
    let ca = Ca::generate("fleetr-ca", now, HOUR).unwrap();
    let leaf = ca.issue("api-1", now, HOUR).unwrap();
    let tls = Arc::new(server_config(ca.cert(), &leaf).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Server::new(Api::new());
    let serve = tokio::spawn(server.clone().serve(listener, tls.clone()));

    let cfg = client_config(ca.cert(), &ca.issue("admin", now, HOUR).unwrap()).unwrap();
    let admin = Client::new(addr, "api-1", Arc::new(cfg)).unwrap();
    // Pool one connection and leave state only the first server has.
    admin.create(&pod("web", "img"), None).await.unwrap();
    assert_eq!(admin.health().await.unwrap().revision, 1);

    // Stop serving the way a host shutdown / in-process crash does, and drop
    // the host's handle: nothing may keep answering on the pooled connection.
    serve.abort();
    let _ = serve.await;
    drop(server);
    let err = within(admin.health()).await.unwrap_err();
    assert!(matches!(err, ClientError::Transport(_)), "{err:?}");

    // Rebind the same address with a fresh, empty server: the same pooled
    // client must recover on a new connection and see the new server's state,
    // not the dropped one's.
    let mut listener = None;
    for _ in 0..50 {
        match TcpListener::bind(addr).await {
            Ok(l) => {
                listener = Some(l);
                break;
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    }
    let listener = listener.expect("address never became bindable again");
    let server = Server::new(Api::new());
    let serve = tokio::spawn(server.clone().serve(listener, tls));
    assert_eq!(within(admin.health()).await.unwrap().revision, 0);
    assert_eq!(
        admin.get::<Pod>("web", At::Latest).await,
        Err(ClientError::Api(Error::NotFound))
    );
    let created = admin.create(&pod("web", "img"), None).await.unwrap();
    assert_eq!(created.metadata.resource_version, 1);
    serve.abort();
}

#[tokio::test]
async fn request_metrics_count_by_template_including_denials_and_unmatched() {
    // fleetr-api#147: two object names share one route counter, a 403
    // denial and a 400 bad request land in their routes' error counts,
    // unmatched paths share the single `unmatched` entry, and the
    // snapshot is sorted and stable with no traffic.
    let c = start().await;
    let admin = c.client("admin");
    let agent = c.client("agent-a");
    assert!(c.server.request_metrics().routes.is_empty());

    admin.create(&pod("web", "a"), None).await.unwrap();
    admin.create(&pod("api", "a"), None).await.unwrap();
    let _: Pod = admin.get("web", At::Latest).await.unwrap();
    let _: Pod = admin.get("api", At::Latest).await.unwrap();
    assert_eq!(
        admin.get::<Pod>("missing", At::Latest).await,
        Err(ClientError::Api(Error::NotFound))
    );
    // Agents may not delete: a denial, counted on the delete route.
    assert!(matches!(
        agent.delete::<Pod>("web", None, None).await,
        Err(ClientError::Forbidden(_))
    ));
    // A malformed body: a bad request on the create route.
    assert!(matches!(
        admin
            .raw(hyper::Method::POST, "/v1/Pod", b"not json".to_vec())
            .await,
        Err(ClientError::BadRequest(_))
    ));
    // Two different unknown paths, one shared bucket.
    for path in ["/nope/secret-name", "/other/path"] {
        assert!(matches!(
            admin.raw(hyper::Method::GET, path, Vec::new()).await,
            Err(ClientError::BadRequest(_))
        ));
    }

    let snap = c.server.request_metrics();
    assert_eq!(snap.total(), 9);
    // No concrete name or unknown path leaked into a label.
    for r in &snap.routes {
        assert!(
            !r.route.contains("web") && !r.route.contains("secret"),
            "{}",
            r.route
        );
        assert_eq!(r.latency_count, r.total, "{}", r.route);
        assert_eq!(
            r.latency_buckets.iter().map(|b| b.count).sum::<u64>(),
            r.total,
            "{}",
            r.route
        );
    }
    let names: Vec<&str> = snap.routes.iter().map(|r| r.route.as_str()).collect();
    let mut sorted = names.clone();
    sorted.sort_unstable();
    assert_eq!(names, sorted, "snapshot sorted by route");

    let get = snap.route("GET /v1/{kind}/{name}").unwrap();
    assert_eq!((get.total, get.status_2xx, get.status_4xx), (3, 2, 1));
    let create = snap.route("POST /v1/{kind}").unwrap();
    assert_eq!(
        (create.total, create.status_2xx, create.status_4xx),
        (3, 2, 1)
    );
    let delete = snap.route("DELETE /v1/{kind}/{name}").unwrap();
    assert_eq!(
        (delete.total, delete.status_4xx, delete.errors()),
        (1, 1, 1)
    );
    let unmatched = snap.route("unmatched").unwrap();
    assert_eq!((unmatched.total, unmatched.status_4xx), (2, 2));
    assert_eq!(snap.routes.len(), 4, "bounded by templates: {names:?}");

    assert_eq!(snap, c.server.request_metrics(), "stable with no traffic");
}

/// A CSR (PEM) for a fresh key requesting `cn`; the requested identity
/// must be ignored by the issuer.
fn csr_pem(cn: &str) -> String {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec![cn.to_string()]).unwrap();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, cn);
    params.serialize_request(&key).unwrap().pem().unwrap()
}

#[tokio::test]
async fn pod_csr_issues_leaf_only_to_the_bound_agent() {
    let c = start().await;
    let admin = c.client("admin");
    let mut bound = pod("web", "img");
    bound.spec.node_name = Some("agent-a".into());
    let created = admin.create(&bound, None).await.unwrap();
    let rev = created.metadata.create_revision;
    assert!(rev > 0);
    let identity = PodIdentity::new("web", rev).unwrap();
    let agent_a = c.client("agent-a");

    // No issuer installed: Unavailable, even for the bound agent.
    let err = agent_a
        .pod_csr("web", rev, &csr_pem("pod.web.r1"))
        .await
        .unwrap_err();
    assert!(
        matches!(&err, ClientError::Unavailable(m) if m.contains("no Pod CSR issuer")),
        "{err:?}"
    );

    // Install an issuer on its own CA; leaves verify under it.
    let now = SystemTime::now();
    let ca = Ca::generate("fleetr-ca", now, HOUR).unwrap();
    let trust = Trust::new(&[ca.cert().clone()]).unwrap();
    c.server.set_pod_csr_issuer(Arc::new(PodCsrIssuer::new(ca)));

    // Wrong Node, admin and Node-role identities are denied and
    // issue nothing; a missing Pod is denied at authorization (the
    // self-scope matches no agent), as for Pod status.
    for who in ["agent-b", "admin", "node-1"] {
        let err = c
            .client(who)
            .pod_csr("web", rev, &csr_pem("pod.web.r1"))
            .await
            .unwrap_err();
        assert!(matches!(err, ClientError::Forbidden(_)), "{who}: {err:?}");
    }
    let err = agent_a
        .pod_csr("ghost", rev, &csr_pem("pod.ghost.r1"))
        .await
        .unwrap_err();
    assert!(matches!(err, ClientError::Forbidden(_)), "{err:?}");
    // A stale incarnation claim by the bound agent is denied, and a
    // malformed PEM body is a bad request. Neither issues anything.
    let err = agent_a
        .pod_csr("web", rev + 99, &csr_pem("pod.web.r1"))
        .await
        .unwrap_err();
    assert!(matches!(err, ClientError::Forbidden(_)), "{err:?}");
    let err = agent_a.pod_csr("web", rev, "not pem").await.unwrap_err();
    assert!(matches!(err, ClientError::BadRequest(_)), "{err:?}");
    assert!(c.server.pod_csr_issued_serials(&identity).is_empty());

    // The stale-incarnation denial that reached the issuer core is
    // denial-audited under the pod-csr verb.
    c.server.flush_denial_audit();
    let entries = admin.audit(&AuditFilter::default()).await.unwrap();
    let denial = entries
        .iter()
        .filter_map(|e| e.denial.as_ref().map(|d| (e, d)))
        .find(|(_, d)| d.verb == "pod-csr")
        .expect("pod-csr denial recorded");
    assert_eq!(denial.0.actor, "agent-a");
    assert_eq!(denial.1.kind.as_deref(), Some("Pod"));
    assert_eq!(denial.1.name.as_deref(), Some("web"));
    assert_eq!(denial.1.reason, "stale pod incarnation");

    // Happy path: the CSR asks for another Pod, the leaf names the
    // authorized incarnation, verifies as it, and its serial is the
    // one recorded for revocation.
    let before_ms = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let resp = agent_a
        .pod_csr("web", rev, &csr_pem("pod.evil.r1"))
        .await
        .unwrap();
    assert_eq!(resp.identity, identity.to_string());
    assert_eq!(resp.serial.len(), 32);
    assert!(resp.serial.bytes().all(|b| b.is_ascii_hexdigit()));
    assert!(
        resp.not_after_ms >= before_ms + 3_590_000 && resp.not_after_ms <= before_ms + 3_610_000,
        "one-hour validity: {} vs {before_ms}",
        resp.not_after_ms
    );
    let cert = pem::parse(&resp.cert_pem).unwrap();
    assert_eq!(cert.tag(), "CERTIFICATE");
    let cert = rustls::pki_types::CertificateDer::from(cert.contents().to_vec());
    assert_eq!(fleetr_pki::pod_identity_of(&cert).unwrap(), identity);
    trust
        .verify_pod_server(&cert, &identity, SystemTime::now())
        .unwrap();
    let serial = u128::from_str_radix(&resp.serial, 16).unwrap();
    assert_eq!(c.server.pod_csr_issued_serials(&identity), vec![serial]);

    // Enforce mode: the seeded policy grants the bound agent, denies
    // the wrong agent, and break-glass `admin` passes policy only to
    // be refused by the issuer core as a non-agent identity.
    c.server.set_rbac(
        fleetr_api::http::RbacMode::Enforce,
        fleetr_api::policy::PolicySnapshot::Ready {
            revision: 1,
            policy: fleetr_api::policy::seeded_policy(),
        },
    );
    for who in ["agent-b", "admin", "node-1"] {
        let err = c
            .client(who)
            .pod_csr("web", rev, &csr_pem("pod.web.r1"))
            .await
            .unwrap_err();
        assert!(matches!(err, ClientError::Forbidden(_)), "{who}: {err:?}");
    }
    let resp = agent_a
        .pod_csr("web", rev, &csr_pem("pod.web.r1"))
        .await
        .unwrap();
    assert_eq!(resp.identity, identity.to_string());
    assert_eq!(c.server.pod_csr_issued_serials(&identity).len(), 2);
}

#[tokio::test]
async fn service_csr_issues_leaf_only_to_the_endpoint_agent() {
    use fleetr_api::service_csr::ServiceCsrIssuer;
    use fleetr_api::types::{Service, ServicePort, ServiceSpec};
    use fleetr_pki::ServiceIdentity;
    let c = start().await;
    let admin = c.client("admin");
    // An endpoint Pod bound to agent-a, a Pod the selector does not
    // designate bound to the same agent, and the Service selecting
    // only the first.
    let mut endpoint = pod("web-0", "img");
    endpoint.metadata.labels =
        std::collections::BTreeMap::from([("app".to_string(), "web".to_string())]);
    endpoint.spec.node_name = Some("agent-a".into());
    let created = admin.create(&endpoint, None).await.unwrap();
    let rev = created.metadata.create_revision;
    assert!(rev > 0);
    let mut other = pod("db-0", "img");
    other.metadata.labels =
        std::collections::BTreeMap::from([("app".to_string(), "db".to_string())]);
    other.spec.node_name = Some("agent-a".into());
    let other_created = admin.create(&other, None).await.unwrap();
    let service = Service {
        metadata: ObjectMeta {
            name: "web".into(),
            ..Default::default()
        },
        spec: ServiceSpec {
            selector: std::collections::BTreeMap::from([("app".to_string(), "web".to_string())]),
            ports: vec![ServicePort {
                name: "http".into(),
                port: 80,
                target_port: 8080,
                ..Default::default()
            }],
        },
        ..Default::default()
    };
    admin.create(&service, None).await.unwrap();
    let identity = ServiceIdentity::new("web").unwrap();
    let agent_a = c.client("agent-a");

    // No issuer installed: Unavailable, even for the endpoint agent.
    let err = agent_a
        .service_csr("web", "web-0", rev, &csr_pem("svc.web"))
        .await
        .unwrap_err();
    assert!(
        matches!(&err, ClientError::Unavailable(m) if m.contains("no Service CSR issuer")),
        "{err:?}"
    );

    // Install an issuer on its own CA; leaves verify under it.
    let now = SystemTime::now();
    let ca = Ca::generate("fleetr-ca", now, HOUR).unwrap();
    let trust = Trust::new(&[ca.cert().clone()]).unwrap();
    c.server
        .set_service_csr_issuer(Arc::new(ServiceCsrIssuer::new(ca)));

    // Wrong Node, admin and Node-role identities are denied; a
    // non-endpoint Pod, a missing Service and a missing Pod are
    // denied at authorization (the self-scope matches no agent).
    // None of them issues anything.
    for who in ["agent-b", "admin", "node-1"] {
        let err = c
            .client(who)
            .service_csr("web", "web-0", rev, &csr_pem("svc.web"))
            .await
            .unwrap_err();
        assert!(matches!(err, ClientError::Forbidden(_)), "{who}: {err:?}");
    }
    for (svc, pod_name, claimed) in [
        ("web", "db-0", other_created.metadata.create_revision),
        ("ghost", "web-0", rev),
        ("web", "ghost", rev),
    ] {
        let err = agent_a
            .service_csr(svc, pod_name, claimed, &csr_pem("svc.web"))
            .await
            .unwrap_err();
        assert!(
            matches!(err, ClientError::Forbidden(_)),
            "{svc}/{pod_name}: {err:?}"
        );
    }
    // A stale incarnation claim by the endpoint agent is denied,
    // and a malformed PEM body is a bad request.
    let err = agent_a
        .service_csr("web", "web-0", rev + 99, &csr_pem("svc.web"))
        .await
        .unwrap_err();
    assert!(matches!(err, ClientError::Forbidden(_)), "{err:?}");
    let err = agent_a
        .service_csr("web", "web-0", rev, "not pem")
        .await
        .unwrap_err();
    assert!(matches!(err, ClientError::BadRequest(_)), "{err:?}");
    assert!(c.server.service_csr_issued_serials(&identity).is_empty());

    // The stale-incarnation denial that reached the issuer core is
    // denial-audited under the service-csr verb.
    c.server.flush_denial_audit();
    let entries = admin.audit(&AuditFilter::default()).await.unwrap();
    let denial = entries
        .iter()
        .filter_map(|e| e.denial.as_ref().map(|d| (e, d)))
        .find(|(_, d)| d.verb == "service-csr")
        .expect("service-csr denial recorded");
    assert_eq!(denial.0.actor, "agent-a");
    assert_eq!(denial.1.kind.as_deref(), Some("Service"));
    assert_eq!(denial.1.name.as_deref(), Some("web"));
    assert_eq!(denial.1.reason, "stale pod incarnation");

    // Happy path: the CSR asks for another Service, the leaf names
    // the authorized Service, verifies as it, and its serial is
    // the one recorded for revocation.
    let before_ms = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let resp = agent_a
        .service_csr("web", "web-0", rev, &csr_pem("svc.evil"))
        .await
        .unwrap();
    assert_eq!(resp.identity, identity.to_string());
    assert_eq!(resp.serial.len(), 32);
    assert!(resp.serial.bytes().all(|b| b.is_ascii_hexdigit()));
    assert!(
        resp.not_after_ms >= before_ms + 3_590_000 && resp.not_after_ms <= before_ms + 3_610_000,
        "one-hour validity: {} vs {before_ms}",
        resp.not_after_ms
    );
    let cert = pem::parse(&resp.cert_pem).unwrap();
    assert_eq!(cert.tag(), "CERTIFICATE");
    let cert = rustls::pki_types::CertificateDer::from(cert.contents().to_vec());
    assert_eq!(fleetr_pki::service_identity_of(&cert).unwrap(), identity);
    trust
        .verify_service_server(&cert, &identity, SystemTime::now())
        .unwrap();
    let serial = u128::from_str_radix(&resp.serial, 16).unwrap();
    assert_eq!(c.server.service_csr_issued_serials(&identity), vec![serial]);

    // Enforce mode: the seeded policy grants the endpoint agent,
    // denies the wrong agent and the non-endpoint Pod, and
    // break-glass `admin` passes policy only to be refused by the
    // issuer core as a non-agent identity.
    c.server.set_rbac(
        fleetr_api::http::RbacMode::Enforce,
        fleetr_api::policy::PolicySnapshot::Ready {
            revision: 1,
            policy: fleetr_api::policy::seeded_policy(),
        },
    );
    for who in ["agent-b", "admin", "node-1"] {
        let err = c
            .client(who)
            .service_csr("web", "web-0", rev, &csr_pem("svc.web"))
            .await
            .unwrap_err();
        assert!(matches!(err, ClientError::Forbidden(_)), "{who}: {err:?}");
    }
    let err = agent_a
        .service_csr(
            "web",
            "db-0",
            other_created.metadata.create_revision,
            &csr_pem("svc.web"),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, ClientError::Forbidden(_)), "{err:?}");
    let resp = agent_a
        .service_csr("web", "web-0", rev, &csr_pem("svc.web"))
        .await
        .unwrap();
    assert_eq!(resp.identity, identity.to_string());
    assert_eq!(c.server.service_csr_issued_serials(&identity).len(), 2);
}
