//! Role/Binding resources, bootstrap seeding, escalation guard, and
//! bad-policy recovery (fleetr-api#80, docs/rbac.md sections 1, 5, 6):
//! policy is stored data, a binding change takes effect without restart,
//! and no stored policy can lock out `admin`.

use fleetr_api::api::{seeded_objects, Api, Audit, Error, EventType};
use fleetr_api::cluster::{Member, Out, RbacMode, Write};
use fleetr_api::http::{At, Client, ClientError, Server};
use fleetr_api::policy::{seeded_policy, PolicyKind, PolicySnapshot, Rule, Scope, Subject, Verb};
use fleetr_api::types::{
    Binding, BindingSpec, Container, Kind, Lease, ObjectMeta, Pod, PodSpec, Role, RoleSpec,
};
use fleetr_pki::{client_config, server_config, Ca};
use fleetr_raft::{Config, Role as RaftRole};
use fleetr_store::replica::{MemWal, Replica};
use fleetr_store::AuditQuery;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::net::TcpListener;

const HOUR: Duration = Duration::from_secs(3600);

fn meta(name: &str) -> ObjectMeta {
    ObjectMeta {
        name: name.into(),
        ..Default::default()
    }
}

fn rule(verbs: Vec<Verb>, kinds: Vec<PolicyKind>, scope: Scope) -> Rule {
    Rule {
        verbs,
        kinds,
        scope,
        history: false,
    }
}

fn role(name: &str, rules: Vec<Rule>) -> Role {
    Role {
        metadata: meta(name),
        spec: RoleSpec { rules },
    }
}

fn binding(name: &str, subject: &str, roles: Vec<&str>) -> Binding {
    Binding {
        metadata: meta(name),
        spec: BindingSpec {
            subject: Subject::Exact(subject.into()),
            roles: roles.into_iter().map(str::to_string).collect(),
        },
    }
}

fn pod(name: &str) -> Pod {
    Pod {
        metadata: meta(name),
        spec: PodSpec {
            containers: vec![Container {
                name: "main".into(),
                image: "img".into(),
                ..Default::default()
            }],
            ..Default::default()
        },
        ..Default::default()
    }
}

fn admin() -> Audit {
    Audit::new("admin", None)
}

#[test]
fn seeding_is_atomic_exactly_once_and_never_resurrected() {
    let mut api = Api::new();
    assert!(api.seed_policy(admin()).unwrap());
    // One revision for all four seeded objects.
    assert_eq!(api.current_revision(), 1);
    let (roles, _) = api.list::<Role>(None).unwrap();
    let (bindings, _) = api.list::<Binding>(None).unwrap();
    assert_eq!(
        roles
            .iter()
            .map(|r| r.metadata.name.as_str())
            .collect::<Vec<_>>(),
        ["agent", "node"]
    );
    assert_eq!(
        bindings
            .iter()
            .map(|b| b.metadata.name.as_str())
            .collect::<Vec<_>>(),
        ["agent-a", "node"]
    );
    // The snapshot built from stored objects is the seeded policy.
    match api.policy_snapshot().unwrap() {
        PolicySnapshot::Ready { revision, policy } => {
            assert_eq!(revision, 1);
            let mut seeded = seeded_policy();
            seeded.roles.sort_by(|a, b| a.name.cmp(&b.name));
            seeded.bindings.sort_by(|a, b| a.name.cmp(&b.name));
            assert_eq!(policy, seeded);
        }
        PolicySnapshot::Unready => panic!("snapshot must be ready after seeding"),
    }
    // Seeding again does nothing.
    assert!(!api.seed_policy(admin()).unwrap());
    assert_eq!(api.current_revision(), 1);

    // Delete a seeded binding: restart (here, seeding again) must not
    // resurrect it; the revocation stands.
    api.delete::<Binding>("agent-a", None, admin()).unwrap();
    assert!(!api.seed_policy(admin()).unwrap());
    assert!(matches!(
        api.get::<Binding>("agent-a", None),
        Err(Error::NotFound)
    ));

    // A non-empty store with no policy (pre-RBAC upgrade) is never
    // auto-seeded; admin applies policy by hand.
    let mut api = Api::new();
    api.create(pod("web"), admin()).unwrap();
    assert!(!api.seed_policy(admin()).unwrap());
    assert!(api.list::<Role>(None).unwrap().0.is_empty());
}

#[test]
fn role_binding_crud_watch_audit_and_time_travel() {
    let mut api = Api::new();
    let mut watch = api.watch(Some(Kind::Role), 0).unwrap();
    let created = api
        .create(
            role(
                "reader",
                vec![rule(vec![Verb::Get], vec![PolicyKind::Pod], Scope::All)],
            ),
            admin(),
        )
        .unwrap();
    let rev = created.metadata.resource_version;
    api.create(binding("alice", "alice", vec!["reader"]), admin())
        .unwrap();

    // Watch delivers the Role write; audit records it; time travel reads it.
    let events = api.poll(&mut watch).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, Some(Kind::Role));
    assert_eq!(events[0].event_type, EventType::Put);
    let records = api
        .audit(&AuditQuery {
            key_prefix: b"Role/".to_vec(),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].actor, "admin");
    let at = api.get::<Role>("reader", Some(rev)).unwrap();
    assert_eq!(at.spec.rules.len(), 1);

    // Pattern subjects are rejected on stored writes, even by admin; only
    // the seeding system write creates one (seeded_objects carries it).
    let (_, seeded_bindings) = seeded_objects();
    assert!(seeded_bindings
        .iter()
        .any(|b| matches!(b.spec.subject, Subject::Pattern(_))));
    let mut pattern = binding("nodes", "x", vec!["reader"]);
    pattern.spec.subject = Subject::Pattern(Subject::NODE_PATTERN.into());
    assert!(matches!(
        api.create(pattern, admin()),
        Err(Error::Invalid(_))
    ));

    // dependsOn a Role is rejected: policy objects have no readiness.
    let mut dependent = pod("dependent");
    dependent.metadata.depends_on = vec![fleetr_api::types::DependsOn {
        kind: Kind::Role,
        name: "reader".into(),
        condition: fleetr_api::types::Condition::Ready,
    }];
    assert!(matches!(
        api.create(dependent, admin()),
        Err(Error::Invalid(_))
    ));

    // Invalid rules are rejected at write time, never stored.
    let bad = role(
        "bad",
        vec![rule(
            vec![Verb::List],
            vec![PolicyKind::Pod],
            Scope::SelfScope,
        )],
    );
    assert!(matches!(api.create(bad, admin()), Err(Error::Invalid(_))));
    assert!(matches!(api.get::<Role>("bad", None), Err(Error::NotFound)));
}

struct Local {
    ca: Ca,
    addr: std::net::SocketAddr,
    server: Arc<Server>,
}

async fn start_local(api: Api) -> Local {
    let now = SystemTime::now();
    let ca = Ca::generate("fleetr-ca", now, HOUR).unwrap();
    let leaf = ca.issue("api-1", now, HOUR).unwrap();
    let tls = Arc::new(server_config(ca.cert(), &leaf).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Server::new(api);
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

/// Fresh cluster: seed, enforce from stored policy. A bad policy that
/// denies everyone else (including shadowing `cluster-admin` and binding
/// `admin`) leaves `admin` able to repair, and the repaired binding
/// takes effect without restart.
#[tokio::test]
async fn bad_policy_recovery_and_binding_change_without_restart() {
    let mut api = Api::new();
    assert!(api.seed_policy(admin()).unwrap());
    api.create(pod("web"), admin()).unwrap();
    let c = start_local(api).await;
    c.server.set_rbac_from_store(RbacMode::Enforce);
    let admin_client = c.client("admin");
    let alice = c.client("alice");

    // Seeded policy is live: node-3 reads, unknown alice does not.
    assert!(c.client("node-3").list::<Pod>(At::Latest).await.is_ok());
    assert!(forbidden(alice.get::<Pod>("web", At::Latest).await).contains("no matching rule"));

    // Admin creates the first additional Role/Binding; alice can read at
    // once, with no restart and no snapshot reinstall.
    admin_client
        .create(
            &role(
                "reader",
                vec![rule(vec![Verb::Get], vec![PolicyKind::Pod], Scope::All)],
            ),
            None,
        )
        .await
        .unwrap();
    admin_client
        .create(&binding("alice", "alice", vec!["reader"]), None)
        .await
        .unwrap();
    assert!(alice.get::<Pod>("web", At::Latest).await.is_ok());

    // Bad policy: shadow cluster-admin with an empty role, bind admin and
    // alice to it, delete the seeded bindings. Everyone else is denied;
    // admin's break-glass grant is code, not data, and still works.
    admin_client
        .create(&role("cluster-admin", vec![]), None)
        .await
        .unwrap();
    admin_client
        .create(&binding("admin", "admin", vec!["cluster-admin"]), None)
        .await
        .unwrap();
    let alice_binding = admin_client
        .get::<Binding>("alice", At::Latest)
        .await
        .unwrap();
    admin_client
        .delete::<Binding>("alice", Some(alice_binding.metadata.resource_version), None)
        .await
        .unwrap();
    admin_client
        .create(&binding("alice", "alice", vec!["cluster-admin"]), None)
        .await
        .unwrap();
    assert!(forbidden(alice.get::<Pod>("web", At::Latest).await).contains("no matching rule"));
    assert!(admin_client.get::<Pod>("web", At::Latest).await.is_ok());
    assert!(admin_client.list::<Role>(At::Latest).await.is_ok());

    // Recovery through the normal API: fix alice's binding, effective
    // immediately.
    let bad = admin_client
        .get::<Binding>("alice", At::Latest)
        .await
        .unwrap();
    admin_client
        .update(
            &Binding {
                metadata: ObjectMeta {
                    resource_version: bad.metadata.resource_version,
                    ..meta("alice")
                },
                spec: BindingSpec {
                    subject: Subject::Exact("alice".into()),
                    roles: vec!["reader".into()],
                },
            },
            None,
        )
        .await
        .unwrap();
    assert!(alice.get::<Pod>("web", At::Latest).await.is_ok());
}

/// Escalation guard over HTTP: alice may write policy but may not grant
/// what she does not hold; shrink-only updates and deletes need no
/// containment; pattern subjects are rejected for everyone.
#[tokio::test]
async fn escalation_guard_over_http() {
    let mut api = Api::new();
    assert!(api.seed_policy(admin()).unwrap());
    let c = start_local(api).await;
    c.server.set_rbac_from_store(RbacMode::Enforce);
    let admin_client = c.client("admin");
    let alice = c.client("alice");

    // Alice holds policy-write verbs only.
    admin_client
        .create(
            &role(
                "policy-writer",
                vec![rule(
                    vec![
                        Verb::Create,
                        Verb::Update,
                        Verb::Delete,
                        Verb::Get,
                        Verb::List,
                    ],
                    vec![PolicyKind::Role, PolicyKind::Binding],
                    Scope::All,
                )],
            ),
            None,
        )
        .await
        .unwrap();
    admin_client
        .create(&binding("alice", "alice", vec!["policy-writer"]), None)
        .await
        .unwrap();
    admin_client
        .create(
            &role(
                "reader",
                vec![rule(
                    vec![Verb::Get],
                    vec![PolicyKind::Pod, PolicyKind::Node],
                    Scope::All,
                )],
            ),
            None,
        )
        .await
        .unwrap();

    // Granting get Pod, which alice does not hold, is denied — both by
    // creating a Role with it and by binding bob to the reader role.
    let msg = forbidden(
        alice
            .create(
                &role(
                    "sneaky",
                    vec![rule(vec![Verb::Get], vec![PolicyKind::Pod], Scope::All)],
                ),
                None,
            )
            .await,
    );
    assert!(msg.contains("escalation guard"), "{msg}");
    let msg = forbidden(
        alice
            .create(&binding("bob", "bob", vec!["reader"]), None)
            .await,
    );
    assert!(msg.contains("escalation guard"), "{msg}");

    // Granting what she holds is allowed.
    alice
        .create(
            &role(
                "policy-reader",
                vec![rule(
                    vec![Verb::Get, Verb::List],
                    vec![PolicyKind::Role],
                    Scope::All,
                )],
            ),
            None,
        )
        .await
        .unwrap();

    // Shrink-only update of a role she could not have created: allowed.
    let reader = alice.get::<Role>("reader", At::Latest).await.unwrap();
    alice
        .update(
            &Role {
                metadata: ObjectMeta {
                    resource_version: reader.metadata.resource_version,
                    ..meta("reader")
                },
                spec: RoleSpec {
                    rules: vec![rule(vec![Verb::Get], vec![PolicyKind::Pod], Scope::All)],
                },
            },
            None,
        )
        .await
        .unwrap();
    // Widening it back is not shrink-only and not contained: denied.
    let reader = alice.get::<Role>("reader", At::Latest).await.unwrap();
    let msg = forbidden(
        alice
            .update(
                &Role {
                    metadata: ObjectMeta {
                        resource_version: reader.metadata.resource_version,
                        ..meta("reader")
                    },
                    spec: RoleSpec {
                        rules: vec![rule(
                            vec![Verb::Get],
                            vec![PolicyKind::Pod, PolicyKind::Node],
                            Scope::All,
                        )],
                    },
                },
                None,
            )
            .await,
    );
    assert!(msg.contains("escalation guard"), "{msg}");

    // Plain delete needs no containment.
    let reader = alice.get::<Role>("reader", At::Latest).await.unwrap();
    alice
        .delete::<Role>("reader", Some(reader.metadata.resource_version), None)
        .await
        .unwrap();

    // Pattern subjects are rejected on stored writes, including admin's.
    let mut pattern = binding("nodes2", "x", vec!["policy-writer"]);
    pattern.spec.subject = Subject::Pattern(Subject::NODE_PATTERN.into());
    assert!(matches!(
        admin_client.create(&pattern, None).await,
        Err(ClientError::Api(Error::Invalid(_)))
    ));
}

// Cluster: leader seeding proposal, store-backed leader evaluation, and
// the escalation guard on forwarded writes.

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
            .find(|m| m.replica().node().role() == RaftRole::Leader)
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

#[test]
fn cluster_seeding_and_store_backed_leader_evaluation() {
    let mut net = Members::new();
    net.pump(50);
    let leader = net.leader();
    let follower = (1..=3).find(|id| *id != leader).unwrap();

    // Every member may be asked to seed; only the leader proposes, and
    // the seed lands atomically on all replicas.
    for id in 1..=3 {
        let out = net
            .members
            .get_mut(&id)
            .unwrap()
            .seed_policy_if_empty(&admin(), 0)
            .unwrap();
        net.absorb(out);
    }
    net.pump(30);
    for m in net.members.values() {
        assert_eq!(m.store().current_revision(), 1);
    }
    // Asking again proposes nothing: revision stays 1.
    let out = net
        .members
        .get_mut(&leader)
        .unwrap()
        .seed_policy_if_empty(&admin(), 0)
        .unwrap();
    net.absorb(out);
    net.pump(10);
    assert_eq!(
        net.members.get(&leader).unwrap().store().current_revision(),
        1
    );

    for m in net.members.values_mut() {
        m.set_rbac_from_store(RbacMode::Enforce);
    }
    let lease = |actor: &str, name: &str| {
        let mut l = Lease::default();
        l.metadata.name = name.into();
        Write::put(l, Audit::new(actor, None), 0).unwrap()
    };
    // Unknown alice is denied by the leader against stored policy.
    assert!(matches!(
        net.submit(follower, lease("alice", "a")),
        Err(Error::Forbidden(_))
    ));
    // Admin grants alice create Lease through stored Role/Binding writes;
    // the next forwarded write is allowed with no restart.
    assert!(net
        .submit(
            follower,
            Write::put(
                role(
                    "lease-writer",
                    vec![rule(
                        vec![Verb::Create],
                        vec![PolicyKind::Lease],
                        Scope::All
                    )],
                ),
                admin(),
                0,
            )
            .unwrap(),
        )
        .is_ok());
    assert!(net
        .submit(
            follower,
            Write::put(binding("alice", "alice", vec!["lease-writer"]), admin(), 0).unwrap(),
        )
        .is_ok());
    assert!(net.submit(follower, lease("alice", "a")).is_ok());

    // Escalation guard at the leader: alice may create Roles (grant her
    // that first) but not grant get Pod, which she does not hold.
    assert!(net
        .submit(
            follower,
            Write::put(
                role(
                    "role-writer",
                    vec![rule(vec![Verb::Create], vec![PolicyKind::Role], Scope::All)],
                ),
                admin(),
                0,
            )
            .unwrap(),
        )
        .is_ok());
    let alice_binding = {
        let kv = net
            .members
            .get(&leader)
            .unwrap()
            .store()
            .get(b"Binding/alice", None)
            .unwrap()
            .unwrap();
        let mut b: Binding =
            fleetr_api::types::from_json(std::str::from_utf8(&kv.value).unwrap()).unwrap();
        b.metadata.resource_version = kv.mod_rev;
        b.spec.roles.push("role-writer".into());
        b
    };
    assert!(net
        .submit(follower, Write::put(alice_binding, admin(), 0).unwrap())
        .is_ok());
    match net.submit(
        follower,
        Write::put(
            role(
                "sneaky",
                vec![rule(vec![Verb::Get], vec![PolicyKind::Pod], Scope::All)],
            ),
            Audit::new("alice", None),
            0,
        )
        .unwrap(),
    ) {
        Err(Error::Forbidden(msg)) => assert!(msg.contains("escalation guard"), "{msg}"),
        other => panic!("expected escalation denial, got {other:?}"),
    }
}
