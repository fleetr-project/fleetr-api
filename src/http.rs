//! HTTPS transport for [`Api`] with mutual TLS (hyper + rustls).
//!
//! This is the I/O shell around the sans-IO [`Api`]. Every client must present a certificate
//! issued by the fleetr built-in CA (see `fleetr_pki::server_config`); the certificate's
//! subject common name becomes the audit actor of the client's writes.
//!
//! Routes (JSON bodies; `Kind` is `Node`, `Pod`, `Deployment`, `Service`, `Ingress`, `Lease`, `Volume` or `VolumeClaim`):
//! - `POST /v1/{Kind}` create, `PUT /v1/{Kind}/{name}` update,
//!   `DELETE /v1/{Kind}/{name}[?rv=N]` delete. Header `x-fleetr-reason` is the audit reason.
//! - `POST /v1/Pod/{name}/bind` with a [`BindRequest`] body
//!   (`{"nodeName":..,"expectedPodVersion":..,"expectedNodeVersion":..}`) binds the Pod to
//!   the Node atomically and returns the bound Pod. Both versions are CAS preconditions; a
//!   second bind from the same snapshot (same Pod or another Pod to the same Node), or a
//!   bind of a Pod that already has a `nodeName`, answers 409 `Conflict` with the version
//!   that mismatched, and a missing Pod or Node 404. Only Pods can be bound (any other kind
//!   has no such route and answers 400). A replicated server submits one two-key CAS
//!   `Write` (see `cluster`), applied exactly once under a duplicated Forward.
//!   Header `x-fleetr-reason` is the audit reason, as for every write.
//! - `POST /v1/Pod/{name}/csr` with a [`PodCsrRequest`] body
//!   (`{"createRevision":..,"csrPem":..}`) signs a Pod leaf certificate
//!   for the Pod incarnation the caller claims, returning a
//!   [`PodCsrResponse`] (`{"identity":..,"serial":..,"certPem":..,"notAfterMs":..}`,
//!   serial as 32 hex digits). Only the agent of the Node the Pod is
//!   bound to may ask, and only for the Pod's current incarnation
//!   (fleetr-api#153, see [`crate::pod_csr`]): the identity the CSR
//!   requested is ignored and the authorized
//!   `pod.<name>.r<createRevision>` identity is stamped, valid one
//!   hour. A Pod bound to another Node, a stale incarnation claim and
//!   a non-agent identity are 403 (and denial-audited when they reach
//!   the issuer core), a malformed CSR or PEM body is 400, an
//!   incarnation already holding the maximum unexpired leaves is 429
//!   (not denial-audited), and a
//!   missing Pod is 404 when the request is otherwise authorized to
//!   reach the core (the authorization layers deny a missing Pod to a
//!   self-scoped agent first, as for Pod status). The issuer is
//!   host-installed ([`Server::set_pod_csr_issuer`]); without one the
//!   route answers `Unavailable` (503), and the host does not install
//!   one yet, so no Pod leaf is issued for real traffic (the
//!   precondition in fleetr-pki's `docs/pod-mtls.md`). Issued serials
//!   are recorded in memory on the issuing member for revocation
//!   ([`Server::pod_csr_issued_serials`]).
//! - `POST /v1/Service/{name}/csr` with a [`ServiceCsrRequest`] body
//!   (`{"podName":..,"createRevision":..,"csrPem":..}`) signs a Service
//!   leaf certificate for `svc.<name>`, returning a
//!   [`ServiceCsrResponse`] of the same shape as [`PodCsrResponse`].
//!   Only the agent of the Node the named endpoint Pod incarnation is
//!   bound to may ask, and only when the Service selector designates
//!   that Pod an endpoint (fleetr-api#159, see [`crate::service_csr`]
//!   for the policy, including why readiness is not required): the
//!   identity the CSR requested is ignored and the authorized
//!   `svc.<name>` identity is stamped, valid one hour. A Pod bound to
//!   another Node, a stale incarnation claim, a Pod the selector does
//!   not designate and a non-agent identity are 403 (and
//!   denial-audited when they reach the issuer core), a malformed CSR
//!   or PEM body is 400, an endpoint incarnation already holding the
//!   maximum unexpired leaves for the Service is 429 (not
//!   denial-audited), and a missing Service or Pod is 404 when the
//!   request is otherwise authorized to reach the core (the
//!   authorization layers deny a missing Service or endpoint first).
//!   The issuer is host-installed
//!   ([`Server::set_service_csr_issuer`]); without one the route
//!   answers `Unavailable` (503), and the host does not install one
//!   yet, so no Service leaf is issued for real traffic. Issued
//!   serials are recorded in memory on the issuing member for
//!   revocation ([`Server::service_csr_issued_serials`]).
//! - `GET /v1/{Kind}/{name}` get, `GET /v1/{Kind}` list as `{"items":[..],"revision":N}`;
//!   both take `?rev=N` or `?time=MS` (ms since the Unix epoch) for time travel.
//! - `GET /v1/watch?from=N[&kind=Kind]` streams one JSON [`WatchLine`] per line.
//! - `POST /v1/audit` with an [`AuditFilter`] body returns `[AuditEntry]`.
//! - `GET /v1/Pod/{name}/logs[?since_ms=N][&until_ms=N][&label=k%3Dv]...` returns
//!   `{"logs": "..."}`: the Pod's container output, fetched from the agent of the Node
//!   the Pod is bound to. The fetch itself is the host-installed [`LogFetcher`]
//!   ([`Server::set_log_fetcher`]; this crate cannot dial agents); without one the route
//!   answers `Unavailable` (503). The agent's address is `Node.status.logAddress`, which
//!   the agent registers itself. Without query parameters an unknown Pod is 404; with a
//!   [`LogQuery`] (time range and/or label selector, fleetr#145) an unknown Pod is a
//!   historical query: every Node with a registered log address is asked for its stored
//!   logs of that Pod and the matches are concatenated in Node-name order, empty when
//!   nothing matches (a deleted Pod's stored logs stay reachable this way). An
//!   unscheduled Pod, a Node with no registered log address, and a failed fetch
//!   (agent unreachable, logs already reclaimed) are distinct `Unavailable` messages.
//! - `POST /v1/plan` with a [`PlanRequest`] body returns a [`PlanResponse`]: what the
//!   controllers would do if the proposed objects were applied. Strictly read-only: it
//!   writes nothing and adds no audit entry. The plan is computed by the [`Planner`] the
//!   host installs with [`Server::set_planner`] (this crate cannot depend on `fleetr-ctrl`,
//!   which owns the planning logic); without one the route answers `Unavailable` (503),
//!   and that check comes before body validation.
//!   The snapshot is read at a single revision (a linearizable read point on a replicated
//!   server), returned as `revision`.
//! - `GET /v1/metrics[?window_ms=N]` returns a [`MetricsReport`]: per-Pod and per-Node
//!   usage over the trailing window (default 60s, 1s..=1h), for `ctl top` (fleetr#147).
//!   The report is computed by the host-installed [`MetricsFetcher`]
//!   ([`Server::set_metrics_fetcher`]; this crate cannot dial agents), which receives
//!   every Node's name and registered log address (`Node.status.logAddress`, `None`
//!   when unregistered) sorted by name, plus the [`MetricsQuery`]. Without a fetcher,
//!   or when the fetcher fails, the route answers `Unavailable` (503), never an empty
//!   report: a Node the fetcher could not reach belongs in the report's `unavailable`
//!   list, and a sample too old to trust is flagged `stale`, so missing data is never
//!   silently presented as zero usage.
//! - `GET /healthz` returns 200 with
//!   `{"status":"ok","revision":N,"acceptErrors":{"count":M}}`, where `N` is the local
//!   store revision and `acceptErrors` reports the accept failures recorded by
//!   [`Server::serve_with`] (fleetr-api#151): `count` since startup, plus `lastKind`
//!   and `lastMessage` when an accept has failed. This is liveness only: it means the
//!   process accepts and answers requests. It does not report readiness (leader known,
//!   applied index caught up), so a follower without a leader still returns 200, and
//!   accept errors are reporting only, not a readiness gate: health stays 200 while
//!   serving however many accepts have failed. It reads only the local store and never
//!   starts a Raft ReadIndex round, so `N` may lag the leader on a replicated server.
//!   Probes pass through the same mutual TLS as every other route and need a client
//!   certificate; there is no unauthenticated listener.
//!
//! Errors carry a JSON [`ClientError`] body.
//!
//! Every answered request is counted in the bounded request counters
//! ([`Server::request_metrics`], fleetr-api#147): by route template and
//! status class, with a fixed-bucket latency summary, including
//! auth/RBAC denials, bad-request rejections and unmatched paths (one
//! `unmatched` entry). Observation only: no route serves them and no
//! response changes; ingesting them into fleetr-metrics is the
//! integration binary's job. A watch is counted when its stream opens
//! (status and time to first response), not for the stream's lifetime.
//!
//! # Authorization
//!
//! The certificate identity (subject CN) selects a coarse [`Role`], and the
//! server refuses what the role does not need with 403 [`ClientError::Forbidden`] before the
//! request reaches the [`Api`], so a denied request writes nothing and leaves no audit entry.
//! The host may install an identity-to-role map with [`Server::set_identity_roles`]: a
//! configured identity gets exactly its configured role, so a deployment can rename the
//! admin/agent identities or add another agent identity without recompiling. Identities
//! the map does not name keep the built-in defaults ([`role_of`]): exactly `admin` is
//! [`Role::Admin`]; `node-<digits>` is [`Role::Node`] (a server member, whose control loop
//! runs the controllers); every other identity (`agent-a` in dev, with or without an
//! `agent-` prefix) is [`Role::Agent`]. An empty identity has no access, configured or not,
//! and with no map installed behaviour is exactly the defaults.
//! Default matrix (`authorize`):
//!
//! | | Admin | Node | Agent |
//! |---|---|---|---|
//! | read (get/list, latest) | all kinds | all kinds | Node, Pod, Deployment, Service, Ingress, Lease |
//! | `?rev=` / `?time=` reads, watch, audit, plan, metrics | yes | no | no |
//! | create | all kinds | Pod | its own Node and Lease (name = identity) |
//! | update (spec path) | all kinds | Pod, Node | its own Node (capacity only) and Lease |
//! | `PUT .../status` | all kinds | Pod, Node, Deployment, Service, Volume | Pods bound to its own Node, its own Node |
//! | delete | all kinds | Pod | no |
//! | `POST /v1/Pod/{name}/bind` | yes | yes | no |
//! | `GET /v1/Pod/{name}/logs` | yes | no | no |
//! | `POST /v1/Pod/{name}/csr` | no | no | Pods bound to its own Node |
//! | `POST /v1/Service/{name}/csr` | no | no | endpoint Pod incarnations bound to its own Node |
//!
//! Two fields are narrower than their rows: a Node's `status.podCidr` and a Service's
//! `status.clusterIp` (the addresses the controller allocated) are server-owned, so only
//! Admin/Node-role status writes may set them. An Agent's status write to its own Node
//! still lands `ready`/`logAddress`, but its submitted `podCidr` is ignored and the stored
//! slice carried over (see the field-ownership docs in `api`), so an agent can neither
//! forge nor erase its slice or a cluster IP. An Agent reads Services and Ingresses (the
//! proxy, DNS and Ingress children route and resolve from them) but never writes one.
//!
//! The Node row follows what the control loop in `fleetr/src/server.rs` does today (list
//! Deployments/Pods/Nodes, create/delete Pods, bind via a Pod update or the bind route, mark a Node not ready).
//! The Agent row follows `fleetr/src/agent.rs`: it reads its Node and lists Pods, registers
//! its Node (create), updates its capacity through the spec route, and reports Pod status.
//! It never watches, deletes or time-travels. Authorization is enforced on the HTTP layer
//! only: the local (non-HTTP) [`Api`] is called by in-process code, which is trusted.
//!
//! The verb matrix itself is server configuration too (fleetr-api#137): the host may
//! install a [`VerbMatrix`] with [`Server::set_verb_matrix`], granting or denying a
//! whole verb ([`MatrixVerb`]: read, history, watch, plan, audit, metrics, logs,
//! bind, create, update, status, delete, health, pod-csr, service-csr) per
//! role. `pod-csr` and `service-csr` are the verbs whose guardrail admits no
//! Admin/Node exception: only an Agent, and only for a Pod (or, for a
//! Service leaf, an endpoint Pod incarnation) bound to its identity, may
//! request a leaf, so granting either verb to another role still issues
//! nothing (the issuer cores refuse a non-agent identity as well). The default matrix is
//! exactly the table above, so with nothing installed decisions are unchanged. A
//! granted verb is necessary, not sufficient: the kind and self-scope guardrails
//! above still apply (an Agent granted `delete` may delete only its own Node/Lease;
//! an Agent granted `history` still reads only its readable kinds). A matrix that
//! would lock everyone out is rejected when constructed ([`VerbMatrix::new`],
//! [`VerbMatrix::from_names`]), never silently applied. Full RBAC (bindings as
//! resources, per-object rules, the policy path below) remains the way to express
//! finer grants, and in [`RbacMode::Enforce`] it replaces this matrix entirely.
//! An Agent's Pod status write is checked against the stored Pod: it lands only when
//! `spec.node_name` is exactly the Agent identity, so a missing or unbound Pod is denied
//! to Agents (fleetr-api#100). Likewise an Agent's spec-route update of its own Node
//! is checked against the stored Node: registration (`POST`) sets the spec, but an
//! update (`PUT`) lands only when the submitted spec differs from the stored spec
//! at most in `capacity` (fleetr-api#135, so a changed configured capacity lands),
//! so a missing Node or a changed `unschedulable` is denied to Agents
//! (fleetr-api#133); Admin/Node roles are unaffected. Both checks
//! read the local store, which on a replicated server may lag the leader (see
//! [`Server::read`]), so a just-registered Node or a just-changed spec may briefly
//! deny a legitimate renewal until the replica catches up; in [`RbacMode::Enforce`]
//! the same self-scope is also a policy rule and the leader re-evaluates forwarded
//! writes against its stored object, and in log-only mode the policy evaluation
//! records the same denial as would-deny.
//!
//! RBAC (fleetr-api#79, docs/rbac.md): every routable request is also
//! evaluated against a policy snapshot ([`crate::policy`]) at this choke
//! point. The default mode is log-only ([`RbacMode::LogOnly`]): the matrix
//! above stays authoritative and would-deny decisions are recorded
//! ([`Server::rbac_would_deny`]) for comparison, so existing clusters keep
//! working until startup seeds policy and turns enforcement on
//! (fleetr#138); Role/Binding resources, seeding, store-backed snapshots
//! ([`Server::set_rbac_from_store`]), and the escalation guard landed in
//! fleetr-api#80. In
//! [`RbacMode::Enforce`] the policy decision replaces the matrix: denials
//! are 403 with the design doc's stable message, an unready snapshot
//! denies every non-`admin` identity fail-closed, watches are re-checked
//! when the snapshot changes, and forwarded writes are re-evaluated
//! authoritatively at the leader (see `cluster`), including the
//! server-owned status field decision. On a replicated server the HTTP
//! check of a write verb is advisory only (design doc section 3): a
//! stale snapshot here must neither resurrect a revoked write nor deny a
//! just-granted one, so would-deny writes are recorded and forwarded for
//! the leader to decide; reads, watch, logs, plan, audit, metrics,
//! pod-csr and service-csr still deny locally (the CSR routes sign on
//! this member, so there is no leader write to defer to; the issuer
//! cores re-check the binding and incarnation against a linearizable
//! read). The host installs mode and snapshot with
//! [`Server::set_rbac`], or store-backed evaluation with
//! [`Server::set_rbac_from_store`]; the default snapshot is the seeded
//! policy of design doc section 5. Role/Binding writes additionally pass
//! the escalation guard (design doc section 1): locally here, at the
//! leader on a replicated server.
//!
//! Two modes. [`Server::new`] serves one local [`Api`]. [`Server::replicated`] serves a
//! cluster [`Member`](crate::cluster::Member): writes go through `Member::submit` and the
//! handler waits for the replicated outcome; reads of the latest state wait for a
//! linearizable read point; reads at a revision or time, watches and audit use the local
//! replica store. The host drives the member with [`Server::tick`] and
//! [`Server::deliver`] and sends the envelopes that arrive on the outbox channel, so this
//! module still opens no peer sockets.

use crate::api::{
    merge_update, Api, Audit, DenialInfo, Error, Event, Reader, Resource, UpdateKind, Watch,
};
use crate::cluster::{Envelope, Host, Out, ReqId, Write};
use crate::pod_csr::{PodCsrError, PodCsrIssuer};
use crate::policy::{
    escalation_denial, evaluate, may_set_server_owned_field, seeded_policy, Decision, Denial,
    DenialCoalescer, DenialRecord, PolicyKind, PolicySnapshot, PolicyWrite,
    Request as PolicyRequest, Verb,
};
use crate::service_csr::{is_service_endpoint, ServiceCsrError, ServiceCsrIssuer};

pub use crate::cluster::RbacMode;
use crate::request_metrics::RequestRecorder;
pub use crate::request_metrics::{
    LatencyBucket, RequestMetrics, RouteMetrics, LATENCY_BUCKET_BOUNDS, UNMATCHED_ROUTE,
};
use crate::types::{
    to_canonical_json, Binding as BindingObj, Deployment, Ingress, Kind, Lease, Node, Pod,
    Role as RoleObj, Service, Volume, VolumeClaim,
};
use bytes::Bytes;
use fleetr_store::{AuditOp, AuditQuery, Revision, Store};
use http_body::{Body, Frame};
use http_body_util::{combinators::BoxBody, BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ServerConfig};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch, Semaphore};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const REASON_HEADER: &str = "x-fleetr-reason";
/// Largest accepted request body.
const MAX_BODY: usize = 4 << 20;

/// Every failure a client can see.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClientError {
    /// The Api refused the operation.
    Api(Error),
    /// The request was malformed (unknown route, bad JSON, bad parameter).
    BadRequest(String),
    /// Connection, TLS or protocol failure (never sent by the server).
    Transport(String),
    /// The request did not complete within the client's per-request timeout
    /// (never sent by the server). The request may still have been applied:
    /// read before retrying a write.
    Timeout(Duration),
    /// A replicated server could not complete the request in time, e.g. no leader or no
    /// quorum. The request may still apply later; read before retrying a write.
    Unavailable(String),
    /// The client's certificate identity may not perform this operation (HTTP 403).
    Forbidden(String),
    /// The requester is authorized but too frequent (HTTP 429), e.g. a
    /// Pod incarnation already holds the maximum unexpired leaves.
    /// Retry after the stated condition clears; not a denial.
    TooManyRequests(String),
}

/// One line of a watch stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WatchLine {
    Event(Event),
    /// The watch ended, e.g. `TooOld` after a compaction: re-list and watch again.
    Error(ClientError),
}

/// Audit query; every set condition must hold.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditFilter {
    /// Object key prefix, e.g. `Pod/` or `Pod/web`.
    pub prefix: String,
    pub actor: Option<String>,
    pub from_rev: Option<Revision>,
    pub to_rev: Option<Revision>,
}

/// One audit record as sent over the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub revision: Revision,
    pub key: String,
    pub delete: bool,
    pub actor: String,
    pub reason: Option<String>,
    pub time_ms: u64,
    /// Set exactly for a denial record (fleetr#139): what was refused.
    /// `actor` is the denied identity and `key` mirrors its kind/name.
    #[serde(default)]
    pub denial: Option<DenialInfo>,
}

#[derive(Serialize, Deserialize)]
struct List<T> {
    items: Vec<T>,
    revision: Revision,
}

#[derive(Serialize, Deserialize)]
struct Deleted {
    revision: Revision,
}

/// Which state a read targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum At {
    Latest,
    Revision(Revision),
    /// Wall-clock ms since the Unix epoch.
    TimeMs(u64),
}

/// How long a replicated write or linearizable read waits for the cluster.
const CLUSTER_TIMEOUT: Duration = Duration::from_secs(10);
/// Default per-request client timeout. It must exceed [`CLUSTER_TIMEOUT`]: the server answers a
/// write that cannot reach quorum with `Unavailable` after 10s, and a shorter client timeout
/// would report failure for a write that the cluster may still apply. 30s leaves room for
/// connect and TLS handshake on top of that.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// A replicated member plus the requests waiting on it.
struct Replicated {
    host: Box<dyn Host>,
    outbox: mpsc::UnboundedSender<Envelope>,
    writes: BTreeMap<ReqId, oneshot::Sender<Result<Revision, Error>>>,
    reads: BTreeMap<ReqId, oneshot::Sender<Result<Revision, Error>>>,
}

impl Replicated {
    /// Forward a call's messages to the host's outbox and wake the requests it finished.
    fn settle(&mut self, out: Out) {
        for env in out.messages {
            // A closed outbox means the host is shutting down; the requests time out.
            let _ = self.outbox.send(env);
        }
        for (req, result) in out.writes {
            if let Some(tx) = self.writes.remove(&req) {
                let _ = tx.send(result);
            }
        }
        for (req, result) in out.reads {
            if let Some(tx) = self.reads.remove(&req) {
                let _ = tx.send(result);
            }
        }
    }
}

enum Core {
    Local(Api),
    Replicated(Replicated),
}

impl Core {
    fn store(&self) -> &Store {
        match self {
            Core::Local(api) => api.store(),
            Core::Replicated(r) => r.host.store(),
        }
    }
}

/// Default cap on concurrent connections (see [`ServeLimits::max_connections`]). A cluster's
/// clients are nodes, controllers and CLIs plus one connection per watch, so a few hundred is
/// generous while still far below typical fd limits (1024+).
pub const DEFAULT_MAX_CONNECTIONS: usize = 256;

/// Default cap on connections still in the TLS handshake (see
/// [`ServeLimits::max_handshakes`]). Handshakes are short and mostly unauthenticated, so this
/// is far smaller than the connection cap: 64 concurrent handshakes is ample for a cluster
/// reconnecting at once, while a silent peer can only ever occupy this pool, never the
/// authenticated connection cap.
pub const DEFAULT_MAX_HANDSHAKES: usize = 64;

/// Default time a client has to finish the TLS handshake. A healthy mutual-TLS handshake on a
/// LAN takes milliseconds; 10s tolerates a loaded node without letting a silent peer hold an
/// fd and a task forever.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Default time a connection may wait for the next request's headers, which also bounds idle
/// keep-alive connections. A client pools one idle connection between requests (and opens
/// one per watch), so 30s idle is ample. A running watch stream is a response in flight, not a pending request, and is not
/// affected.
pub const DEFAULT_HEADER_TIMEOUT: Duration = Duration::from_secs(30);

/// Base pause after a failed `accept()` before trying again, so a persistent error (for
/// example EMFILE) cannot spin the loop at 100% CPU. 50ms is long enough to shed a hot loop
/// and short enough to recover almost immediately once fds free up. Consecutive errors double
/// the pause up to [`ACCEPT_BACKOFF_MAX`]; a successful accept resets it to this base.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(50);

/// Cap on the exponential accept-error backoff: a persistent failure retries at most this
/// often, while recovery after the cause clears is delayed by at most this long.
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_secs(5);

/// Delay before retrying `accept()` after `consecutive_errors` failures in a row (the first
/// error waits [`ACCEPT_BACKOFF`], each further error doubles it, capped at
/// [`ACCEPT_BACKOFF_MAX`]). A successful accept resets the caller's count to zero, so the
/// next error starts from the base again.
fn accept_backoff(consecutive_errors: u32) -> Duration {
    let doublings = consecutive_errors.saturating_sub(1).min(16);
    ACCEPT_BACKOFF
        .saturating_mul(1u32 << doublings)
        .min(ACCEPT_BACKOFF_MAX)
}

/// Attempts a blind (no-precondition) replicated delete makes before surfacing
/// `Conflict`: each attempt re-reads the stored version and CAS-deletes at it, so a
/// write landing between the read and the delete only costs one attempt. Bounded so
/// a hot object cannot spin the delete forever; a delete with an explicit
/// precondition never retries (its caller asked for exactly that version).
const BLIND_DELETE_ATTEMPTS: u32 = 3;

/// Run one blind-delete `attempt` (read the current version, CAS-delete at it),
/// retrying only a `Conflict` against a still-existing object, up to
/// [`BLIND_DELETE_ATTEMPTS`] attempts in total. A vanished object
/// (`Conflict { actual: 0 }`) maps to `NotFound` at once, and every other outcome
/// (success, `NotFound` from the version read, `Forbidden`, `Unavailable`, ...)
/// returns immediately: retrying those could double-apply or mask a real refusal.
async fn retry_blind_delete<F, Fut>(mut attempt: F) -> Result<Revision, ClientError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<Revision, ClientError>>,
{
    let mut attempts_left = BLIND_DELETE_ATTEMPTS;
    loop {
        attempts_left -= 1;
        match attempt().await {
            Err(ClientError::Api(Error::Conflict { actual: 0 })) => {
                return Err(ClientError::Api(Error::NotFound));
            }
            Err(e @ ClientError::Api(Error::Conflict { .. })) if attempts_left == 0 => {
                return Err(e);
            }
            Err(ClientError::Api(Error::Conflict { .. })) => {}
            result => return result,
        }
    }
}

/// Accept failures recorded by [`Server::serve_with`] since startup, readable
/// through [`Server::accept_errors`] while it runs. `count` is monotonic: a
/// successful accept resets only the consecutive-error backoff, never the
/// total or the last error, so an operator polling this can tell that
/// accepting has been failing (for example EMFILE under fd pressure) even
/// after it recovers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AcceptErrors {
    /// Total `accept()` errors since startup (saturating at `u64::MAX`).
    pub count: u64,
    /// Kind of the most recent accept error, `None` if none has occurred.
    pub last_kind: Option<std::io::ErrorKind>,
    /// Message of the most recent accept error, `None` if none has occurred.
    pub last_message: Option<String>,
}

/// The shared recording state behind [`AcceptErrors`], plus the
/// consecutive-error count that drives [`accept_backoff`].
#[derive(Debug, Default)]
struct AcceptErrorLog {
    consecutive: u32,
    errors: AcceptErrors,
}

impl AcceptErrorLog {
    /// Record one accept failure; returns the consecutive-error count for
    /// the backoff delay.
    fn record_error(&mut self, e: &std::io::Error) -> u32 {
        self.consecutive = self.consecutive.saturating_add(1);
        self.errors.count = self.errors.count.saturating_add(1);
        self.errors.last_kind = Some(e.kind());
        self.errors.last_message = Some(e.to_string());
        self.consecutive
    }

    /// A successful accept resets the backoff, but not the recorded total
    /// or last error (see [`AcceptErrors`]).
    fn record_success(&mut self) {
        self.consecutive = 0;
    }
}

/// Connection-level limits for [`Server::serve_with`].
///
/// There are two separate caps. A connection first counts against the handshake cap
/// ([`ServeLimits::max_handshakes`], default [`DEFAULT_MAX_HANDSHAKES`]) while its mutual-TLS
/// handshake is in progress; only after a successful handshake does it take a slot from the
/// connection cap ([`ServeLimits::max_connections`], default [`DEFAULT_MAX_CONNECTIONS`])
/// and release its handshake slot. Unauthenticated peers therefore cannot fill the
/// connection cap by opening TCP connections and stalling the handshake: at most
/// `max_handshakes` of them are ever in flight, and authenticated connections are unaffected
/// by a full handshake pool.
///
/// When either cap is reached a new connection is **dropped immediately** rather than left
/// in the listen backlog. That sheds load at once and keeps a flood from queueing behind a
/// slow client; the tradeoff is that a legitimate client sees a connection reset and must
/// retry, which the client already does for reads. Watch streams hold a connection for
/// their whole life and count against the connection cap like any other connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServeLimits {
    /// Maximum number of concurrently open authenticated connections (default
    /// [`DEFAULT_MAX_CONNECTIONS`]). Connections still handshaking do not count against
    /// this; see `max_handshakes`.
    pub max_connections: usize,
    /// Maximum number of connections concurrently in the TLS handshake (default
    /// [`DEFAULT_MAX_HANDSHAKES`]). A connection holds a handshake slot from `accept()`
    /// until its handshake succeeds (when it moves to the connection cap) or fails or
    /// times out.
    pub max_handshakes: usize,
    /// Maximum time for the TLS handshake after the TCP connection is accepted.
    pub handshake_timeout: Duration,
    /// Maximum time to wait for a request's headers (also bounds idle keep-alive).
    pub header_timeout: Duration,
}

impl Default for ServeLimits {
    fn default() -> Self {
        ServeLimits {
            max_connections: DEFAULT_MAX_CONNECTIONS,
            max_handshakes: DEFAULT_MAX_HANDSHAKES,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            header_timeout: DEFAULT_HEADER_TIMEOUT,
        }
    }
}

/// Shared server state: the Api or member plus a revision signal that wakes watch streams.
pub struct Server {
    core: Mutex<Core>,
    rev: watch::Sender<Revision>,
    planner: Mutex<Option<Arc<dyn Planner>>>,
    log_fetcher: Mutex<Option<Arc<dyn LogFetcher>>>,
    metrics_fetcher: Mutex<Option<Arc<dyn MetricsFetcher>>>,
    pod_csr_issuer: Mutex<Option<Arc<PodCsrIssuer>>>,
    service_csr_issuer: Mutex<Option<Arc<ServiceCsrIssuer>>>,
    rbac: Arc<Mutex<RbacState>>,
    /// Host-installed identity-to-role overrides (fleetr-api#120); empty
    /// means the built-in [`role_of`] defaults for every identity.
    identity_roles: Mutex<BTreeMap<String, Role>>,
    /// Host-installed verb matrix (fleetr-api#137); the default is the
    /// matrix in the module docs.
    verb_matrix: Mutex<VerbMatrix>,
    /// Accept failures recorded by `serve_with` (fleetr-api#127); shared
    /// state so [`Server::accept_errors`] can read it while serving.
    accept_errors: Mutex<AcceptErrorLog>,
    /// Bounded request counters (fleetr-api#147); see
    /// [`Server::request_metrics`].
    request_metrics: Mutex<RequestRecorder>,
}

struct RbacState {
    mode: RbacMode,
    snapshot: PolicySnapshot,
    would_deny: Vec<String>,
    /// Coalescer for denials decided at this member (fleetr#139); write
    /// denials on a replicated server are coalesced at the leader instead.
    denial_coalescer: DenialCoalescer,
    /// Refresh `snapshot` from the stored Role/Binding objects before
    /// evaluating (fleetr-api#80); off when the host installs a snapshot
    /// with [`Server::set_rbac`].
    from_store: bool,
}

impl Default for RbacState {
    fn default() -> Self {
        RbacState {
            mode: RbacMode::default(),
            snapshot: PolicySnapshot::Ready {
                revision: 0,
                policy: seeded_policy(),
            },
            would_deny: Vec::new(),
            denial_coalescer: DenialCoalescer::new(),
            from_store: false,
        }
    }
}

type Resp = Response<BoxBody<Bytes, Infallible>>;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

fn json_resp<T: Serialize>(status: StatusCode, v: &T) -> Resp {
    let body = serde_json::to_vec(v).expect("wire types always serialize");
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body)).boxed())
        .expect("static response parts are valid")
}

fn status_of(e: &ClientError) -> StatusCode {
    match e {
        ClientError::Api(e) => match e {
            Error::NotFound => StatusCode::NOT_FOUND,
            Error::AlreadyExists | Error::Conflict { .. } => StatusCode::CONFLICT,
            Error::Invalid(_) => StatusCode::UNPROCESSABLE_ENTITY,
            Error::MissingActor => StatusCode::UNAUTHORIZED,
            Error::TooOld { .. } => StatusCode::GONE,
            Error::FutureRevision { .. } => StatusCode::BAD_REQUEST,
            Error::OutcomeUnknown | Error::Expired => StatusCode::SERVICE_UNAVAILABLE,
            Error::Corrupt(_) | Error::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
            Error::Rejected(_) => StatusCode::BAD_REQUEST,
            Error::Forbidden(_) => StatusCode::FORBIDDEN,
        },
        ClientError::BadRequest(_) => StatusCode::BAD_REQUEST,
        ClientError::Transport(_) => StatusCode::BAD_GATEWAY,
        ClientError::Timeout(_) => StatusCode::GATEWAY_TIMEOUT,
        ClientError::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
        ClientError::Forbidden(_) => StatusCode::FORBIDDEN,
        ClientError::TooManyRequests(_) => StatusCode::TOO_MANY_REQUESTS, // 429
    }
}

/// What a certificate identity may do; see the module docs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    Admin,
    Node,
    Agent,
}

/// The built-in default role of a certificate identity, `None` (no access)
/// for an empty one. A host-installed map ([`Server::set_identity_roles`])
/// takes precedence over these defaults for the identities it names.
pub fn role_of(identity: &str) -> Option<Role> {
    match identity {
        "" => None,
        "admin" => Some(Role::Admin),
        id => match id.strip_prefix("node-") {
            Some(n) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => Some(Role::Node),
            _ => Some(Role::Agent),
        },
    }
}

/// Resolve `identity` against a host-installed map: a configured identity
/// gets its configured role, an unconfigured one the [`role_of`] default,
/// and an empty identity no access even if the map names it (fail closed).
fn resolve_role(identity_roles: &BTreeMap<String, Role>, identity: &str) -> Option<Role> {
    if identity.is_empty() {
        return None;
    }
    identity_roles
        .get(identity)
        .copied()
        .or_else(|| role_of(identity))
}

/// One coarse action the verb matrix ([`VerbMatrix`]) grants or denies a
/// [`Role`]. A verb is necessary but not sufficient: the per-kind and
/// self-scope guardrails in the module docs (which kinds a role reads,
/// an Agent touching only its own Node/Lease and Pods bound to it, and so
/// on) still apply on top of a granted verb, so granting `Delete` to
/// `Agent` lets it delete its own Node/Lease, not arbitrary objects.
/// Finer grants are full RBAC policy, not this matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MatrixVerb {
    /// `GET /healthz`.
    Health,
    /// Latest-revision get/list.
    Read,
    /// `?rev=` / `?time=` reads.
    History,
    /// `GET /v1/watch`.
    Watch,
    /// `POST /v1/plan`.
    Plan,
    /// `POST /v1/audit`.
    Audit,
    /// `GET /v1/metrics`.
    Metrics,
    /// `GET /v1/Pod/{name}/logs`.
    Logs,
    /// `POST /v1/Pod/{name}/bind`.
    Bind,
    /// `POST /v1/{Kind}`.
    Create,
    /// `PUT /v1/{Kind}/{name}` (spec path).
    Update,
    /// `PUT /v1/{Kind}/{name}/status`.
    Status,
    /// `DELETE /v1/{Kind}/{name}`.
    Delete,
    /// `POST /v1/Pod/{name}/csr`. Appended after the original verbs so
    /// they keep their declaration order.
    PodCsr,
    /// `POST /v1/Service/{name}/csr`. Appended last, like `PodCsr`.
    ServiceCsr,
}

impl MatrixVerb {
    /// Every verb, in declaration order.
    pub const ALL: [MatrixVerb; 15] = [
        MatrixVerb::Health,
        MatrixVerb::Read,
        MatrixVerb::History,
        MatrixVerb::Watch,
        MatrixVerb::Plan,
        MatrixVerb::Audit,
        MatrixVerb::Metrics,
        MatrixVerb::Logs,
        MatrixVerb::Bind,
        MatrixVerb::Create,
        MatrixVerb::Update,
        MatrixVerb::Status,
        MatrixVerb::Delete,
        MatrixVerb::PodCsr,
        MatrixVerb::ServiceCsr,
    ];

    /// The configuration name of this verb (see [`VerbMatrix::from_names`]).
    pub fn name(self) -> &'static str {
        match self {
            MatrixVerb::Health => "health",
            MatrixVerb::Read => "read",
            MatrixVerb::History => "history",
            MatrixVerb::Watch => "watch",
            MatrixVerb::Plan => "plan",
            MatrixVerb::Audit => "audit",
            MatrixVerb::Metrics => "metrics",
            MatrixVerb::Logs => "logs",
            MatrixVerb::Bind => "bind",
            MatrixVerb::Create => "create",
            MatrixVerb::Update => "update",
            MatrixVerb::Status => "status",
            MatrixVerb::Delete => "delete",
            MatrixVerb::PodCsr => "pod-csr",
            MatrixVerb::ServiceCsr => "service-csr",
        }
    }

    fn from_name(name: &str) -> Option<MatrixVerb> {
        MatrixVerb::ALL.into_iter().find(|v| v.name() == name)
    }
}

impl Role {
    /// The configuration name of this role (see [`VerbMatrix::from_names`]).
    pub fn name(self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::Node => "node",
            Role::Agent => "agent",
        }
    }

    fn from_name(name: &str) -> Option<Role> {
        [Role::Admin, Role::Node, Role::Agent]
            .into_iter()
            .find(|r| r.name() == name)
    }
}

/// The role-to-verb matrix `authorize` enforces in
/// [`RbacMode::LogOnly`] (fleetr-api#137), installed on a server with
/// [`Server::set_verb_matrix`]. The [`Default`] is exactly the matrix in
/// the module docs: `Admin` every verb, `Node` health/read/bind/create/
/// update/status/delete, `Agent` health/read/create/update/status/
/// pod-csr/service-csr, with the kind and self-scope guardrails of the
/// module docs applied on top of every granted verb (for `pod-csr` and
/// `service-csr` the guardrail admits only an Agent asking for a Pod,
/// or an endpoint Pod incarnation, bound to itself, so the `Admin`
/// grant of every verb still issues no leaf). In
/// [`RbacMode::Enforce`] the policy snapshot replaces this matrix, as
/// before.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerbMatrix {
    verbs: BTreeMap<Role, BTreeSet<MatrixVerb>>,
}

impl Default for VerbMatrix {
    fn default() -> Self {
        use MatrixVerb::*;
        VerbMatrix {
            verbs: BTreeMap::from([
                (Role::Admin, MatrixVerb::ALL.into_iter().collect()),
                (
                    Role::Node,
                    [Health, Read, Bind, Create, Update, Status, Delete]
                        .into_iter()
                        .collect(),
                ),
                (
                    Role::Agent,
                    [Health, Read, Create, Update, Status, PodCsr, ServiceCsr]
                        .into_iter()
                        .collect(),
                ),
            ]),
        }
    }
}

impl VerbMatrix {
    /// A matrix from an explicit role-to-verbs map. Every role must be
    /// present (a missing role would silently lock that role out; give
    /// it an empty set to deny it deliberately), and a matrix granting
    /// no verb to any role is rejected: it would lock everyone out.
    /// One role may hold an empty set while others keep verbs.
    pub fn new(verbs: BTreeMap<Role, BTreeSet<MatrixVerb>>) -> Result<VerbMatrix, String> {
        for role in [Role::Admin, Role::Node, Role::Agent] {
            if !verbs.contains_key(&role) {
                return Err(format!(
                    "verb matrix is missing role {:?}; give every role an entry (empty to deny it)",
                    role.name()
                ));
            }
        }
        if verbs.values().all(|set| set.is_empty()) {
            return Err(
                "verb matrix grants no verbs to any role; it would lock everyone out".into(),
            );
        }
        Ok(VerbMatrix { verbs })
    }

    /// A matrix parsed from configuration names, starting from the
    /// [`Default`] matrix: each `(role, verbs)` entry replaces that
    /// role's verb set wholesale (an empty list denies the role every
    /// verb), and roles not named keep their default verbs. Role names
    /// are `admin` / `node` / `agent`; verb names are
    /// [`MatrixVerb::name`]. An unknown role or verb name, a repeated
    /// role, or a result granting no verb to any role is an error,
    /// never silently applied.
    pub fn from_names<'a>(
        entries: impl IntoIterator<Item = (&'a str, &'a [&'a str])>,
    ) -> Result<VerbMatrix, String> {
        let mut verbs = VerbMatrix::default().verbs;
        let mut seen = BTreeSet::new();
        for (role_name, verb_names) in entries {
            let role = Role::from_name(role_name).ok_or_else(|| {
                format!("unknown role {role_name:?} in verb matrix (want admin, node or agent)")
            })?;
            if !seen.insert(role) {
                return Err(format!("role {role_name:?} given twice in verb matrix"));
            }
            let mut set = BTreeSet::new();
            for verb_name in verb_names {
                let verb = MatrixVerb::from_name(verb_name).ok_or_else(|| {
                    format!(
                        "unknown verb {verb_name:?} for role {role_name:?} in verb matrix (want one of: {})",
                        MatrixVerb::ALL
                            .iter()
                            .map(|v| v.name())
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                })?;
                set.insert(verb);
            }
            verbs.insert(role, set);
        }
        VerbMatrix::new(verbs)
    }

    /// The verbs granted to `role`.
    pub fn verbs(&self, role: Role) -> &BTreeSet<MatrixVerb> {
        &self.verbs[&role]
    }

    /// Whether `role` is granted `verb` (before the kind/self-scope
    /// guardrails of the module docs).
    pub fn allows(&self, role: Role, verb: MatrixVerb) -> bool {
        self.verbs[&role].contains(&verb)
    }

    /// This matrix with `verb` additionally granted to `role`.
    pub fn grant(mut self, role: Role, verb: MatrixVerb) -> VerbMatrix {
        self.verbs
            .get_mut(&role)
            .expect("every role present")
            .insert(verb);
        self
    }

    /// This matrix with `verb` no longer granted to `role`. Revoking
    /// the last verb granted to any role is an error, as in
    /// [`VerbMatrix::new`].
    pub fn revoke(mut self, role: Role, verb: MatrixVerb) -> Result<VerbMatrix, String> {
        self.verbs
            .get_mut(&role)
            .expect("every role present")
            .remove(&verb);
        VerbMatrix::new(self.verbs)
    }
}

fn forbidden<T>(msg: String) -> Result<T, ClientError> {
    Err(ClientError::Forbidden(msg))
}

/// Checks `actor`, acting with the already-resolved `role` (configured
/// map first, [`role_of`] defaults otherwise; see [`resolve_role`]),
/// against the default verb matrix ([`VerbMatrix::default`]) for one
/// request. The server path uses [`authorize_with_matrix`] with the
/// host-installed matrix instead.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn authorize(
    actor: &str,
    role: Option<Role>,
    method: &Method,
    segs: &[&str],
    query: &str,
    body: &[u8],
    pod_node_name: Option<&str>,
    node_spec_capacity_only: bool,
) -> Result<(), ClientError> {
    authorize_with_matrix(
        &VerbMatrix::default(),
        actor,
        role,
        method,
        segs,
        query,
        body,
        pod_node_name,
        node_spec_capacity_only,
    )
}

/// [`authorize`] against a configured `matrix` (fleetr-api#137): a
/// request needs its verb granted to the role and must pass the kind
/// and self-scope guardrails of the module docs. With the default
/// matrix the decisions are exactly the pre-configuration ones.
/// `pod_node_name` is the stored Pod's `spec.node_name` for a Pod status
/// write or Pod CSR request, and for a Service CSR request the
/// `spec.node_name` of the named endpoint Pod when the Service
/// selector designates it (`None` when the Pod or Service is missing,
/// the Pod is unbound, or the selector does not designate it); other
/// routes ignore it. `node_spec_capacity_only` says a
/// Node update's submitted spec differs from the stored Node's spec at
/// most in `capacity` (`false` when another field differs or the Node
/// is missing); only an
/// Agent's update of its own Node consults it (fleetr-api#133,
/// fleetr-api#135). Unroutable requests pass: the router answers them
/// with a bad request.
#[allow(clippy::too_many_arguments)]
fn authorize_with_matrix(
    matrix: &VerbMatrix,
    actor: &str,
    role: Option<Role>,
    method: &Method,
    segs: &[&str],
    query: &str,
    body: &[u8],
    pod_node_name: Option<&str>,
    node_spec_capacity_only: bool,
) -> Result<(), ClientError> {
    let Some(role) = role else {
        return forbidden("the client certificate has no identity".into());
    };
    let who = format!("{role:?} identity {actor:?}");
    let allows = |verb: MatrixVerb| matrix.allows(role, verb);
    match (method, segs) {
        (&Method::GET, ["healthz"]) => {
            if allows(MatrixVerb::Health) {
                Ok(())
            } else {
                forbidden(format!("{who} may not use {method} /healthz"))
            }
        }
        (&Method::POST, ["v1", "plan"]) => {
            if allows(MatrixVerb::Plan) {
                Ok(())
            } else {
                forbidden(format!("{who} may not use {method} /{}", segs.join("/")))
            }
        }
        (&Method::GET, ["v1", "watch"]) => {
            if allows(MatrixVerb::Watch) {
                Ok(())
            } else {
                forbidden(format!("{who} may not use {method} /{}", segs.join("/")))
            }
        }
        (&Method::POST, ["v1", "audit"]) => {
            if allows(MatrixVerb::Audit) {
                Ok(())
            } else {
                forbidden(format!("{who} may not read the audit log"))
            }
        }
        (&Method::GET, ["v1", "metrics"]) => {
            if allows(MatrixVerb::Metrics) {
                Ok(())
            } else {
                forbidden(format!("{who} may not read metrics"))
            }
        }
        (&Method::GET, ["v1", "Pod", name, "logs"]) => {
            if allows(MatrixVerb::Logs) {
                Ok(())
            } else {
                forbidden(format!("{who} may not read the logs of Pod {name}"))
            }
        }
        (&Method::POST, ["v1", "Pod", name, "bind"]) => {
            if allows(MatrixVerb::Bind) {
                Ok(())
            } else {
                forbidden(format!("{who} may not bind Pod {name}"))
            }
        }
        (&Method::POST, ["v1", "Pod", name, "csr"]) => {
            // Only the agent of the Node the Pod is bound to may hold
            // its leaf (fleetr-api#153): the verb, the Agent role and
            // the binding must all hold, so Admin (granted every verb
            // by default) and Node are denied here and again by the
            // issuer core. A missing or unbound Pod matches no agent.
            if allows(MatrixVerb::PodCsr) && role == Role::Agent && pod_node_name == Some(actor) {
                Ok(())
            } else {
                forbidden(format!(
                    "{who} may not request a leaf certificate for Pod {name}"
                ))
            }
        }
        (&Method::POST, ["v1", "Service", name, "csr"]) => {
            // Only the agent of the Node the named endpoint Pod
            // incarnation is bound to may hold a Service leaf
            // (fleetr-api#159): the verb, the Agent role and the
            // endpoint binding must all hold, so Admin (granted every
            // verb by default) and Node are denied here and again by
            // the issuer core. `pod_node_name` is filled only for a
            // selector-designated endpoint, so a missing Service, a
            // missing or unbound Pod, and a non-endpoint Pod match
            // no agent.
            if allows(MatrixVerb::ServiceCsr) && role == Role::Agent && pod_node_name == Some(actor)
            {
                Ok(())
            } else {
                forbidden(format!(
                    "{who} may not request a leaf certificate for Service {name}"
                ))
            }
        }
        (m, ["v1", kind, name, "status"]) if m == Method::PUT => {
            let Ok(kind) = parse_kind(kind) else {
                return Ok(());
            };
            let in_scope = match role {
                Role::Admin => true,
                Role::Node => matches!(
                    kind,
                    Kind::Pod | Kind::Node | Kind::Deployment | Kind::Service | Kind::Volume
                ),
                Role::Agent => {
                    (kind == Kind::Pod && pod_node_name == Some(actor))
                        || (kind == Kind::Node && *name == actor)
                }
            };
            if allows(MatrixVerb::Status) && in_scope {
                Ok(())
            } else {
                forbidden(format!(
                    "{who} may not update the status of {kind:?} {name}"
                ))
            }
        }
        (m, ["v1", kind, rest @ ..]) if rest.len() <= 1 => {
            let Ok(kind) = parse_kind(kind) else {
                return Ok(());
            };
            let name = rest.first().copied();
            let own = |n: Option<&str>| {
                matches!(kind, Kind::Node | Kind::Lease) && n.is_some_and(|n| n == actor)
            };
            let ok = if m == Method::GET {
                let history =
                    query_param(query, "rev").is_some() || query_param(query, "time").is_some();
                if history && !allows(MatrixVerb::History) {
                    return forbidden(format!("{who} may not read past revisions"));
                }
                (if history {
                    allows(MatrixVerb::History)
                } else {
                    allows(MatrixVerb::Read)
                }) && match role {
                    Role::Admin | Role::Node => true,
                    Role::Agent => matches!(
                        kind,
                        Kind::Node
                            | Kind::Pod
                            | Kind::Deployment
                            | Kind::Service
                            | Kind::Ingress
                            | Kind::Lease
                    ),
                }
            } else if m == Method::POST && name.is_none() {
                allows(MatrixVerb::Create)
                    && match role {
                        Role::Admin => true,
                        Role::Node => kind == Kind::Pod,
                        Role::Agent => {
                            let created = serde_json::from_slice::<serde_json::Value>(body).ok();
                            let created = created
                                .as_ref()
                                .and_then(|v| v["metadata"]["name"].as_str());
                            own(created)
                        }
                    }
            } else if m == Method::PUT && name.is_some() {
                allows(MatrixVerb::Update)
                    && match role {
                        Role::Admin => true,
                        Role::Node => matches!(kind, Kind::Pod | Kind::Node),
                        // An Agent registers its Node by creating it, then may
                        // only rewrite it with at most `capacity` changed;
                        // changing `unschedulable` after registration is
                        // denied (fleetr-api#133, fleetr-api#135).
                        Role::Agent => own(name) && (kind != Kind::Node || node_spec_capacity_only),
                    }
            } else if m == Method::DELETE && name.is_some() {
                allows(MatrixVerb::Delete)
                    && match role {
                        Role::Admin => true,
                        Role::Node => kind == Kind::Pod,
                        // Only reachable when configuration grants Agent
                        // `delete` (the default matrix does not): its own
                        // Node/Lease, the same self-scope as create/update.
                        Role::Agent => own(name),
                    }
            } else {
                // Not a route: let the router answer it.
                true
            };
            if ok {
                Ok(())
            } else {
                forbidden(format!("{who} may not {m} {kind:?} {}", name.unwrap_or("")))
            }
        }
        _ => Ok(()),
    }
}

/// The RBAC question one routable request asks, or `None` for healthz and
/// unroutable requests (the router answers those). `pod_node_name` reads
/// the stored Pod for `status`/`logs`/`pod-csr` self-scope; a missing
/// Pod matches no self grant. `service_endpoint_node_name` reads the
/// stored Service and the endpoint Pod the request body names for
/// `service-csr` self-scope, returning that Pod's `spec.node_name`
/// only when the Service selector designates it an endpoint; anything
/// else matches no self grant. `node_spec_capacity_only` compares a Node
/// update's submitted spec with the stored Node's spec; a missing Node
/// or a change beyond `capacity` matches no `self` grant for the update
/// (fleetr-api#133,
/// fleetr-api#135).
#[allow(clippy::too_many_arguments)]
fn policy_request(
    actor: &str,
    method: &Method,
    segs: &[&str],
    query: &str,
    body: &[u8],
    pod_node_name: impl Fn(&str) -> Option<String>,
    service_endpoint_node_name: impl Fn(&str, &[u8]) -> Option<String>,
    node_spec_capacity_only: impl Fn(&str, &[u8]) -> bool,
) -> Option<PolicyRequest> {
    let kinded = |verb: Verb, kind: Kind, name: Option<&str>| {
        PolicyRequest::kinded(actor, verb, PolicyKind::from(kind), name)
    };
    match (method, segs) {
        (&Method::GET, ["healthz"]) => None,
        (&Method::POST, ["v1", "plan"]) => Some(PolicyRequest::kindless(actor, Verb::Plan)),
        (&Method::POST, ["v1", "audit"]) => Some(PolicyRequest::kindless(actor, Verb::Audit)),
        (&Method::GET, ["v1", "metrics"]) => Some(PolicyRequest::kindless(actor, Verb::Metrics)),
        (&Method::GET, ["v1", "watch"]) => match query_param(query, "kind") {
            None => Some(PolicyRequest::watch_all(actor)),
            Some(k) => parse_kind(k)
                .ok()
                .map(|kind| kinded(Verb::Watch, kind, None)),
        },
        (&Method::GET, ["v1", "Pod", name, "logs"]) => {
            Some(kinded(Verb::Logs, Kind::Pod, Some(name)).with_pod_node_name(pod_node_name(name)))
        }
        (&Method::POST, ["v1", "Pod", name, "bind"]) => {
            Some(kinded(Verb::Bind, Kind::Pod, Some(name)))
        }
        (&Method::POST, ["v1", "Pod", name, "csr"]) => Some(
            kinded(Verb::PodCsr, Kind::Pod, Some(name)).with_pod_node_name(pod_node_name(name)),
        ),
        (&Method::POST, ["v1", "Service", name, "csr"]) => Some(
            kinded(Verb::ServiceCsr, Kind::Service, Some(name))
                .with_pod_node_name(service_endpoint_node_name(name, body)),
        ),
        (&Method::PUT, ["v1", kind, name, "status"]) => {
            let kind = parse_kind(kind).ok()?;
            let mut req = kinded(Verb::Status, kind, Some(name));
            if kind == Kind::Pod {
                req = req.with_pod_node_name(pod_node_name(name));
            }
            Some(req)
        }
        (m, ["v1", kind, rest @ ..]) if rest.len() <= 1 => {
            let kind = parse_kind(kind).ok()?;
            let name = rest.first().copied();
            match (m, name) {
                (&Method::GET, _) => {
                    let verb = if name.is_some() {
                        Verb::Get
                    } else {
                        Verb::List
                    };
                    let history =
                        query_param(query, "rev").is_some() || query_param(query, "time").is_some();
                    Some(kinded(verb, kind, name).with_history(history))
                }
                (&Method::POST, None) => {
                    let created = serde_json::from_slice::<serde_json::Value>(body).ok();
                    let created = created
                        .as_ref()
                        .and_then(|v| v["metadata"]["name"].as_str())
                        .map(str::to_string);
                    Some(PolicyRequest::kinded(
                        actor,
                        Verb::Create,
                        PolicyKind::from(kind),
                        created,
                    ))
                }
                (&Method::PUT, Some(name)) => {
                    let mut req = kinded(Verb::Update, kind, Some(name));
                    if kind == Kind::Node {
                        req = req.with_node_spec_capacity_only(node_spec_capacity_only(name, body));
                    }
                    Some(req)
                }
                (&Method::DELETE, Some(name)) => Some(kinded(Verb::Delete, kind, Some(name))),
                _ => None,
            }
        }
        _ => None,
    }
}

fn bad(msg: impl Into<String>) -> ClientError {
    ClientError::BadRequest(msg.into())
}

/// The subject common name of the client's leaf certificate ("" if there is none).
fn peer_actor(conn: &rustls::ServerConnection) -> String {
    let Some(cert) = conn.peer_certificates().and_then(|c| c.first()) else {
        return String::new();
    };
    x509_parser::parse_x509_certificate(cert)
        .ok()
        .and_then(|(_, c)| {
            c.subject()
                .iter_common_name()
                .next()
                .and_then(|cn| cn.as_str().ok().map(str::to_string))
        })
        .unwrap_or_default()
}

fn query_param<'a>(query: &'a str, name: &str) -> Option<&'a str> {
    query
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

fn num_param(query: &str, name: &str) -> Result<Option<u64>, ClientError> {
    query_param(query, name)
        .map(|v| v.parse().map_err(|_| bad(format!("bad {name}: {v}"))))
        .transpose()
}

fn parse_kind(s: &str) -> Result<Kind, ClientError> {
    serde_json::from_value(serde_json::Value::String(s.to_string()))
        .map_err(|_| bad(format!("unknown kind: {s}")))
}

/// Awaits `$f::<T>($args)` with `T` the resource type of `$kind`.
macro_rules! by_kind {
    ($kind:expr, $f:ident($($arg:expr),*)) => {
        match $kind {
            Kind::Node => $f::<Node>($($arg),*).await,
            Kind::Pod => $f::<Pod>($($arg),*).await,
            Kind::Deployment => $f::<Deployment>($($arg),*).await,
            Kind::Service => $f::<Service>($($arg),*).await,
            Kind::Ingress => $f::<Ingress>($($arg),*).await,
            Kind::Lease => $f::<Lease>($($arg),*).await,
            Kind::Volume => $f::<Volume>($($arg),*).await,
            Kind::VolumeClaim => $f::<VolumeClaim>($($arg),*).await,
            Kind::Role => $f::<RoleObj>($($arg),*).await,
            Kind::Binding => $f::<BindingObj>($($arg),*).await,
        }
    };
}

/// A parsed request, ready to run against the Api.
struct Call<'a> {
    method: &'a Method,
    name: Option<&'a str>,
    query: &'a str,
    body: &'a [u8],
    audit: Audit,
}

fn merged_name(json: &str) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(json).ok()?["metadata"]["name"]
        .as_str()
        .map(str::to_string)
}

fn js<T: Serialize>(v: &T) -> serde_json::Value {
    serde_json::to_value(v).expect("wire types always serialize")
}

fn read_rev(api: Reader, query: &str) -> Result<Option<Revision>, ClientError> {
    match (num_param(query, "rev")?, num_param(query, "time")?) {
        (Some(_), Some(_)) => Err(bad("give rev or time, not both")),
        (Some(r), None) => Ok(Some(r)),
        (None, Some(t)) => Ok(Some(api.revision_at_time(t).map_err(ClientError::Api)?)),
        (None, None) => Ok(None),
    }
}

fn parse_obj<T: Resource>(body: &[u8]) -> Result<T, ClientError> {
    let s = std::str::from_utf8(body).map_err(|e| bad(e.to_string()))?;
    crate::types::from_json(s).map_err(|e| bad(e.to_string()))
}

/// Runs an object route on `T`'s kind; returns the response status and JSON body.
async fn object_call<T: Resource>(
    server: &Server,
    c: Call<'_>,
) -> Result<(StatusCode, serde_json::Value), ClientError> {
    let api_err = ClientError::Api;
    match (c.method.clone(), c.name) {
        (Method::GET, Some(name)) => {
            let at = server.read_at(c.query).await?;
            let obj: T = server.read(|r| r.get(name, at)).map_err(api_err)?;
            Ok((StatusCode::OK, js(&obj)))
        }
        (Method::GET, None) => {
            let at = server.read_at(c.query).await?;
            let (items, revision) = server.read(|r| r.list::<T>(at)).map_err(api_err)?;
            Ok((StatusCode::OK, js(&List { items, revision })))
        }
        (Method::POST, None) => {
            let obj: T = parse_obj(c.body)?;
            let obj = server.create(obj, c.audit).await?;
            Ok((StatusCode::CREATED, js(&obj)))
        }
        (Method::PUT, Some(name)) => {
            let obj: T = parse_obj(c.body)?;
            if obj.meta().name != name {
                return Err(bad("metadata.name differs from the path"));
            }
            let obj = server.update(obj, c.audit).await?;
            Ok((StatusCode::OK, js(&obj)))
        }
        (Method::DELETE, Some(name)) => {
            let expected = num_param(c.query, "rv")?;
            let revision = server.delete::<T>(name, expected, c.audit).await?;
            Ok((StatusCode::OK, js(&Deleted { revision })))
        }
        _ => Err(bad("unsupported method for this path")),
    }
}

/// `PUT /v1/{Kind}/{name}/status`: replaces the status of `name`, keeping its spec.
async fn status_call<T: Resource>(
    server: &Server,
    c: Call<'_>,
) -> Result<(StatusCode, serde_json::Value), ClientError> {
    let name = c.name.expect("the status route has a name");
    let obj: T = parse_obj(c.body)?;
    if obj.meta().name != name {
        return Err(bad("metadata.name differs from the path"));
    }
    let obj = server.update_status(obj, c.audit).await?;
    Ok((StatusCode::OK, js(&obj)))
}

/// `json` (canonical, any version) parsed back as `T` with `resourceVersion` = `rev`,
/// `createRevision` = `create_rev` (the write's revision on create, the stored
/// incarnation's on update) and `uid` filled from it.
fn at_rev<T: Resource>(json: &str, rev: Revision, create_rev: Revision) -> Result<T, ClientError> {
    let mut obj: T = crate::types::from_json(json).map_err(|e| bad(e.to_string()))?;
    obj.meta_mut().resource_version = rev;
    obj.meta_mut().create_revision = create_rev;
    obj.meta_mut().fill_uid(T::KIND);
    Ok(obj)
}

/// Body of a watch response: lines pushed by the watch task.
struct ChannelBody(mpsc::Receiver<Bytes>);

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        self.0
            .poll_recv(cx)
            .map(|line| line.map(|b| Ok(Frame::data(b))))
    }
}

fn line(l: &WatchLine) -> Bytes {
    let mut v = serde_json::to_vec(l).expect("wire types always serialize");
    v.push(b'\n');
    Bytes::from(v)
}

impl Server {
    /// A server over one local Api (single node, no replication).
    pub fn new(api: Api) -> Arc<Server> {
        let rev = api.current_revision();
        Arc::new(Server {
            core: Mutex::new(Core::Local(api)),
            rev: watch::Sender::new(rev),
            planner: Mutex::new(None),
            log_fetcher: Mutex::new(None),
            metrics_fetcher: Mutex::new(None),
            pod_csr_issuer: Mutex::new(None),
            service_csr_issuer: Mutex::new(None),
            rbac: Arc::new(Mutex::new(RbacState::default())),
            identity_roles: Mutex::new(BTreeMap::new()),
            verb_matrix: Mutex::new(VerbMatrix::default()),
            accept_errors: Mutex::new(AcceptErrorLog::default()),
            request_metrics: Mutex::new(RequestRecorder::default()),
        })
    }

    /// A server over a replicated cluster member. Envelopes the member wants sent go to
    /// `outbox`; the host delivers each to its `to` member's [`Server::deliver`], calls
    /// [`Server::tick`] at a fixed interval, and may drop or reorder messages.
    pub fn replicated(
        host: impl Host + 'static,
        outbox: mpsc::UnboundedSender<Envelope>,
    ) -> Arc<Server> {
        let rev = host.store().current_revision();
        Arc::new(Server {
            core: Mutex::new(Core::Replicated(Replicated {
                host: Box::new(host),
                outbox,
                writes: BTreeMap::new(),
                reads: BTreeMap::new(),
            })),
            rev: watch::Sender::new(rev),
            planner: Mutex::new(None),
            log_fetcher: Mutex::new(None),
            metrics_fetcher: Mutex::new(None),
            pod_csr_issuer: Mutex::new(None),
            service_csr_issuer: Mutex::new(None),
            rbac: Arc::new(Mutex::new(RbacState::default())),
            identity_roles: Mutex::new(BTreeMap::new()),
            verb_matrix: Mutex::new(VerbMatrix::default()),
            accept_errors: Mutex::new(AcceptErrorLog::default()),
            request_metrics: Mutex::new(RequestRecorder::default()),
        })
    }

    /// A snapshot of the bounded request counters (fleetr-api#147):
    /// every request this server has answered, by route template and
    /// status class, with a latency summary per route. Owned and
    /// sorted by route; counters only increase and survive connection
    /// churn. The host polls this and ingests it into fleetr-metrics;
    /// no route serves it. Cardinality is bounded by the route table
    /// plus one `unmatched` entry (see [`crate::request_metrics`]).
    pub fn request_metrics(&self) -> RequestMetrics {
        self.request_metrics
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .snapshot()
    }

    /// Install the dry-run planner behind `POST /v1/plan`, replacing any earlier one.
    pub fn set_planner(&self, planner: Arc<dyn Planner>) {
        *self.planner.lock().unwrap_or_else(|e| e.into_inner()) = Some(planner);
    }

    /// Install the agent log fetcher behind `GET /v1/Pod/{name}/logs`, replacing any
    /// earlier one.
    pub fn set_log_fetcher(&self, fetcher: Arc<dyn LogFetcher>) {
        *self.log_fetcher.lock().unwrap_or_else(|e| e.into_inner()) = Some(fetcher);
    }

    /// Install the metrics fetcher behind `GET /v1/metrics`, replacing any
    /// earlier one.
    pub fn set_metrics_fetcher(&self, fetcher: Arc<dyn MetricsFetcher>) {
        *self
            .metrics_fetcher
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(fetcher);
    }

    /// Install the Pod CSR issuer behind `POST /v1/Pod/{name}/csr`
    /// (fleetr-api#153), replacing any earlier one. Without one the
    /// route answers `Unavailable` (503): the host does not install
    /// one yet, so no Pod leaf is issued for real traffic until the
    /// agent-injection child enables it (see [`crate::pod_csr`]).
    /// Replacing the issuer drops the old one's issued-serial
    /// registry with it.
    pub fn set_pod_csr_issuer(&self, issuer: Arc<PodCsrIssuer>) {
        *self
            .pod_csr_issuer
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(issuer);
    }

    /// The serials this member's Pod CSR issuer has recorded for one
    /// Pod incarnation, in issuance order: what revocation revokes
    /// when that incarnation is deleted or rescheduled. Empty when no
    /// issuer is installed or nothing was issued for it. The registry
    /// is in memory on this member only (see [`crate::pod_csr`]).
    pub fn pod_csr_issued_serials(&self, identity: &fleetr_pki::PodIdentity) -> Vec<u128> {
        self.pod_csr_issuer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map_or_else(Vec::new, |issuer| issuer.issued_serials(identity))
    }

    /// Install the Service CSR issuer behind
    /// `POST /v1/Service/{name}/csr` (fleetr-api#159), replacing any
    /// earlier one. Without one the route answers `Unavailable`
    /// (503): the host does not install one yet, so no Service leaf
    /// is issued for real traffic until the delivery child enables
    /// it (see [`crate::service_csr`]). Replacing the issuer drops
    /// the old one's issued-serial registry with it.
    pub fn set_service_csr_issuer(&self, issuer: Arc<ServiceCsrIssuer>) {
        *self
            .service_csr_issuer
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(issuer);
    }

    /// Every serial this member's Service CSR issuer has recorded
    /// for one Service, across its endpoint incarnations, in
    /// (endpoint, issuance) order: what revocation revokes when the
    /// Service is deleted. Empty when no issuer is installed or
    /// nothing was issued for it. The registry is in memory on this
    /// member only (see [`crate::service_csr`]).
    pub fn service_csr_issued_serials(&self, identity: &fleetr_pki::ServiceIdentity) -> Vec<u128> {
        self.service_csr_issuer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map_or_else(Vec::new, |issuer| issuer.issued_serials(identity))
    }

    /// Install the identity-to-role map (fleetr-api#120), replacing any
    /// earlier one; an empty map restores the built-in defaults for every
    /// identity. A configured identity gets exactly its configured role
    /// (this can rename `admin`, demote it, or add another agent identity);
    /// identities the map does not name keep the [`role_of`] defaults, and
    /// an empty identity never gets access. The map decides the coarse
    /// matrix role only: which verbs a role holds is the verb matrix
    /// ([`Server::set_verb_matrix`]), and in [`RbacMode::Enforce`] the
    /// policy snapshot, not this map, decides access (full RBAC is the
    /// policy path).
    pub fn set_identity_roles(&self, roles: BTreeMap<String, Role>) {
        *self
            .identity_roles
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = roles;
    }

    /// Install the verb matrix (fleetr-api#137), replacing any earlier
    /// one; installing [`VerbMatrix::default`] restores the module-docs
    /// table. The matrix is the authority in [`RbacMode::LogOnly`]; in
    /// [`RbacMode::Enforce`] the policy snapshot replaces it. Invalid
    /// matrices (missing role, unknown names, locking everyone out)
    /// are rejected by [`VerbMatrix::new`] / [`VerbMatrix::from_names`]
    /// at construction, so a matrix that reaches this setter is always
    /// applicable. Kind and self-scope guardrails still apply on top
    /// of a granted verb (see [`MatrixVerb`]).
    pub fn set_verb_matrix(&self, matrix: VerbMatrix) {
        *self.verb_matrix.lock().unwrap_or_else(|e| e.into_inner()) = matrix;
    }

    /// The installed verb matrix (a clone; it is three small sets).
    fn verb_matrix(&self) -> VerbMatrix {
        self.verb_matrix
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// The role `actor` acts with on this server: configured map first,
    /// [`role_of`] defaults otherwise.
    fn role(&self, actor: &str) -> Option<Role> {
        let roles = self
            .identity_roles
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        resolve_role(&roles, actor)
    }

    /// Install the RBAC mode and policy snapshot (fleetr-api#79). On a
    /// replicated server the same pair is handed to the member, whose
    /// leader side re-evaluates forwarded writes against it. Wakes watch
    /// streams so a revocation terminates them.
    pub fn set_rbac(&self, mode: RbacMode, snapshot: PolicySnapshot) {
        {
            let mut rbac = self.rbac.lock().unwrap_or_else(|e| e.into_inner());
            rbac.mode = mode;
            rbac.snapshot = snapshot.clone();
            rbac.from_store = false;
        }
        if let Core::Replicated(r) = &mut *self.lock() {
            r.host.set_rbac(mode, snapshot);
        }
        let revision = self.lock().store().current_revision();
        self.rev.send_replace(revision);
    }

    /// Evaluate against the stored `Role`/`Binding` objects
    /// (fleetr-api#80): the snapshot is refreshed from the local store
    /// before each evaluation, so a binding change takes effect without
    /// restart — reads may lag a leader by watch delivery on a follower,
    /// writes are re-evaluated authoritatively at the leader against its
    /// applied revision (docs/rbac.md §3). A snapshot that fails to
    /// build (corrupt or over-cap policy) fails closed as unready, which
    /// `admin` can still repair through. Startup wiring (seeding,
    /// enforcement gate) is fleetr#138.
    pub fn set_rbac_from_store(&self, mode: RbacMode) {
        {
            let mut rbac = self.rbac.lock().unwrap_or_else(|e| e.into_inner());
            rbac.mode = mode;
            rbac.snapshot = PolicySnapshot::Unready;
            rbac.from_store = true;
        }
        if let Core::Replicated(r) = &mut *self.lock() {
            r.host.set_rbac_from_store(mode);
        }
        self.refresh_rbac();
        let revision = self.lock().store().current_revision();
        self.rev.send_replace(revision);
    }

    /// Refresh the store-backed snapshot if the store has moved past it.
    fn refresh_rbac(&self) {
        let (from_store, revision) = {
            let rbac = self.rbac.lock().unwrap_or_else(|e| e.into_inner());
            (rbac.from_store, rbac.snapshot.revision())
        };
        if !from_store {
            return;
        }
        let current = self.lock().store().current_revision();
        if revision == Some(current) {
            return;
        }
        let snapshot = self
            .read(|r| r.policy_snapshot(None))
            .unwrap_or(PolicySnapshot::Unready);
        let mut rbac = self.rbac.lock().unwrap_or_else(|e| e.into_inner());
        // A concurrent set_rbac may have replaced the mode meanwhile.
        if rbac.from_store {
            rbac.snapshot = snapshot;
        }
    }

    /// Escalation guard for a local `Role`/`Binding` create or update
    /// (docs/rbac.md §1): in enforce mode a grant the writer does not
    /// hold is 403; in log-only mode it is recorded as would-deny and
    /// the matrix decides. On a replicated server the leader decides
    /// (see `cluster`), so this is a no-op there. Other kinds pass.
    fn check_escalation<T: Resource>(&self, obj: &T, audit: &Audit) -> Result<(), ClientError> {
        if !matches!(T::KIND, Kind::Role | Kind::Binding) || self.is_replicated() {
            return Ok(());
        }
        self.refresh_rbac();
        let (mode, snapshot) = {
            let rbac = self.rbac.lock().unwrap_or_else(|e| e.into_inner());
            (rbac.mode, rbac.snapshot.clone())
        };
        let PolicySnapshot::Ready {
            policy,
            revision: policy_revision,
        } = &snapshot
        else {
            // Unready already denies every non-admin write in enforce
            // mode; admin is guard-exempt.
            return Ok(());
        };
        let json = to_canonical_json(obj);
        let denial = match T::KIND {
            Kind::Role => {
                let Ok(proposed) = crate::types::from_json::<RoleObj>(&json) else {
                    return Ok(());
                };
                let proposed = proposed.to_policy_role();
                let stored = self
                    .read(|r| r.get::<RoleObj>(&proposed.name, None))
                    .ok()
                    .map(|r| r.to_policy_role());
                escalation_denial(
                    policy,
                    &audit.actor,
                    PolicyWrite::Role {
                        proposed: &proposed,
                        stored: stored.as_ref(),
                    },
                )
            }
            _ => {
                let Ok(proposed) = crate::types::from_json::<BindingObj>(&json) else {
                    return Ok(());
                };
                let proposed = proposed.to_policy_binding();
                let stored = self
                    .read(|r| r.get::<BindingObj>(&proposed.name, None))
                    .ok()
                    .map(|b| b.to_policy_binding());
                escalation_denial(
                    policy,
                    &audit.actor,
                    PolicyWrite::Binding {
                        proposed: &proposed,
                        stored: stored.as_ref(),
                    },
                )
            }
        };
        match (mode, denial) {
            (_, None) => Ok(()),
            (RbacMode::Enforce, Some(denial)) => {
                self.record_escalation_denial(
                    &audit.actor,
                    if obj.meta().resource_version == 0 {
                        Verb::Create
                    } else {
                        Verb::Update
                    },
                    PolicyKind::from(T::KIND),
                    &obj.meta().name,
                    Some(*policy_revision),
                );
                forbidden(denial)
            }
            (RbacMode::LogOnly, Some(denial)) => {
                let line = format!("would deny: {denial}");
                eprintln!("rbac: {line}");
                let mut rbac = self.rbac.lock().unwrap_or_else(|e| e.into_inner());
                if rbac.would_deny.len() >= 1024 {
                    rbac.would_deny.remove(0);
                }
                rbac.would_deny.push(line);
                Ok(())
            }
        }
    }

    pub fn rbac_mode(&self) -> RbacMode {
        self.rbac.lock().unwrap_or_else(|e| e.into_inner()).mode
    }

    /// Would-deny decisions recorded in log-only mode (and for advisory
    /// write checks on a replicated server in enforce mode) at this
    /// member and, on a replicated server, at its leader side.
    pub fn rbac_would_deny(&self) -> Vec<String> {
        let mut out = self
            .rbac
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .would_deny
            .clone();
        if let Core::Replicated(r) = &*self.lock() {
            out.extend(r.host.would_deny());
        }
        out
    }

    /// Accept failures recorded by [`Server::serve_with`] since startup
    /// (fleetr-api#127): a monotonic count plus the most recent error's
    /// kind and message, so a server failing to accept (for example EMFILE
    /// under fd pressure) is observable instead of silently retried.
    pub fn accept_errors(&self) -> AcceptErrors {
        self.accept_errors
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .errors
            .clone()
    }

    /// The `GET /healthz` body: local store revision plus the recorded
    /// accept errors (fleetr-api#151). Reporting only, never a readiness
    /// gate: the route answers 200 with this body while serving.
    fn health_body(&self) -> Health {
        Health {
            status: "ok".into(),
            revision: self.lock().store().current_revision(),
            accept_errors: HealthAcceptErrors::from(&self.accept_errors()),
        }
    }

    /// Denials dropped by this member's coalescer cap since startup
    /// (fleetr#139); the leader's write-denial drops are counted there.
    pub fn denial_dropped(&self) -> u64 {
        self.rbac
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .denial_coalescer
            .dropped()
    }

    /// Note a denial decided at this member for audit (fleetr#139,
    /// docs/rbac.md section 4): coalesced per (identity, verb, kind) over
    /// one minute, then recorded as a dedicated audit record — locally, or
    /// forwarded to the leader on a replicated server. Never recorded into
    /// a fresh store (revision 0), whose seeding depends on never having
    /// been written; a startup denial before seeding is the one denial not
    /// audit-logged.
    fn record_denial(&self, denial: &Denial, policy_revision: Option<u64>) {
        let now = now_ms();
        let ready = {
            let mut rbac = self.rbac.lock().unwrap_or_else(|e| e.into_inner());
            rbac.denial_coalescer
                .observe_denial(denial, policy_revision, now)
        };
        self.emit_denials(ready, now);
    }

    /// Note an escalation-guard denial (a message, not a structured
    /// [`Denial`]) for audit, coalesced like [`Server::record_denial`].
    fn record_escalation_denial(
        &self,
        identity: &str,
        verb: Verb,
        kind: PolicyKind,
        name: &str,
        policy_revision: Option<u64>,
    ) {
        self.record_denial_reason(
            identity,
            verb,
            kind,
            name,
            "escalation guard",
            policy_revision,
        );
    }

    /// Note a denial decided outside policy evaluation (the
    /// escalation guard, the Pod CSR issuer core) for audit, coalesced
    /// like [`Server::record_denial`], with `reason` as the stable
    /// reason text.
    fn record_denial_reason(
        &self,
        identity: &str,
        verb: Verb,
        kind: PolicyKind,
        name: &str,
        reason: &str,
        policy_revision: Option<u64>,
    ) {
        let now = now_ms();
        let ready = {
            let mut rbac = self.rbac.lock().unwrap_or_else(|e| e.into_inner());
            rbac.denial_coalescer.observe(
                DenialRecord {
                    identity: identity.to_string(),
                    verb,
                    kind: Some(kind),
                    name: Some(name.to_string()),
                    reason: reason.to_string(),
                    policy_revision,
                    count: 1,
                },
                now,
            )
        };
        self.emit_denials(ready, now);
    }

    /// Emit coalesced denial records whose window has expired. Called on
    /// tick, on each authorization, and before answering an audit query, so
    /// a record lands within a window of the denial even on a quiet server.
    fn flush_denials(&self) {
        let now = now_ms();
        let ready = {
            let mut rbac = self.rbac.lock().unwrap_or_else(|e| e.into_inner());
            rbac.denial_coalescer.flush(now)
        };
        self.emit_denials(ready, now);
    }

    /// Record every pending coalesced denial now, window or not: call on
    /// shutdown so the last window's denials are not lost. Covers both
    /// coalescers: read denials decided here and leader write denials
    /// coalesced in the member (fleetr-project/fleetr#168). The caller
    /// must keep the node ticking briefly afterwards for the records
    /// to commit.
    pub fn flush_denial_audit(&self) {
        let ready = {
            let mut rbac = self.rbac.lock().unwrap_or_else(|e| e.into_inner());
            rbac.denial_coalescer.flush_all()
        };
        self.emit_denials(ready, now_ms());
        let mut core = self.lock();
        if let Core::Replicated(r) = &mut *core {
            match r.host.flush_denial_audit() {
                Ok(out) => {
                    r.settle(out);
                    self.rev.send_replace(r.host.store().current_revision());
                }
                Err(e) => eprintln!("rbac: denial audit flush failed: {e}"),
            }
        }
    }

    fn emit_denials(&self, ready: Vec<DenialRecord>, now: u64) {
        if ready.is_empty() {
            return;
        }
        let mut core = self.lock();
        match &mut *core {
            Core::Local(api) => {
                if api.current_revision() == 0 {
                    return;
                }
                api.set_time(now);
                for record in &ready {
                    if let Err(e) = api.record_denial(record) {
                        eprintln!("rbac: denial audit record failed: {e:?}");
                    }
                }
                self.rev.send_replace(api.current_revision());
            }
            Core::Replicated(r) => {
                for record in ready {
                    match r.host.submit_denial(record, now) {
                        Ok(out) => r.settle(out),
                        Err(e) => eprintln!("rbac: denial audit submit failed: {e}"),
                    }
                }
                self.rev.send_replace(r.host.store().current_revision());
            }
        }
    }

    /// The container output of Pod `name`, fetched from its Node's agent. Read-only:
    /// Pod and Node are read at one linearizable point and nothing is written.
    async fn pod_logs(&self, name: &str, query: &LogQuery) -> Result<PodLogs, ClientError> {
        query.validate()?;
        let fetcher = self
            .log_fetcher
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .ok_or_else(|| {
                ClientError::Unavailable("no log fetcher installed on this server".into())
            })?;
        let at = self.read_point().await?;
        let pod: Pod = match self.read(|r| r.get(name, at)) {
            Ok(pod) => pod,
            // A historical query for a Pod that no longer exists (deleted,
            // its stored logs still on the Node that ran it): ask every
            // Node with a log address and concatenate the matches.
            Err(Error::NotFound) if !query.is_empty() => {
                return self.stored_logs(name, query, &fetcher, at).await;
            }
            Err(e) => return Err(ClientError::Api(e)),
        };
        let Some(node_name) = pod.spec.node_name else {
            return Err(ClientError::Unavailable(format!(
                "Pod {name} is not scheduled yet: no Node holds its logs"
            )));
        };
        let node: Node = match self.read(|r| r.get(&node_name, at)) {
            Ok(n) => n,
            Err(Error::NotFound) => {
                return Err(ClientError::Unavailable(format!(
                    "Pod {name} is bound to Node {node_name}, which does not exist"
                )))
            }
            Err(e) => return Err(ClientError::Api(e)),
        };
        let Some(address) = node.status.log_address else {
            return Err(ClientError::Unavailable(format!(
                "Node {node_name} has not registered a log address: \
                 its agent may be down or predate Pod log serving"
            )));
        };
        let logs = fetcher
            .fetch(&node_name, &address, name, query)
            .await
            .map_err(|e| {
                ClientError::Unavailable(format!(
                    "fetching logs of Pod {name} from Node {node_name} at {address}: {e}"
                ))
            })?;
        Ok(PodLogs { logs })
    }

    /// Stored logs of a Pod that is not in the store (fleetr#145): fan out
    /// to every Node with a registered log address, in Node-name order, and
    /// concatenate the matches. No match anywhere is an empty answer, not
    /// an error; a failed fetch is `Unavailable`, because that Node might
    /// hold the only copy and silently returning a partial answer would
    /// look like the whole history.
    async fn stored_logs(
        &self,
        name: &str,
        query: &LogQuery,
        fetcher: &Arc<dyn LogFetcher>,
        at: Option<Revision>,
    ) -> Result<PodLogs, ClientError> {
        let (mut nodes, _) = self
            .read(|r| r.list::<Node>(at))
            .map_err(ClientError::Api)?;
        nodes.sort_by(|a, b| a.metadata.name.cmp(&b.metadata.name));
        let mut logs = String::new();
        for node in nodes {
            let Some(address) = node.status.log_address else {
                continue;
            };
            let part = fetcher
                .fetch(&node.metadata.name, &address, name, query)
                .await
                .map_err(|e| {
                    ClientError::Unavailable(format!(
                        "fetching stored logs of Pod {name} from Node {} at {address}: {e}",
                        node.metadata.name
                    ))
                })?;
            logs.push_str(&part);
        }
        Ok(PodLogs { logs })
    }

    /// Dry run: validate `req`, read one consistent snapshot and hand both to the planner.
    /// Never writes: it takes no `Audit`, calls no `submit` and leaves the store untouched.
    async fn plan(&self, req: &PlanRequest) -> Result<PlanResponse, ClientError> {
        let planner = self
            .planner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .ok_or_else(|| ClientError::Unavailable("no planner installed".into()))?;
        req.validate()?;
        let at = self.read_point().await?;
        let snapshot = self
            .read(|r| -> Result<Snapshot, Error> {
                // Pin one revision so the three lists describe the same moment.
                let (nodes, revision) = r.list::<Node>(at)?;
                Ok(Snapshot {
                    revision,
                    nodes,
                    pods: r.list::<Pod>(Some(revision))?.0,
                    deployments: r.list::<Deployment>(Some(revision))?.0,
                })
            })
            .map_err(ClientError::Api)?;
        let plan = planner.plan(&snapshot, req);
        Ok(PlanResponse {
            revision: snapshot.revision,
            plan,
        })
    }

    /// Usage over `query`'s trailing window, computed by the installed
    /// [`MetricsFetcher`] from the latest Node list. Read-only. No fetcher
    /// or a fetcher error is `Unavailable`, never an empty report.
    async fn metrics(&self, query: &MetricsQuery) -> Result<MetricsReport, ClientError> {
        query.validate()?;
        let fetcher = self
            .metrics_fetcher
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .ok_or_else(|| {
                ClientError::Unavailable("no metrics fetcher installed on this server".into())
            })?;
        let at = self.read_point().await?;
        let (mut nodes, _) = self
            .read(|r| r.list::<Node>(at))
            .map_err(ClientError::Api)?;
        nodes.sort_by(|a, b| a.metadata.name.cmp(&b.metadata.name));
        let nodes: Vec<(String, Option<String>)> = nodes
            .into_iter()
            .map(|n| (n.metadata.name, n.status.log_address))
            .collect();
        fetcher
            .fetch(&nodes, query)
            .await
            .map_err(|e| ClientError::Unavailable(format!("fetching metrics: {e}")))
    }

    /// Sign a Pod leaf for Pod `name` from the agent's CSR
    /// (fleetr-api#153). Authorization already ran at the choke point
    /// ([`Server::authorize_request`]); this re-reads the stored Pod
    /// at a linearizable point and lets the issuer core decide
    /// against that state, so a Pod rescheduled or re-created since
    /// the authorization read is denied here, not signed for. Core
    /// denials that reach this point (a stale incarnation claim, or a
    /// wrong-Node/non-agent request an all-scope policy grant or
    /// break-glass `admin` let through) are denial-audited like
    /// policy denials; a missing Pod is 404 and not audited. Nothing
    /// is written to the store: the issued serial is recorded in the
    /// issuer's in-memory registry only.
    async fn pod_csr(
        &self,
        actor: &str,
        name: &str,
        req: &PodCsrRequest,
    ) -> Result<PodCsrResponse, ClientError> {
        let issuer = self
            .pod_csr_issuer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .ok_or_else(|| {
                ClientError::Unavailable("no Pod CSR issuer installed on this server".into())
            })?;
        let csr_der = decode_csr_pem(&req.csr_pem)?;
        let at = self.read_point().await?;
        let pod = match self.read(|r| r.get::<Pod>(name, at)) {
            Ok(pod) => Some(pod),
            Err(Error::NotFound) => None,
            Err(e) => return Err(ClientError::Api(e)),
        };
        let is_agent = self.role(actor) == Some(Role::Agent);
        match issuer.issue(
            actor,
            is_agent,
            pod.as_ref(),
            req.create_revision,
            &csr_der,
            SystemTime::now(),
        ) {
            Ok(leaf) => Ok(PodCsrResponse {
                identity: leaf.identity.to_string(),
                serial: format!("{:032x}", leaf.serial),
                cert_pem: leaf.to_pem(),
                not_after_ms: leaf
                    .not_after
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .map_or(0, |d| d.as_millis() as u64),
            }),
            Err(e) => Err(self.pod_csr_error(actor, name, e)),
        }
    }

    /// Map an issuer-core refusal to the wire error, denial-auditing
    /// the authorization denials (stale incarnation, wrong Node,
    /// non-agent) that reached the core. A missing Pod is 404, a bad
    /// CSR is 400, hitting the per-incarnation unexpired-leaf cap is
    /// 429 (authorized, just too frequent, so not denial-audited),
    /// and a signing failure (e.g. an expired CA) is 503:
    /// retrying after the operator fixes the CA can succeed, and
    /// nothing was issued meanwhile.
    fn pod_csr_error(&self, actor: &str, name: &str, e: PodCsrError) -> ClientError {
        match e {
            PodCsrError::PodNotFound => ClientError::Api(Error::NotFound),
            PodCsrError::BadCsr(_) => bad(e.to_string()),
            // Authorized but too frequent: 429, and not denial-audited.
            e @ PodCsrError::TooManyLeaves { .. } => ClientError::TooManyRequests(e.to_string()),
            PodCsrError::Signing(_) => ClientError::Unavailable(e.to_string()),
            denial => {
                self.refresh_rbac();
                let policy_revision = self
                    .rbac
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .snapshot
                    .revision();
                if let Some(reason) = denial.denial_reason() {
                    self.record_denial_reason(
                        actor,
                        Verb::PodCsr,
                        PolicyKind::Pod,
                        name,
                        reason,
                        policy_revision,
                    );
                }
                ClientError::Forbidden(format!(
                    "forbidden: identity {actor:?} may not pod-csr Pod/{name} ({denial})"
                ))
            }
        }
    }

    /// Sign a Service leaf for Service `name` from the agent's CSR
    /// (fleetr-api#159). Authorization already ran at the choke
    /// point ([`Server::authorize_request`]); this re-reads the
    /// stored Service and the named endpoint Pod at one linearizable
    /// point and lets the issuer core decide against that state, so
    /// a Pod rescheduled, re-created or deselected since the
    /// authorization read is denied here, not signed for. Core
    /// denials that reach this point (a stale incarnation claim, a
    /// non-endpoint Pod, or a wrong-Node/non-agent request an
    /// all-scope policy grant or break-glass `admin` let through)
    /// are denial-audited like policy denials; a missing Service or
    /// Pod is 404 and not audited. Nothing is written to the store:
    /// the issued serial is recorded in the issuer's in-memory
    /// registry only.
    async fn service_csr(
        &self,
        actor: &str,
        name: &str,
        req: &ServiceCsrRequest,
    ) -> Result<ServiceCsrResponse, ClientError> {
        let issuer = self
            .service_csr_issuer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .ok_or_else(|| {
                ClientError::Unavailable("no Service CSR issuer installed on this server".into())
            })?;
        let csr_der = decode_csr_pem(&req.csr_pem)?;
        let at = self.read_point().await?;
        // Pin one revision so the Service and the Pod describe the
        // same moment: the selector checked is the selector stored
        // alongside the Pod it is checked against.
        let (service, pod) = self
            .read(|r| -> Result<(Option<Service>, Option<Pod>), Error> {
                let (services, revision) = r.list::<Service>(at)?;
                let service = services
                    .into_iter()
                    .find(|service| service.metadata.name == name);
                let pod = match r.get::<Pod>(&req.pod_name, Some(revision)) {
                    Ok(pod) => Some(pod),
                    Err(Error::NotFound) => None,
                    Err(e) => return Err(e),
                };
                Ok((service, pod))
            })
            .map_err(ClientError::Api)?;
        let is_agent = self.role(actor) == Some(Role::Agent);
        match issuer.issue(
            actor,
            is_agent,
            service.as_ref(),
            pod.as_ref(),
            req.create_revision,
            &csr_der,
            SystemTime::now(),
        ) {
            Ok(leaf) => Ok(ServiceCsrResponse {
                identity: leaf.identity.to_string(),
                serial: format!("{:032x}", leaf.serial),
                cert_pem: leaf.to_pem(),
                not_after_ms: leaf
                    .not_after
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .map_or(0, |d| d.as_millis() as u64),
            }),
            Err(e) => Err(self.service_csr_error(actor, name, e)),
        }
    }

    /// Map an issuer-core refusal to the wire error, denial-auditing
    /// the authorization denials (stale incarnation, non-endpoint
    /// Pod, wrong Node, non-agent) that reached the core. A missing
    /// Service or Pod is 404, a bad CSR is 400, hitting the
    /// per-holder unexpired-leaf cap is 429 (authorized, just too
    /// frequent, so not denial-audited), and a signing failure
    /// (e.g. an expired CA) is 503.
    fn service_csr_error(&self, actor: &str, name: &str, e: ServiceCsrError) -> ClientError {
        match e {
            ServiceCsrError::ServiceNotFound | ServiceCsrError::PodNotFound => {
                ClientError::Api(Error::NotFound)
            }
            ServiceCsrError::BadCsr(_) => bad(e.to_string()),
            // Authorized but too frequent: 429, and not denial-audited.
            e @ ServiceCsrError::TooManyLeaves { .. } => {
                ClientError::TooManyRequests(e.to_string())
            }
            ServiceCsrError::Signing(_) => ClientError::Unavailable(e.to_string()),
            denial => {
                self.refresh_rbac();
                let policy_revision = self
                    .rbac
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .snapshot
                    .revision();
                if let Some(reason) = denial.denial_reason() {
                    self.record_denial_reason(
                        actor,
                        Verb::ServiceCsr,
                        PolicyKind::Service,
                        name,
                        reason,
                        policy_revision,
                    );
                }
                ClientError::Forbidden(format!(
                    "forbidden: identity {actor:?} may not service-csr Service/{name} ({denial})"
                ))
            }
        }
    }

    fn lock(&self) -> MutexGuard<'_, Core> {
        // A panic while holding the lock leaves the state consistent (writes are single
        // store applies), so a poisoned lock is still usable.
        self.core.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Runs `f` on the local Api and wakes watch streams. Hosts use it for their own writes
    /// (e.g. compaction) so that watchers see them.
    ///
    /// # Panics
    /// If the server is replicated: a member's store changes only through Raft.
    pub fn with_api<R>(&self, f: impl FnOnce(&mut Api) -> R) -> R {
        let mut core = self.lock();
        let Core::Local(api) = &mut *core else {
            panic!("with_api needs a single-node server");
        };
        let r = f(api);
        self.rev.send_replace(api.current_revision());
        r
    }

    fn is_replicated(&self) -> bool {
        matches!(*self.lock(), Core::Replicated(_))
    }

    /// Read the local store, which on a replicated server may lag the leader. A local
    /// server's Reader carries the Api's archived audit records, so watch polls and
    /// audit queries see compacted revisions too.
    fn read<R>(&self, f: impl FnOnce(Reader) -> R) -> R {
        let core = self.lock();
        match &*core {
            Core::Local(api) => f(api.reader()),
            Core::Replicated(r) => f(Reader::new(r.host.store())),
        }
    }

    /// Advance a replicated member by one tick; also flushes expired
    /// denial audit records on a local server.
    pub fn tick(&self) -> std::io::Result<()> {
        self.flush_denials();
        self.drive(|r| r.host.tick())
    }

    /// Deliver an envelope from another member. A no-op on a local server.
    pub fn deliver(&self, env: Envelope) -> std::io::Result<()> {
        self.drive(|r| r.host.receive(env))
    }

    fn drive(
        &self,
        f: impl FnOnce(&mut Replicated) -> std::io::Result<Out>,
    ) -> std::io::Result<()> {
        let mut core = self.lock();
        let Core::Replicated(r) = &mut *core else {
            return Ok(());
        };
        // On an I/O error the member's partial output is lost; the waiting requests time
        // out and the host decides what to do about its disk.
        let out = f(r)?;
        r.settle(out);
        self.rev.send_replace(r.host.store().current_revision());
        Ok(())
    }

    /// Submit `write` to the member and wait for its replicated outcome.
    async fn replicated_write(&self, write: Write) -> Result<Revision, ClientError> {
        let (tx, rx) = oneshot::channel();
        {
            let mut core = self.lock();
            let Core::Replicated(r) = &mut *core else {
                unreachable!("only replicated servers submit writes");
            };
            let (req, out) =
                (r.host.submit(write)).map_err(|e| ClientError::Unavailable(e.to_string()))?;
            r.writes.insert(req, tx);
            r.settle(out);
            self.rev.send_replace(r.host.store().current_revision());
        }
        match tokio::time::timeout(CLUSTER_TIMEOUT, rx).await {
            // A leader RBAC denial returns the same 403 shape as a local one.
            Ok(Ok(Err(Error::Forbidden(msg)))) => Err(ClientError::Forbidden(msg)),
            Ok(Ok(result)) => result.map_err(ClientError::Api),
            _ => Err(ClientError::Unavailable(
                "write not confirmed in time".into(),
            )),
        }
    }

    /// A linearizable read point: a revision that includes every write acknowledged before
    /// now. `None` on a local server, which reads its own latest state.
    async fn read_point(&self) -> Result<Option<Revision>, ClientError> {
        let (tx, rx) = oneshot::channel();
        {
            let mut core = self.lock();
            let Core::Replicated(r) = &mut *core else {
                return Ok(None);
            };
            let (req, out) =
                (r.host.read()).map_err(|e| ClientError::Unavailable(e.to_string()))?;
            r.reads.insert(req, tx);
            r.settle(out);
        }
        match tokio::time::timeout(CLUSTER_TIMEOUT, rx).await {
            Ok(Ok(Ok(rev))) => Ok(Some(rev)),
            // An expired read (no leader answered, or too many pending) maps
            // through `Error::Expired` to 503, like an expired write.
            Ok(Ok(Err(e))) => Err(ClientError::Api(e)),
            _ => Err(ClientError::Unavailable(
                "read not confirmed in time".into(),
            )),
        }
    }

    /// The revision a read uses: the `rev` or `time` parameter, else a linearizable read
    /// point (`None` = the local latest).
    async fn read_at(&self, query: &str) -> Result<Option<Revision>, ClientError> {
        match self.read(|r| read_rev(r, query))? {
            Some(rev) => Ok(Some(rev)),
            None => self.read_point().await,
        }
    }

    /// The stored version of `name`, read at a linearizable point.
    async fn version_of<T: Resource>(&self, name: &str) -> Result<Revision, ClientError> {
        let at = self.read_point().await?;
        let obj = (self.read(|r| r.get::<T>(name, at))).map_err(ClientError::Api)?;
        Ok(obj.meta().resource_version)
    }

    async fn create<T: Resource>(&self, mut obj: T, audit: Audit) -> Result<T, ClientError> {
        self.check_escalation(&obj, &audit)?;
        obj.reset_status();
        if !self.is_replicated() {
            return self
                .with_api(|a| {
                    a.set_time(now_ms());
                    a.create(obj, audit)
                })
                .map_err(ClientError::Api);
        }
        let json = to_canonical_json(&obj);
        let mut write =
            Write::put_as(Verb::Create, obj, audit, now_ms()).map_err(ClientError::Api)?;
        // A create is a CAS on "absent", whatever version the client sent.
        write.expected = 0;
        let rev = self.replicated_write(write).await.map_err(|e| match e {
            ClientError::Api(Error::Conflict { .. }) => ClientError::Api(Error::AlreadyExists),
            e => e,
        })?;
        at_rev(&json, rev, rev)
    }

    async fn update<T: Resource>(&self, obj: T, audit: Audit) -> Result<T, ClientError> {
        self.update_as(UpdateKind::Spec, obj, audit).await
    }

    async fn update_status<T: Resource>(&self, obj: T, audit: Audit) -> Result<T, ClientError> {
        self.update_as(UpdateKind::Status, obj, audit).await
    }

    async fn update_as<T: Resource>(
        &self,
        how: UpdateKind,
        obj: T,
        audit: Audit,
    ) -> Result<T, ClientError> {
        // Server-owned status fields (a Node's `status.podCidr`) may be set
        // only by a status write holding `status`/`all` on the kind
        // (enforce mode; the Admin/Node matrix row in log-only mode). On a
        // replicated server the leader decides and strips, so the origin
        // keeps the submitted value and never lets its snapshot determine
        // stripping.
        let verb = match how {
            UpdateKind::Spec => Verb::Update,
            UpdateKind::Status => Verb::Status,
        };
        if verb == Verb::Update {
            self.check_escalation(&obj, &audit)?;
        }
        let (mode, snapshot) = {
            let rbac = self.rbac.lock().unwrap_or_else(|e| e.into_inner());
            (rbac.mode, rbac.snapshot.clone())
        };
        let may_set_server_owned = match mode {
            RbacMode::Enforce if self.is_replicated() => true,
            RbacMode::Enforce => {
                verb == Verb::Status
                    && may_set_server_owned_field(
                        &snapshot,
                        &audit.actor,
                        PolicyKind::from(T::KIND),
                    )
            }
            RbacMode::LogOnly => {
                matches!(self.role(&audit.actor), Some(Role::Admin | Role::Node))
            }
        };
        if !self.is_replicated() {
            return self
                .with_api(|a| {
                    a.set_time(now_ms());
                    a.update_as(how, obj, audit, may_set_server_owned)
                })
                .map_err(ClientError::Api);
        }
        // Read the stored object at a linearizable point and merge here, at the origin. The
        // write below is a CAS at the version that was read, so the carried-over fields
        // are those of exactly the version the write replaces; any write in between
        // makes it a Conflict. The leader re-merges before proposing (fleetr-api#141),
        // so this origin merge is advisory, not the ownership guarantee.
        let expected = obj.meta().resource_version;
        let at = self.read_point().await?;
        let stored = (self.read(|r| r.get::<T>(&obj.meta().name, at))).map_err(ClientError::Api)?;
        if expected == 0 || stored.meta().resource_version != expected {
            // 0 would mean "must not exist" to the store; an update needs an existing object.
            let actual = stored.meta().resource_version;
            return Err(ClientError::Api(Error::Conflict { actual }));
        }
        let create_rev = stored.meta().create_revision;
        let merged =
            merge_update(how, &stored, obj, may_set_server_owned).map_err(ClientError::Api)?;
        let json = to_canonical_json(&merged);
        let write = Write::put_as(verb, merged, audit, now_ms()).map_err(ClientError::Api)?;
        let rev = self.replicated_write(write).await.map_err(|e| match e {
            ClientError::Api(Error::Conflict { actual: 0 }) => ClientError::Api(Error::NotFound),
            e => e,
        })?;
        // The leader may have stripped a server-owned field; answer with
        // what actually landed for Node/Service status writes.
        if mode == RbacMode::Enforce
            && verb == Verb::Status
            && matches!(T::KIND, Kind::Node | Kind::Service)
        {
            let name = merged_name(&json);
            if let (Some(name), Ok(_)) = (name, self.read_point().await) {
                if let Ok(stored) = self.read(|r| r.get::<T>(&name, Some(rev))) {
                    return Ok(stored);
                }
            }
        }
        at_rev(&json, rev, create_rev)
    }

    /// Bind Pod `pod_name` as `req` says; atomic in both modes (see [`Api::bind`]).
    async fn bind(
        &self,
        pod_name: &str,
        req: &BindRequest,
        audit: Audit,
    ) -> Result<Pod, ClientError> {
        let api = ClientError::Api;
        if !self.is_replicated() {
            return self
                .with_api(|a| {
                    a.set_time(now_ms());
                    a.bind(
                        pod_name,
                        req.expected_pod_version,
                        &req.node_name,
                        req.expected_node_version,
                        audit,
                    )
                })
                .map_err(api);
        }
        // Read both objects at a linearizable point and check them here, at the origin;
        // the write below is a two-key CAS at exactly those versions, so anything that
        // moved either object in between makes it a Conflict instead of a stale bind.
        crate::api::check_audit(&audit).map_err(api)?;
        let at = self.read_point().await?;
        let (mut pod, ops) = (self.read(|r| {
            r.bind_ops(
                pod_name,
                req.expected_pod_version,
                &req.node_name,
                req.expected_node_version,
                at,
            )
        }))
        .map_err(api)?;
        let write = Write::bind(ops, audit, now_ms()).map_err(api)?;
        let rev = self.replicated_write(write).await.map_err(|e| match e {
            // An expected version is never 0 here, so a "does not exist" mismatch means
            // the Pod or the Node was deleted after the read.
            ClientError::Api(Error::Conflict { actual: 0 }) => ClientError::Api(Error::NotFound),
            e => e,
        })?;
        pod.metadata.resource_version = rev;
        Ok(pod)
    }

    async fn delete<T: Resource>(
        &self,
        name: &str,
        expected: Option<Revision>,
        audit: Audit,
    ) -> Result<Revision, ClientError> {
        if !self.is_replicated() {
            return self
                .with_api(|a| {
                    a.set_time(now_ms());
                    a.delete::<T>(name, expected, audit)
                })
                .map_err(ClientError::Api);
        }
        let api = ClientError::Api;
        match expected {
            // An explicit precondition deletes exactly that version or conflicts;
            // it never retries, however the object moved in between.
            Some(e) if e != 0 => {
                let write = Write::delete::<T>(name, e, audit, now_ms()).map_err(api)?;
                self.replicated_write(write).await.map_err(|e| match e {
                    ClientError::Api(Error::Conflict { actual: 0 }) => api(Error::NotFound),
                    e => e,
                })
            }
            // The impossible precondition 0: report what is stored, delete nothing.
            Some(_) => {
                let actual = self.version_of::<T>(name).await?;
                Err(api(Error::Conflict { actual }))
            }
            // No precondition: delete what is stored, like the single-node Api. Each
            // attempt reads the version then CAS-deletes at it; a write landing in
            // between is retried against the new version (bounded, see
            // `retry_blind_delete`) instead of surfacing a spurious Conflict.
            None => {
                retry_blind_delete(|| {
                    let audit = audit.clone();
                    async move {
                        let expected = self.version_of::<T>(name).await?;
                        let write =
                            Write::delete::<T>(name, expected, audit, now_ms()).map_err(api)?;
                        self.replicated_write(write).await
                    }
                })
                .await
            }
        }
    }

    /// Accepts mutual-TLS connections on `listener` forever with the default
    /// [`ServeLimits`]. `tls` must require client certificates (`fleetr_pki::server_config`
    /// does).
    pub async fn serve(
        self: Arc<Self>,
        listener: TcpListener,
        tls: Arc<ServerConfig>,
    ) -> std::io::Result<()> {
        self.serve_with(listener, tls, ServeLimits::default()).await
    }

    /// Like [`Server::serve`] with explicit connection limits.
    ///
    /// Never returns: an `accept()` error is transient in practice (EMFILE under fd pressure,
    /// ECONNABORTED for a peer that left the backlog), and this crate cannot tell the rare
    /// fatal one apart, so the loop sleeps with exponential backoff (see [`accept_backoff`])
    /// and tries again. The `io::Result` return type is kept for callers that `?` it.
    ///
    /// Connection tasks are owned by this future (a `JoinSet`), so aborting or
    /// dropping it closes existing connections instead of leaving them serving
    /// from a dropped `Server` (fleetr-api#139).
    // shortcut: accept errors are retried forever and not logged (this crate has no logging
    // dependency); they are recorded for `Server::accept_errors` instead. Revisit with a
    // log line when a logging facade is adopted.
    pub async fn serve_with(
        self: Arc<Self>,
        listener: TcpListener,
        tls: Arc<ServerConfig>,
        limits: ServeLimits,
    ) -> std::io::Result<()> {
        let acceptor = TlsAcceptor::from(tls);
        let permits = Arc::new(Semaphore::new(limits.max_connections));
        let handshake_permits = Arc::new(Semaphore::new(limits.max_handshakes));
        // Owned by this future: dropping/aborting it aborts every connection
        // task, closing pooled client connections with it (fleetr-api#139).
        let mut connections = tokio::task::JoinSet::new();
        loop {
            // Reap finished connections so the set does not grow without bound.
            while connections.try_join_next().is_some() {}
            let tcp = match listener.accept().await {
                Ok((tcp, _)) => {
                    self.accept_errors
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .record_success();
                    tcp
                }
                Err(e) => {
                    let consecutive = self
                        .accept_errors
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .record_error(&e);
                    tokio::time::sleep(accept_backoff(consecutive)).await;
                    continue;
                }
            };
            // Over the handshake cap: close at once (see `ServeLimits`). The connection
            // cap is only taken after a successful handshake, so unauthenticated peers
            // cannot occupy it.
            let Ok(handshake_permit) = handshake_permits.clone().try_acquire_owned() else {
                continue;
            };
            let acceptor = acceptor.clone();
            let server = self.clone();
            let permits = permits.clone();
            connections.spawn(async move {
                // A failed or stalled handshake (missing or foreign certificate, silent peer)
                // just drops the connection, releasing the handshake permit.
                let Ok(Ok(stream)) =
                    tokio::time::timeout(limits.handshake_timeout, acceptor.accept(tcp)).await
                else {
                    return;
                };
                // Authenticated now: move from the handshake pool to the connection cap.
                // Over the connection cap: close at once (see `ServeLimits`).
                let Ok(permit) = permits.try_acquire_owned() else {
                    return;
                };
                drop(handshake_permit);
                // Held until the connection ends, whatever way it ends.
                let _permit = permit;
                let actor = peer_actor(stream.get_ref().1);
                let svc = hyper::service::service_fn(move |req| {
                    let (server, actor) = (server.clone(), actor.clone());
                    async move { Ok::<_, Infallible>(server.handle(&actor, req).await) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .timer(TokioTimer::new())
                    .header_read_timeout(limits.header_timeout)
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    }

    /// The authorization choke point: RBAC evaluation plus, in log-only
    /// mode, the configured verb matrix as the authority.
    fn authorize_request(
        &self,
        actor: &str,
        method: &Method,
        segs: &[&str],
        query: &str,
        body: &[u8],
    ) -> Result<(), ClientError> {
        if actor.is_empty() {
            return forbidden("the client certificate has no identity".into());
        }
        self.flush_denials();
        self.refresh_rbac();
        // Health has no RBAC policy verb (`policy_request` returns
        // `None` for it), so the configured matrix is checked here
        // directly in log-only mode; in enforce mode the policy path
        // replaces the matrix and health stays exempt, as before.
        if method == Method::GET && segs == ["healthz"] {
            let mode = self.rbac.lock().unwrap_or_else(|e| e.into_inner()).mode;
            return match mode {
                RbacMode::Enforce => Ok(()),
                RbacMode::LogOnly => authorize_with_matrix(
                    &self.verb_matrix(),
                    actor,
                    self.role(actor),
                    method,
                    segs,
                    query,
                    body,
                    None,
                    false,
                ),
            };
        }
        let Some(request) = policy_request(
            actor,
            method,
            segs,
            query,
            body,
            |name| {
                self.read(|r| r.get::<Pod>(name, None))
                    .ok()
                    .and_then(|pod| pod.spec.node_name)
            },
            // The endpoint Pod a Service CSR request names, read
            // against the stored Service selector the same way: the
            // local store, which may lag the leader on a replicated
            // server. Only a selector-designated endpoint yields its
            // Node; a missing Service or Pod, an unparseable body and
            // a non-endpoint Pod match no self grant, and the issuer
            // core re-checks against a linearizable read.
            |name, body| {
                let req: ServiceCsrRequest = serde_json::from_slice(body).ok()?;
                let service = self.read(|r| r.get::<Service>(name, None)).ok()?;
                let pod = self.read(|r| r.get::<Pod>(&req.pod_name, None)).ok()?;
                if is_service_endpoint(&service, &pod) {
                    pod.spec.node_name
                } else {
                    None
                }
            },
            // The stored Node is read the same way as the stored Pod
            // above: the local store, which may lag the leader on a
            // replicated server (module docs, fleetr-api#133). A missing
            // Node or an unparseable body is not "capacity only".
            |name, body| {
                let Some(submitted) = std::str::from_utf8(body)
                    .ok()
                    .and_then(|text| crate::types::from_json::<Node>(text).ok())
                else {
                    return false;
                };
                self.read(|r| r.get::<Node>(name, None))
                    .is_ok_and(|stored| submitted.spec.differs_at_most_in_capacity(&stored.spec))
            },
        ) else {
            return Ok(());
        };
        let (mode, snapshot) = {
            let rbac = self.rbac.lock().unwrap_or_else(|e| e.into_inner());
            (rbac.mode, rbac.snapshot.clone())
        };
        if let Decision::Deny(denial) = evaluate(&snapshot, &request) {
            // Design doc section 3: on a replicated server a write's HTTP
            // check is advisory only. This snapshot can be stale in both
            // directions, so it must neither resurrect a revoked write
            // nor deny a just-granted one; the leader re-evaluates in
            // `Member::propose` and its denial returns through
            // `replicated_write` in the same 403 shape. Reads, watch,
            // logs, plan, audit and metrics keep denying locally, and a
            // non-replicated server keeps denying writes locally.
            let advisory_write = mode == RbacMode::Enforce
                && self.is_replicated()
                && matches!(
                    request.verb,
                    Verb::Create | Verb::Update | Verb::Delete | Verb::Status | Verb::Bind
                );
            if mode == RbacMode::Enforce && !advisory_write {
                self.record_denial(&denial, snapshot.revision());
                return forbidden(denial.to_string());
            }
            let line = format!("would deny: {denial}");
            eprintln!("rbac: {line}");
            let mut rbac = self.rbac.lock().unwrap_or_else(|e| e.into_inner());
            if rbac.would_deny.len() >= 1024 {
                rbac.would_deny.remove(0);
            }
            rbac.would_deny.push(line);
        }
        match mode {
            RbacMode::Enforce => Ok(()),
            RbacMode::LogOnly => authorize_with_matrix(
                &self.verb_matrix(),
                actor,
                self.role(actor),
                method,
                segs,
                query,
                body,
                request.pod_node_name.as_deref(),
                request.node_spec_capacity_only,
            ),
        }
    }

    async fn handle(self: Arc<Self>, actor: &str, req: Request<Incoming>) -> Resp {
        // Classify before routing so denials, bad requests and
        // unmatched paths are counted under their template too; the
        // monotonic clock is read here, at the server boundary, and
        // the counting core stays sans-IO.
        let template = route_template(req.method(), req.uri().path());
        let started = Instant::now();
        let resp = match self.clone().route(actor, req).await {
            Ok(r) => r,
            Err(e) => json_resp(status_of(&e), &e),
        };
        self.request_metrics
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record(template, resp.status().as_u16(), started.elapsed());
        resp
    }

    async fn route(
        self: Arc<Self>,
        actor: &str,
        req: Request<Incoming>,
    ) -> Result<Resp, ClientError> {
        let (parts, body) = req.into_parts();
        let path = parts.uri.path().to_string();
        let query = parts.uri.query().unwrap_or("").to_string();
        let reason = parts
            .headers
            .get(REASON_HEADER)
            .map(|v| String::from_utf8(v.as_bytes().to_vec()))
            .transpose()
            .map_err(|_| bad("reason is not UTF-8"))?;
        let body = Limited::new(body, MAX_BODY)
            .collect()
            .await
            .map_err(|e| bad(format!("reading body: {e}")))?
            .to_bytes();
        let segs: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        self.authorize_request(actor, &parts.method, &segs, &query, &body)?;
        match (&parts.method, segs.as_slice()) {
            (&Method::GET, ["healthz"]) => Ok(json_resp(StatusCode::OK, &self.health_body())),
            (&Method::POST, ["v1", "plan"]) => {
                let req: PlanRequest =
                    serde_json::from_slice(&body).map_err(|e| bad(e.to_string()))?;
                Ok(json_resp(StatusCode::OK, &self.plan(&req).await?))
            }
            (&Method::GET, ["v1", "watch"]) => self.watch(actor, &query),
            (&Method::GET, ["v1", "Pod", name, "logs"]) => {
                let log_query = parse_log_query(&query)?;
                Ok(json_resp(
                    StatusCode::OK,
                    &self.pod_logs(name, &log_query).await?,
                ))
            }
            (&Method::GET, ["v1", "metrics"]) => {
                let metrics_query = parse_metrics_query(&query)?;
                Ok(json_resp(
                    StatusCode::OK,
                    &self.metrics(&metrics_query).await?,
                ))
            }
            (&Method::POST, ["v1", "audit"]) => {
                let f: AuditFilter =
                    serde_json::from_slice(&body).map_err(|e| bad(e.to_string()))?;
                Ok(json_resp(StatusCode::OK, &self.audit(&f)?))
            }
            (&Method::POST, ["v1", "Pod", name, "bind"]) => {
                let b: BindRequest =
                    serde_json::from_slice(&body).map_err(|e| bad(e.to_string()))?;
                let audit = Audit {
                    actor: actor.to_string(),
                    reason,
                };
                let pod = self.bind(name, &b, audit).await?;
                Ok(json_resp(StatusCode::OK, &pod))
            }
            (&Method::POST, ["v1", "Pod", name, "csr"]) => {
                let req: PodCsrRequest =
                    serde_json::from_slice(&body).map_err(|e| bad(e.to_string()))?;
                Ok(json_resp(
                    StatusCode::OK,
                    &self.pod_csr(actor, name, &req).await?,
                ))
            }
            (&Method::POST, ["v1", "Service", name, "csr"]) => {
                let req: ServiceCsrRequest =
                    serde_json::from_slice(&body).map_err(|e| bad(e.to_string()))?;
                Ok(json_resp(
                    StatusCode::OK,
                    &self.service_csr(actor, name, &req).await?,
                ))
            }
            (&Method::PUT, ["v1", kind, name, "status"]) => {
                let call = Call {
                    method: &Method::PUT,
                    name: Some(name),
                    query: &query,
                    body: &body,
                    audit: Audit {
                        actor: actor.to_string(),
                        reason,
                    },
                };
                let (status, v) = by_kind!(parse_kind(kind)?, status_call(&self, call))?;
                Ok(json_resp(status, &v))
            }
            (method, ["v1", kind, rest @ ..]) if rest.len() <= 1 => {
                let call = Call {
                    method,
                    name: rest.first().copied(),
                    query: &query,
                    body: &body,
                    audit: Audit {
                        actor: actor.to_string(),
                        reason,
                    },
                };
                let (status, v) = by_kind!(parse_kind(kind)?, object_call(&self, call))?;
                Ok(json_resp(status, &v))
            }
            _ => Err(bad(format!("no route: {} {path}", parts.method))),
        }
    }

    fn audit(&self, f: &AuditFilter) -> Result<Vec<AuditEntry>, ClientError> {
        self.flush_denials();
        let q = AuditQuery {
            key_prefix: f.prefix.as_bytes().to_vec(),
            actor: f.actor.clone(),
            revisions: f.from_rev.unwrap_or(0)..=f.to_rev.unwrap_or(Revision::MAX),
            ..AuditQuery::default()
        };
        let records = match &*self.lock() {
            Core::Local(api) => api.audit(&q).map_err(ClientError::Api)?,
            Core::Replicated(r) => r
                .host
                .audit(&q)
                .map_err(|e| ClientError::Api(Error::Io(e.to_string())))?,
        };
        Ok(records
            .into_iter()
            .map(|r| AuditEntry {
                revision: r.revision,
                key: String::from_utf8_lossy(&r.key).into_owned(),
                delete: r.op == AuditOp::Delete,
                actor: r.actor,
                reason: r.reason,
                time_ms: r.time_ms,
                denial: r.denial.as_ref().map(DenialInfo::from),
            })
            .collect())
    }

    fn watch(self: Arc<Self>, actor: &str, query: &str) -> Result<Resp, ClientError> {
        let from = num_param(query, "from")?.unwrap_or(0);
        let kind = query_param(query, "kind").map(parse_kind).transpose()?;
        let mut w: Watch = (self.read(|r| r.watch(kind, from))).map_err(ClientError::Api)?;
        let (tx, rx) = mpsc::channel(64);
        let mut revs = self.rev.subscribe();
        let rbac = self.rbac.clone();
        let actor = actor.to_string();
        tokio::spawn(async move {
            loop {
                // Re-check on every wake: a snapshot change that revokes
                // this watch terminates it with a Forbidden line.
                self.refresh_rbac();
                {
                    let (mode, snapshot) = {
                        let state = rbac.lock().unwrap_or_else(|e| e.into_inner());
                        (state.mode, state.snapshot.clone())
                    };
                    if mode == RbacMode::Enforce {
                        let request = match kind {
                            Some(kind) => PolicyRequest::kinded(
                                &actor,
                                Verb::Watch,
                                PolicyKind::from(kind),
                                None::<&str>,
                            ),
                            None => PolicyRequest::watch_all(&actor),
                        };
                        if let Decision::Deny(denial) = evaluate(&snapshot, &request) {
                            self.record_denial(&denial, snapshot.revision());
                            let _ = tx
                                .send(line(&WatchLine::Error(ClientError::Forbidden(
                                    denial.to_string(),
                                ))))
                                .await;
                            return;
                        }
                    }
                }
                // Mark the signal seen before polling, so a write after the poll wakes us.
                revs.borrow_and_update();
                let polled = self.read(|r| r.poll(&mut w));
                match polled {
                    Ok(events) => {
                        for e in events {
                            if tx.send(line(&WatchLine::Event(e))).await.is_err() {
                                return;
                            }
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(line(&WatchLine::Error(ClientError::Api(e)))).await;
                        return;
                    }
                }
                tokio::select! {
                    changed = revs.changed() => if changed.is_err() { return },
                    _ = tx.closed() => return,
                }
            }
        });
        Ok(Response::builder()
            .header("content-type", "application/x-ndjson")
            .body(ChannelBody(rx).boxed())
            .expect("static response parts are valid"))
    }
}

/// The route template a request counts under in
/// [`Server::request_metrics`]: the matched route with kind and name
/// replaced by placeholders, so cardinality is bounded by this table
/// (15 templates) plus [`UNMATCHED_ROUTE`]. An unknown kind, an
/// unsupported method on a known path, and every other path are
/// `unmatched`, never a per-path entry. This mirrors the match in
/// `route`/`object_call`; keep them in step.
fn route_template(method: &Method, path: &str) -> &'static str {
    let segs: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    match (method, segs.as_slice()) {
        (&Method::GET, ["healthz"]) => "GET /healthz",
        (&Method::POST, ["v1", "plan"]) => "POST /v1/plan",
        (&Method::GET, ["v1", "watch"]) => "GET /v1/watch",
        (&Method::GET, ["v1", "Pod", _, "logs"]) => "GET /v1/Pod/{name}/logs",
        (&Method::GET, ["v1", "metrics"]) => "GET /v1/metrics",
        (&Method::POST, ["v1", "audit"]) => "POST /v1/audit",
        (&Method::POST, ["v1", "Pod", _, "bind"]) => "POST /v1/Pod/{name}/bind",
        (&Method::POST, ["v1", "Pod", _, "csr"]) => "POST /v1/Pod/{name}/csr",
        (&Method::POST, ["v1", "Service", _, "csr"]) => "POST /v1/Service/{name}/csr",
        (&Method::PUT, ["v1", kind, _, "status"]) if parse_kind(kind).is_ok() => {
            "PUT /v1/{kind}/{name}/status"
        }
        (&Method::GET, ["v1", kind]) if parse_kind(kind).is_ok() => "GET /v1/{kind}",
        (&Method::POST, ["v1", kind]) if parse_kind(kind).is_ok() => "POST /v1/{kind}",
        (&Method::GET, ["v1", kind, _]) if parse_kind(kind).is_ok() => "GET /v1/{kind}/{name}",
        (&Method::PUT, ["v1", kind, _]) if parse_kind(kind).is_ok() => "PUT /v1/{kind}/{name}",
        (&Method::DELETE, ["v1", kind, _]) if parse_kind(kind).is_ok() => {
            "DELETE /v1/{kind}/{name}"
        }
        _ => UNMATCHED_ROUTE,
    }
}

/// Body of `POST /v1/Pod/{name}/bind`: the Node to bind to and the versions of the Pod and
/// the Node the caller saw. Both are CAS preconditions (see [`Api::bind`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BindRequest {
    pub node_name: String,
    pub expected_pod_version: Revision,
    pub expected_node_version: Revision,
}

/// Body of `POST /v1/Pod/{name}/csr`: the Pod incarnation the agent
/// claims to run and its certificate signing request as PEM text. The
/// identity the CSR requests is ignored; the server stamps the
/// authorized Pod identity (see [`crate::pod_csr`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PodCsrRequest {
    pub create_revision: u64,
    pub csr_pem: String,
}

/// Body of a `POST /v1/Pod/{name}/csr` answer: the signed Pod leaf.
/// `identity` is the stamped `pod.<name>.r<createRevision>` identity,
/// `serial` its serial as 32 hex digits (the revocation name), and
/// `not_after_ms` its expiry as ms since the Unix epoch. The leaf's
/// private key never left the agent; only the certificate returns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PodCsrResponse {
    pub identity: String,
    pub serial: String,
    pub cert_pem: String,
    pub not_after_ms: u64,
}

/// Body of `POST /v1/Service/{name}/csr`: the endpoint Pod
/// incarnation the agent claims to run and its certificate signing
/// request as PEM text. The identity the CSR requests is ignored;
/// the server stamps the authorized Service identity (see
/// [`crate::service_csr`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServiceCsrRequest {
    pub pod_name: String,
    pub create_revision: u64,
    pub csr_pem: String,
}

/// Body of a `POST /v1/Service/{name}/csr` answer: the signed
/// Service leaf. `identity` is the stamped `svc.<name>` identity,
/// `serial` its serial as 32 hex digits (the revocation name), and
/// `not_after_ms` its expiry as ms since the Unix epoch. The leaf's
/// private key never left the agent; only the certificate returns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServiceCsrResponse {
    pub identity: String,
    pub serial: String,
    pub cert_pem: String,
    pub not_after_ms: u64,
}

/// Largest accepted CSR PEM text. A P-384 CSR is well under a kilobyte
/// of DER; this bounds the untrusted text before parsing (the DER cap
/// itself is in `fleetr_pki::Ca::sign_pod_csr`).
const MAX_CSR_PEM: usize = 64 * 1024;

/// Decode the one CSR PEM block a CSR request carries: exactly
/// one block, tagged `CERTIFICATE REQUEST` (or the legacy
/// `NEW CERTIFICATE REQUEST`), with nothing but whitespace around it.
/// Anything else is a bad request, never a guess at which block the
/// caller meant.
fn decode_csr_pem(text: &str) -> Result<Vec<u8>, ClientError> {
    if text.len() > MAX_CSR_PEM {
        return Err(bad("csrPem is too large"));
    }
    let blocks = pem::parse_many(text).map_err(|e| bad(format!("bad csrPem: {e}")))?;
    let [block] = blocks.as_slice() else {
        return Err(bad("csrPem must contain exactly one PEM block"));
    };
    let tag = block.tag();
    if tag != "CERTIFICATE REQUEST" && tag != "NEW CERTIFICATE REQUEST" {
        return Err(bad(format!(
            "csrPem block is {tag:?}, want a certificate signing request"
        )));
    }
    // `pem::parse_many` finds blocks anywhere in the text; require the
    // trimmed text to be exactly that block, so leading/trailing
    // garbage cannot smuggle a second reading of the request.
    let trimmed = text.trim();
    if !trimmed.starts_with(&format!("-----BEGIN {tag}-----"))
        || !trimmed.ends_with(&format!("-----END {tag}-----"))
    {
        return Err(bad("csrPem must be exactly one PEM block"));
    }
    Ok(block.contents().to_vec())
}

/// Objects a dry run would apply, matched by name within a kind (mirrors
/// `fleetr_ctrl::plan::Proposed`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PlanRequest {
    #[serde(default)]
    pub deployments: Vec<Deployment>,
    #[serde(default)]
    pub pods: Vec<Pod>,
    #[serde(default)]
    pub nodes: Vec<Node>,
}

impl PlanRequest {
    /// Check every proposed object on its own; the first invalid one is reported.
    fn validate(&self) -> Result<(), ClientError> {
        fn check(r: Result<(), Vec<crate::types::ValidationError>>) -> Result<(), ClientError> {
            r.map_err(|e| ClientError::Api(Error::Invalid(e)))
        }
        for d in &self.deployments {
            check(d.validate())?;
        }
        for p in &self.pods {
            check(p.validate())?;
        }
        for n in &self.nodes {
            check(n.validate())?;
        }
        Ok(())
    }
}

/// The cluster state a plan is computed against, all read at `revision`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Snapshot {
    pub revision: Revision,
    pub nodes: Vec<Node>,
    pub pods: Vec<Pod>,
    pub deployments: Vec<Deployment>,
}

/// A Pod of a Deployment replaced on a different Node.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PlanMove {
    pub deleted: String,
    pub from: String,
    pub created: String,
    /// `None` when the replacement fits on no Node.
    pub to: Option<String>,
}

/// A new Pod and the Node it would be bound to.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PlannedPod {
    pub pod: String,
    /// `None`: unschedulable.
    pub node: Option<String>,
}

/// An existing Pod that would be bound to a Node.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PlannedBind {
    pub pod: String,
    pub node: String,
}

/// What the controllers would do (mirrors `fleetr_ctrl::plan::Plan`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Plan {
    pub created: Vec<PlannedPod>,
    pub deleted: Vec<String>,
    pub bound: Vec<PlannedBind>,
    pub rescheduled: Vec<PlanMove>,
    pub nodes_not_ready: Vec<String>,
    /// False when the planner did not settle within its pass limit.
    pub converged: bool,
}

/// Body of a `POST /v1/plan` answer.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PlanResponse {
    /// The store revision the plan was computed against.
    pub revision: Revision,
    pub plan: Plan,
}

/// The dry-run planner the host installs with [`Server::set_planner`]. It gets the proposal
/// and a snapshot by shared reference and has no store handle, so it cannot write.
pub trait Planner: Send + Sync {
    fn plan(&self, snapshot: &Snapshot, proposed: &PlanRequest) -> Plan;
}

/// A historical log query (fleetr#145): an inclusive time window over stored
/// record timestamps (epoch milliseconds; either bound may be open) and a
/// label selector (every pair must match the labels snapshotted with the
/// stored segment). The empty query is the plain live fetch. On the route it
/// travels as `since_ms`, `until_ms` and repeatable percent-encoded
/// `label=key=value` parameters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogQuery {
    pub since_ms: Option<u64>,
    pub until_ms: Option<u64>,
    pub labels: BTreeMap<String, String>,
}

impl LogQuery {
    pub fn is_empty(&self) -> bool {
        self.since_ms.is_none() && self.until_ms.is_none() && self.labels.is_empty()
    }

    /// Reject an inverted window and label keys that cannot be a selector.
    pub fn validate(&self) -> Result<(), ClientError> {
        if let (Some(since), Some(until)) = (self.since_ms, self.until_ms) {
            if since > until {
                return Err(bad(format!(
                    "log query since_ms {since} is after until_ms {until}"
                )));
            }
        }
        for key in self.labels.keys() {
            if key.is_empty() || key.contains('=') {
                return Err(bad(format!("bad log query label key {key:?}")));
            }
        }
        Ok(())
    }
}

/// Parse the logs route's query string into a [`LogQuery`]; unknown
/// parameters are rejected rather than silently ignored, so a typo cannot
/// turn a historical query into a plain live fetch.
fn parse_log_query(query: &str) -> Result<LogQuery, ClientError> {
    let mut out = LogQuery::default();
    for kv in query.split('&').filter(|kv| !kv.is_empty()) {
        let (name, value) = kv
            .split_once('=')
            .ok_or_else(|| bad(format!("bad log query parameter {kv:?}")))?;
        match name {
            "since_ms" | "until_ms" => {
                let slot = if name == "since_ms" {
                    &mut out.since_ms
                } else {
                    &mut out.until_ms
                };
                if slot.is_some() {
                    return Err(bad(format!("duplicate log query parameter {name}")));
                }
                *slot = Some(
                    value
                        .parse()
                        .map_err(|_| bad(format!("bad {name}: {value}")))?,
                );
            }
            "label" => {
                let pair = percent_decode(value)?;
                let (key, val) = pair.split_once('=').ok_or_else(|| {
                    bad(format!("bad label selector {pair:?}: expected key=value"))
                })?;
                if out
                    .labels
                    .insert(key.to_string(), val.to_string())
                    .is_some()
                {
                    return Err(bad(format!("duplicate log query label key {key:?}")));
                }
            }
            other => return Err(bad(format!("unknown log query parameter {other:?}"))),
        }
    }
    out.validate()?;
    Ok(out)
}

/// Percent-encode everything outside the unreserved set, for a `label=`
/// query value (label keys/values may carry `/`, `=` or spaces).
fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn percent_decode(s: &str) -> Result<String, ClientError> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = s
                .get(i + 1..i + 3)
                .ok_or_else(|| bad(format!("bad percent-encoding in {s:?}")))?;
            out.push(
                u8::from_str_radix(hex, 16)
                    .map_err(|_| bad(format!("bad percent-encoding in {s:?}")))?,
            );
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| bad(format!("log query parameter is not UTF-8: {s:?}")))
}

/// Body of a `GET /v1/Pod/{name}/logs` answer: the Pod's whole container output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PodLogs {
    pub logs: String,
}

/// The agent log fetcher the host installs with [`Server::set_log_fetcher`]: given the
/// Node a Pod is bound to, the log address its agent registered in
/// `Node.status.logAddress`, the Pod name and the [`LogQuery`], return the Pod's
/// container output. A non-empty query reads the agent's stored logs and answers
/// `Ok("")` when nothing matches, never an error for a Pod the agent does not hold:
/// the deleted-Pod fan-out asks every Node and concatenates the matches. An `Err`
/// message should say why in terms a `ctl logs` user can act on (agent unreachable,
/// logs already reclaimed, ...); the route wraps it with the Pod, Node and address
/// and answers `Unavailable`.
pub trait LogFetcher: Send + Sync {
    fn fetch<'a>(
        &'a self,
        node: &'a str,
        address: &'a str,
        pod: &'a str,
        query: &'a LogQuery,
    ) -> Pin<Box<dyn Future<Output = Result<String, String>> + Send + 'a>>;
}

/// A metrics top query (fleetr#147): usage over the trailing `window_ms`
/// milliseconds. On the route it travels as `window_ms`; absent means
/// [`MetricsQuery::DEFAULT_WINDOW_MS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsQuery {
    pub window_ms: u64,
}

impl MetricsQuery {
    /// Window used when the route gets no `window_ms` (60s).
    pub const DEFAULT_WINDOW_MS: u64 = 60_000;
    /// Shortest accepted window (1s): below that a rate is noise.
    pub const MIN_WINDOW_MS: u64 = 1_000;
    /// Longest accepted window (1h).
    pub const MAX_WINDOW_MS: u64 = 3_600_000;

    /// Reject a window outside 1s..=1h.
    pub fn validate(&self) -> Result<(), ClientError> {
        if !(Self::MIN_WINDOW_MS..=Self::MAX_WINDOW_MS).contains(&self.window_ms) {
            return Err(bad(format!(
                "metrics window_ms {} is outside {}..={}",
                self.window_ms,
                Self::MIN_WINDOW_MS,
                Self::MAX_WINDOW_MS
            )));
        }
        Ok(())
    }
}

impl Default for MetricsQuery {
    fn default() -> Self {
        MetricsQuery {
            window_ms: Self::DEFAULT_WINDOW_MS,
        }
    }
}

/// Parse the metrics route's query string into a [`MetricsQuery`]; unknown
/// or duplicate parameters are rejected rather than silently ignored, so a
/// typo cannot turn into the default window.
fn parse_metrics_query(query: &str) -> Result<MetricsQuery, ClientError> {
    let mut out = MetricsQuery::default();
    let mut seen = false;
    for kv in query.split('&').filter(|kv| !kv.is_empty()) {
        let (name, value) = kv
            .split_once('=')
            .ok_or_else(|| bad(format!("bad metrics query parameter {kv:?}")))?;
        match name {
            "window_ms" => {
                if seen {
                    return Err(bad("duplicate metrics query parameter window_ms"));
                }
                seen = true;
                out.window_ms = value
                    .parse()
                    .map_err(|_| bad(format!("bad window_ms: {value}")))?;
            }
            other => return Err(bad(format!("unknown metrics query parameter {other:?}"))),
        }
    }
    out.validate()?;
    Ok(out)
}

/// One Pod's usage over the query window. Every measurement is `Option`:
/// `None` means the agent did not report it (never a fabricated zero).
/// `cpu_millis` is mean CPU in millicores over the window, `memory_bytes`
/// the latest sample and `memory_mean_bytes` the window mean, `restarts`
/// the container restart count in the window. `sample_age_ms` is how old
/// the newest sample was when the report was generated; `stale` flags a
/// sample too old to trust as current.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PodUsage {
    pub pod: String,
    pub node: String,
    pub cpu_millis: Option<f64>,
    pub memory_bytes: Option<f64>,
    pub memory_mean_bytes: Option<f64>,
    pub restarts: Option<f64>,
    pub sample_age_ms: Option<u64>,
    pub stale: bool,
}

/// One Node's usage and capacity over the query window; `None` means not
/// reported, as in [`PodUsage`]. `pods_running` counts the Pods the agent
/// reports running on the Node.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct NodeUsage {
    pub node: String,
    pub cpu_capacity_millis: Option<f64>,
    pub memory_capacity_bytes: Option<f64>,
    pub memory_bytes: Option<f64>,
    pub pods_running: Option<f64>,
    pub sample_age_ms: Option<u64>,
    pub stale: bool,
}

/// Body of a `GET /v1/metrics` answer. `unavailable` names the Nodes whose
/// agent could not be reached or reported nothing usable, so a partial
/// report never looks complete.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MetricsReport {
    /// When the report was generated, ms since the Unix epoch.
    pub generated_at_ms: u64,
    /// The window the usage was computed over (echoes the query).
    pub window_ms: u64,
    pub pods: Vec<PodUsage>,
    pub nodes: Vec<NodeUsage>,
    pub unavailable: Vec<String>,
}

/// The metrics fetcher the host installs with
/// [`Server::set_metrics_fetcher`]: given every Node as `(name,
/// status.logAddress)` sorted by name (`None` when the agent registered no
/// address) and the [`MetricsQuery`], return the usage report. The route
/// resolves the Node list because the host implementation has no store
/// access. A Node that cannot be reached belongs in the report's
/// `unavailable` list, not in an `Err`; `Err` is for a failure that makes
/// the whole report meaningless, and the route answers it `Unavailable`.
pub trait MetricsFetcher: Send + Sync {
    fn fetch<'a>(
        &'a self,
        nodes: &'a [(String, Option<String>)],
        query: &'a MetricsQuery,
    ) -> Pin<Box<dyn Future<Output = Result<MetricsReport, String>> + Send + 'a>>;
}

/// Body of `GET /healthz`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Health {
    pub status: String,
    pub revision: Revision,
    /// Accept failures since startup (fleetr-api#151). Defaulted on
    /// deserialize so a body from a server predating the field still
    /// parses, as zero recorded errors.
    #[serde(default)]
    pub accept_errors: HealthAcceptErrors,
}

/// The `acceptErrors` object in the `GET /healthz` body: the wire form
/// of [`AcceptErrors`], so an operator polling health can see fd-pressure
/// accept failures (for example EMFILE) without embedding the crate.
/// Reporting only: health stays 200 while serving (see the module docs).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthAcceptErrors {
    /// Total `accept()` errors since startup.
    pub count: u64,
    /// Kind of the most recent accept error (the `Debug` name of
    /// [`std::io::ErrorKind`], for example `Uncategorized` for EMFILE),
    /// absent if none has occurred.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_kind: Option<String>,
    /// Message of the most recent accept error, absent if none has
    /// occurred.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_message: Option<String>,
}

impl From<&AcceptErrors> for HealthAcceptErrors {
    fn from(errors: &AcceptErrors) -> Self {
        HealthAcceptErrors {
            count: errors.count,
            last_kind: errors.last_kind.map(|kind| format!("{kind:?}")),
            last_message: errors.last_message.clone(),
        }
    }
}

/// One pooled HTTP/1 connection: the sender half of a hyper client connection whose
/// driving task was spawned when the connection opened.
type PooledSender = hyper::client::conn::http1::SendRequest<Full<Bytes>>;

/// Mutual-TLS client for a [`Server`].
///
/// Sequential requests reuse one pooled connection: after a response body is read in
/// full, its connection returns to the pool and the next request takes it out again,
/// skipping the TCP+TLS handshake. Concurrent requests do not queue behind the pool:
/// a request that finds it empty (or finds the pooled connection already closed)
/// opens a fresh connection, and returns it afterwards only if the pool is still
/// empty. Clones share the pool (the per-request timeout stays per clone), so a
/// cloned client reuses the same idle connection. Watch streams never use or return
/// a pooled connection; each watch opens its own.
///
/// A pooled connection the server closed while idle (its keep-alive header timeout)
/// is detected before anything is written -- the sender reports closed, or waiting
/// for it to become ready fails -- and the request transparently opens a fresh
/// connection instead; that retry is safe for every method because no request bytes
/// were sent. If sending on a pooled connection fails after that point, only a `GET`
/// is retried once on a fresh connection: a non-`GET` request may already have
/// reached the server, so its error surfaces rather than risk applying a write
/// twice. A failure while reading a response body is never retried, for any method.
#[derive(Clone)]
pub struct Client {
    addr: SocketAddr,
    server_name: ServerName<'static>,
    tls: TlsConnector,
    timeout: Duration,
    pool: Arc<Mutex<Option<PooledSender>>>,
}

fn transport(e: impl std::fmt::Display) -> ClientError {
    ClientError::Transport(e.to_string())
}

fn at_query(at: At) -> String {
    match at {
        At::Latest => String::new(),
        At::Revision(r) => format!("?rev={r}"),
        At::TimeMs(t) => format!("?time={t}"),
    }
}

fn kind_name(k: Kind) -> String {
    format!("{k:?}")
}

fn build_request(
    method: Method,
    path: &str,
    reason: Option<&str>,
    body: Vec<u8>,
) -> Result<Request<Full<Bytes>>, ClientError> {
    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "fleetr");
    if let Some(r) = reason {
        req = req.header(REASON_HEADER, r.as_bytes());
    }
    req.body(Full::new(Bytes::from(body)))
        .map_err(|e| bad(e.to_string()))
}

impl Client {
    /// `server_name` must match the server certificate's identity.
    pub fn new(
        addr: SocketAddr,
        server_name: &str,
        tls: Arc<ClientConfig>,
    ) -> Result<Client, ClientError> {
        Ok(Client {
            addr,
            server_name: ServerName::try_from(server_name.to_string()).map_err(transport)?,
            tls: TlsConnector::from(tls),
            timeout: DEFAULT_REQUEST_TIMEOUT,
            pool: Arc::new(Mutex::new(None)),
        })
    }

    /// Sets the per-request timeout (default [`DEFAULT_REQUEST_TIMEOUT`]). It covers connect,
    /// TLS and HTTP handshakes, sending the request and reading the whole response. Expiry is
    /// reported as [`ClientError::Timeout`] carrying this timeout, distinct from
    /// [`ClientError::Transport`]; callers that fail over on `Transport` must also fail over on
    /// `Timeout` to keep that behavior. The request may still have been applied: read before
    /// retrying a write. A request that times out discards its connection instead of pooling it.
    /// For [`Client::watch`] the timeout covers only connection setup and the
    /// response head, never `WatchStream::next`.
    pub fn with_timeout(mut self, timeout: Duration) -> Client {
        self.timeout = timeout;
        self
    }

    async fn bounded<T>(
        &self,
        f: impl std::future::Future<Output = Result<T, ClientError>>,
    ) -> Result<T, ClientError> {
        match tokio::time::timeout(self.timeout, f).await {
            Ok(r) => r,
            Err(_) => Err(ClientError::Timeout(self.timeout)),
        }
    }

    /// Sends a request on a fresh connection and returns the response head; the body
    /// of a success is left unread. Only the watch path uses this: a streaming
    /// response must neither take nor return a pooled connection.
    async fn send(
        &self,
        method: Method,
        path: &str,
        reason: Option<&str>,
        body: Vec<u8>,
    ) -> Result<Response<Incoming>, ClientError> {
        self.bounded(async {
            let mut sender = self.connect().await?;
            let req = build_request(method, path, reason, body)?;
            let resp = sender.send_request(req).await.map_err(transport)?;
            if resp.status().is_success() {
                return Ok(resp);
            }
            let bytes = resp
                .into_body()
                .collect()
                .await
                .map_err(transport)?
                .to_bytes();
            Err(serde_json::from_slice(&bytes).map_err(transport)?)
        })
        .await
    }

    /// Opens a fresh mutual-TLS connection and spawns its driving task.
    async fn connect(&self) -> Result<PooledSender, ClientError> {
        let tcp = TcpStream::connect(self.addr).await.map_err(transport)?;
        let tls = self
            .tls
            .connect(self.server_name.clone(), tcp)
            .await
            .map_err(transport)?;
        let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .map_err(transport)?;
        tokio::spawn(conn);
        Ok(sender)
    }

    /// Takes the idle pooled connection out, if one is pooled and still open. A
    /// pooled connection the server already closed is dropped here, before any
    /// request bytes could be written to it.
    fn take_pooled(&self) -> Option<PooledSender> {
        let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        match pool.take() {
            Some(sender) if !sender.is_closed() => Some(sender),
            _ => None,
        }
    }

    /// Returns a connection whose response body was read in full to the pool, unless
    /// it is closed or another request already refilled the pool meanwhile.
    fn return_pooled(&self, sender: PooledSender) {
        if sender.is_closed() {
            return;
        }
        let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        if pool.is_none() {
            *pool = Some(sender);
        }
    }

    /// One request/response exchange on `sender`, reading the body in full. Returns
    /// the outcome, the sender back when the body was fully read (the connection is
    /// reusable, whatever the status), and whether a fresh-connection retry is safe:
    /// true only when nothing was written (waiting for readiness failed) or the
    /// method is `GET` and sending failed before any response arrived.
    async fn attempt(
        &self,
        mut sender: PooledSender,
        method: &Method,
        path: &str,
        reason: Option<&str>,
        body: &[u8],
    ) -> (Result<Bytes, ClientError>, Option<PooledSender>, bool) {
        // `send_request` does not wait for readiness, and a pooled connection the
        // server closed while idle only reports it here (or via `is_closed`).
        // Failing here means no request bytes were written.
        if let Err(e) = sender.ready().await {
            return (Err(transport(e)), None, true);
        }
        let req = match build_request(method.clone(), path, reason, body.to_vec()) {
            Ok(req) => req,
            Err(e) => return (Err(e), Some(sender), false),
        };
        let resp = match sender.send_request(req).await {
            Ok(resp) => resp,
            Err(e) => return (Err(transport(e)), None, *method == Method::GET),
        };
        let success = resp.status().is_success();
        match resp.into_body().collect().await {
            Ok(collected) => {
                let bytes = collected.to_bytes();
                let outcome = if success {
                    Ok(bytes)
                } else {
                    Err(serde_json::from_slice(&bytes).unwrap_or_else(transport))
                };
                (outcome, Some(sender), false)
            }
            // Response bytes already arrived; never retry, whatever the method.
            Err(e) => (Err(transport(e)), None, false),
        }
    }

    async fn call<R: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        reason: Option<&str>,
        body: Vec<u8>,
    ) -> Result<R, ClientError> {
        self.bounded(async {
            let (outcome, sender, _retry_fresh) = match self.take_pooled() {
                Some(pooled) => {
                    let first = self.attempt(pooled, &method, path, reason, &body).await;
                    if first.0.is_err() && first.2 {
                        // The pooled connection was dead: nothing was written, or
                        // this is a GET. Retry exactly once on a fresh connection.
                        let fresh = self.connect().await?;
                        self.attempt(fresh, &method, path, reason, &body).await
                    } else {
                        first
                    }
                }
                None => {
                    let fresh = self.connect().await?;
                    self.attempt(fresh, &method, path, reason, &body).await
                }
            };
            if let Some(sender) = sender {
                self.return_pooled(sender);
            }
            serde_json::from_slice(&outcome?).map_err(transport)
        })
        .await
    }

    pub async fn create<T: Resource>(
        &self,
        obj: &T,
        reason: Option<&str>,
    ) -> Result<T, ClientError> {
        let path = format!("/v1/{}", kind_name(T::KIND));
        let body = serde_json::to_vec(obj).map_err(|e| bad(e.to_string()))?;
        self.call(Method::POST, &path, reason, body).await
    }

    /// Replaces `obj`'s status, keeping the stored spec (`PUT /v1/{Kind}/{name}/status`).
    pub async fn update_status<T: Resource>(
        &self,
        obj: &T,
        reason: Option<&str>,
    ) -> Result<T, ClientError> {
        let path = format!("/v1/{}/{}/status", kind_name(T::KIND), obj.meta().name);
        let body = serde_json::to_vec(obj).map_err(|e| bad(e.to_string()))?;
        self.call(Method::PUT, &path, reason, body).await
    }

    /// Replaces `obj`'s spec, keeping the stored status (`PUT /v1/{Kind}/{name}`).
    pub async fn update<T: Resource>(
        &self,
        obj: &T,
        reason: Option<&str>,
    ) -> Result<T, ClientError> {
        let path = format!("/v1/{}/{}", kind_name(T::KIND), obj.meta().name);
        let body = serde_json::to_vec(obj).map_err(|e| bad(e.to_string()))?;
        self.call(Method::PUT, &path, reason, body).await
    }

    /// Sends `body` to `path` as is and returns the response JSON. For tests that need a
    /// request the typed methods cannot build (an unknown route, a malformed body).
    #[doc(hidden)]
    pub async fn raw(
        &self,
        method: Method,
        path: &str,
        body: Vec<u8>,
    ) -> Result<serde_json::Value, ClientError> {
        self.call(method, path, None, body).await
    }

    /// Binds Pod `pod` to Node `node` atomically (`POST /v1/Pod/{name}/bind`) and returns
    /// the bound Pod. Fails with `Conflict` if the Pod or the Node is no longer at the
    /// version the caller saw, or the Pod is already bound.
    pub async fn bind(
        &self,
        pod: &str,
        expected_pod: Revision,
        node: &str,
        expected_node: Revision,
        reason: Option<&str>,
    ) -> Result<Pod, ClientError> {
        let req = BindRequest {
            node_name: node.to_string(),
            expected_pod_version: expected_pod,
            expected_node_version: expected_node,
        };
        let body = serde_json::to_vec(&req).map_err(|e| bad(e.to_string()))?;
        let path = format!("/v1/Pod/{pod}/bind");
        self.call(Method::POST, &path, reason, body).await
    }

    /// Requests a Pod leaf certificate for Pod `pod` at incarnation
    /// `create_revision` from a PEM-encoded CSR (`POST
    /// /v1/Pod/{pod}/csr`, fleetr-api#153). Only the agent of the Node
    /// the Pod is bound to may ask; the signed leaf names the
    /// authorized Pod identity whatever the CSR requested.
    /// `Unavailable` when the server has no Pod CSR issuer installed.
    pub async fn pod_csr(
        &self,
        pod: &str,
        create_revision: Revision,
        csr_pem: &str,
    ) -> Result<PodCsrResponse, ClientError> {
        let req = PodCsrRequest {
            create_revision,
            csr_pem: csr_pem.to_string(),
        };
        let body = serde_json::to_vec(&req).map_err(|e| bad(e.to_string()))?;
        self.call(Method::POST, &format!("/v1/Pod/{pod}/csr"), None, body)
            .await
    }

    /// Requests a Service leaf certificate for Service `service`
    /// on behalf of endpoint Pod `pod` at incarnation
    /// `create_revision`, from a PEM-encoded CSR (`POST
    /// /v1/Service/{service}/csr`, fleetr-api#159). Only the agent
    /// of the Node that Pod incarnation is bound to may ask, and
    /// only when the Service selector designates the Pod an
    /// endpoint; the signed leaf names the authorized Service
    /// identity whatever the CSR requested. `Unavailable` when the
    /// server has no Service CSR issuer installed.
    pub async fn service_csr(
        &self,
        service: &str,
        pod: &str,
        create_revision: Revision,
        csr_pem: &str,
    ) -> Result<ServiceCsrResponse, ClientError> {
        let req = ServiceCsrRequest {
            pod_name: pod.to_string(),
            create_revision,
            csr_pem: csr_pem.to_string(),
        };
        let body = serde_json::to_vec(&req).map_err(|e| bad(e.to_string()))?;
        self.call(
            Method::POST,
            &format!("/v1/Service/{service}/csr"),
            None,
            body,
        )
        .await
    }

    /// Deletes `name`, only if still at `expected` when given; returns the delete revision.
    pub async fn delete<T: Resource>(
        &self,
        name: &str,
        expected: Option<Revision>,
        reason: Option<&str>,
    ) -> Result<Revision, ClientError> {
        let rv = expected.map_or(String::new(), |r| format!("?rv={r}"));
        let path = format!("/v1/{}/{name}{rv}", kind_name(T::KIND));
        let d: Deleted = self.call(Method::DELETE, &path, reason, Vec::new()).await?;
        Ok(d.revision)
    }

    pub async fn get<T: Resource>(&self, name: &str, at: At) -> Result<T, ClientError> {
        let path = format!("/v1/{}/{name}{}", kind_name(T::KIND), at_query(at));
        self.call(Method::GET, &path, None, Vec::new()).await
    }

    /// All objects of `T`'s kind plus the revision they were read at.
    pub async fn list<T: Resource>(&self, at: At) -> Result<(Vec<T>, Revision), ClientError> {
        let path = format!("/v1/{}{}", kind_name(T::KIND), at_query(at));
        let l: List<T> = self.call(Method::GET, &path, None, Vec::new()).await?;
        Ok((l.items, l.revision))
    }

    /// Liveness probe: the server's local store revision (see `GET /healthz`).
    pub async fn health(&self) -> Result<Health, ClientError> {
        self.call(Method::GET, "/healthz", None, Vec::new()).await
    }

    /// Ask what applying `req` would do, without writing anything (see `POST /v1/plan`).
    /// `Unavailable` when the server has no planner installed.
    pub async fn plan(&self, req: &PlanRequest) -> Result<PlanResponse, ClientError> {
        let body = serde_json::to_vec(req).map_err(|e| bad(e.to_string()))?;
        self.call(Method::POST, "/v1/plan", None, body).await
    }

    /// The container output of Pod `pod`, served through the API from its Node's agent
    /// (`GET /v1/Pod/{pod}/logs`).
    pub async fn pod_logs(&self, pod: &str) -> Result<String, ClientError> {
        self.pod_logs_query(pod, &LogQuery::default()).await
    }

    /// [`Client::pod_logs`] with a historical [`LogQuery`] (fleetr#145): a
    /// deleted Pod's stored logs answer too, empty when nothing matches.
    pub async fn pod_logs_query(&self, pod: &str, query: &LogQuery) -> Result<String, ClientError> {
        query.validate()?;
        let mut params: Vec<String> = Vec::new();
        if let Some(since) = query.since_ms {
            params.push(format!("since_ms={since}"));
        }
        if let Some(until) = query.until_ms {
            params.push(format!("until_ms={until}"));
        }
        for (key, value) in &query.labels {
            params.push(format!(
                "label={}",
                percent_encode(&format!("{key}={value}"))
            ));
        }
        let suffix = if params.is_empty() {
            String::new()
        } else {
            format!("?{}", params.join("&"))
        };
        let l: PodLogs = self
            .call(
                Method::GET,
                &format!("/v1/Pod/{pod}/logs{suffix}"),
                None,
                Vec::new(),
            )
            .await?;
        Ok(l.logs)
    }

    pub async fn audit(&self, f: &AuditFilter) -> Result<Vec<AuditEntry>, ClientError> {
        let body = serde_json::to_vec(f).map_err(|e| bad(e.to_string()))?;
        self.call(Method::POST, "/v1/audit", None, body).await
    }

    /// Per-Pod and per-Node usage over `query`'s trailing window
    /// (`GET /v1/metrics`, fleetr#147). `Unavailable` when the server has
    /// no metrics fetcher installed or the fetcher fails.
    pub async fn metrics(&self, query: &MetricsQuery) -> Result<MetricsReport, ClientError> {
        query.validate()?;
        self.call(
            Method::GET,
            &format!("/v1/metrics?window_ms={}", query.window_ms),
            None,
            Vec::new(),
        )
        .await
    }

    /// Streams every write after `from` (of `kind`, or all kinds). To resume after a
    /// disconnect, watch again from [`WatchStream::last`].
    pub async fn watch(
        &self,
        kind: Option<Kind>,
        from: Revision,
    ) -> Result<WatchStream, ClientError> {
        let k = kind.map_or(String::new(), |k| format!("&kind={}", kind_name(k)));
        let resp = self
            .send(
                Method::GET,
                &format!("/v1/watch?from={from}{k}"),
                None,
                Vec::new(),
            )
            .await?;
        Ok(WatchStream {
            body: resp.into_body(),
            buf: Vec::new(),
            last: from,
        })
    }
}

/// A live watch. Events arrive in revision order.
pub struct WatchStream {
    body: Incoming,
    buf: Vec<u8>,
    /// Revision of the last delivered event (or the start revision).
    pub last: Revision,
}

impl WatchStream {
    /// The next event; `None` when the server closed the stream.
    pub async fn next(&mut self) -> Option<Result<Event, ClientError>> {
        loop {
            if let Some(i) = self.buf.iter().position(|b| *b == b'\n') {
                let l: Vec<u8> = self.buf.drain(..=i).collect();
                return Some(match serde_json::from_slice(&l) {
                    Ok(WatchLine::Event(e)) => {
                        self.last = e.rev;
                        Ok(e)
                    }
                    Ok(WatchLine::Error(e)) => Err(e),
                    Err(e) => Err(transport(e)),
                });
            }
            match self.body.frame().await? {
                Ok(f) => {
                    if let Ok(d) = f.into_data() {
                        self.buf.extend_from_slice(&d);
                    }
                }
                Err(e) => return Some(Err(transport(e))),
            }
        }
    }
}

#[cfg(test)]
mod blind_delete_tests {
    use super::*;
    use std::cell::Cell;

    fn conflict(actual: Revision) -> Result<Revision, ClientError> {
        Err(ClientError::Api(Error::Conflict { actual }))
    }

    #[tokio::test]
    async fn a_write_between_read_and_delete_is_retried_not_a_conflict() {
        // First attempt loses the CAS to a concurrent write (actual moved to 2);
        // the retry re-reads and deletes at the new version.
        let calls = Cell::new(0);
        let rev = retry_blind_delete(|| {
            calls.set(calls.get() + 1);
            let first = calls.get() == 1;
            async move {
                if first {
                    conflict(2)
                } else {
                    Ok(3)
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(rev, 3);
        assert_eq!(calls.get(), 2);
    }

    #[tokio::test]
    async fn retries_are_bounded_and_the_last_conflict_surfaces() {
        let calls = Cell::new(0);
        let err = retry_blind_delete(|| {
            calls.set(calls.get() + 1);
            let actual = calls.get() as Revision;
            async move { conflict(actual) }
        })
        .await
        .unwrap_err();
        assert_eq!(
            err,
            ClientError::Api(Error::Conflict {
                actual: BLIND_DELETE_ATTEMPTS as Revision
            })
        );
        assert_eq!(calls.get(), BLIND_DELETE_ATTEMPTS);
    }

    #[tokio::test]
    async fn a_vanished_object_is_not_found_without_retrying() {
        let calls = Cell::new(0);
        let err = retry_blind_delete(|| {
            calls.set(calls.get() + 1);
            async move { conflict(0) }
        })
        .await
        .unwrap_err();
        assert_eq!(err, ClientError::Api(Error::NotFound));
        assert_eq!(calls.get(), 1);
    }

    #[tokio::test]
    async fn other_errors_return_immediately() {
        // NotFound from the version read, Forbidden and Unavailable must not be
        // retried: only a Conflict against a live object is.
        for want in [
            ClientError::Api(Error::NotFound),
            ClientError::Forbidden("no".into()),
            ClientError::Unavailable("no leader".into()),
        ] {
            let calls = Cell::new(0);
            let err = retry_blind_delete(|| {
                calls.set(calls.get() + 1);
                let want = want.clone();
                async move { Err(want) }
            })
            .await
            .unwrap_err();
            assert_eq!(err, want);
            assert_eq!(calls.get(), 1);
        }
    }
}

#[cfg(test)]
mod accept_backoff_tests {
    use super::*;

    #[test]
    fn backoff_doubles_to_the_cap_and_resets_after_success() {
        // First error waits the base delay; each consecutive error doubles it.
        assert_eq!(accept_backoff(1), ACCEPT_BACKOFF);
        assert_eq!(accept_backoff(2), ACCEPT_BACKOFF * 2);
        assert_eq!(accept_backoff(3), ACCEPT_BACKOFF * 4);
        assert_eq!(accept_backoff(4), ACCEPT_BACKOFF * 8);
        // The cap holds however long the failure persists (50ms * 2^6 = 3.2s
        // is the last step under it; 2^7 would overshoot).
        assert_eq!(accept_backoff(7), Duration::from_millis(3200));
        assert_eq!(accept_backoff(8), ACCEPT_BACKOFF_MAX);
        assert_eq!(accept_backoff(100), ACCEPT_BACKOFF_MAX);
        assert_eq!(accept_backoff(u32::MAX), ACCEPT_BACKOFF_MAX);
        // A successful accept resets the caller's count to zero, so the next
        // error is again the first and waits only the base delay.
        let mut consecutive = 8u32;
        assert_eq!(accept_backoff(consecutive), ACCEPT_BACKOFF_MAX);
        consecutive = 0; // successful accept
        consecutive = consecutive.saturating_add(1); // next error
        assert_eq!(accept_backoff(consecutive), ACCEPT_BACKOFF);
    }

    #[test]
    fn accept_errors_are_recorded_and_survive_a_successful_accept() {
        let mut log = AcceptErrorLog::default();
        assert_eq!(log.errors, AcceptErrors::default());

        // Each failure bumps the monotonic total and replaces the last
        // error; the returned consecutive count drives the backoff.
        // EMFILE is errno 24 on Linux and macOS; spelled out so the
        // test needs no libc dependency.
        let emfile = std::io::Error::from_raw_os_error(24);
        assert_eq!(log.record_error(&emfile), 1);
        assert_eq!(log.errors.count, 1);
        assert_eq!(log.errors.last_kind, Some(emfile.kind()));
        assert_eq!(log.errors.last_message, Some(emfile.to_string()));

        let aborted = std::io::Error::new(std::io::ErrorKind::ConnectionAborted, "peer left");
        assert_eq!(log.record_error(&aborted), 2);
        assert_eq!(log.errors.count, 2);
        assert_eq!(
            log.errors.last_kind,
            Some(std::io::ErrorKind::ConnectionAborted)
        );
        assert_eq!(log.errors.last_message.as_deref(), Some("peer left"));

        // A successful accept resets only the consecutive count: the total
        // and last error stay, so the failure remains observable after
        // recovery, and the next error is again the first for backoff.
        log.record_success();
        assert_eq!(log.errors.count, 2);
        assert_eq!(
            log.errors.last_kind,
            Some(std::io::ErrorKind::ConnectionAborted)
        );
        assert_eq!(log.record_error(&emfile), 1);
        assert_eq!(log.errors.count, 3);
        assert_eq!(log.errors.last_message, Some(emfile.to_string()));

        // The public accessor reads the same shared state `serve_with`
        // records into, starting empty.
        let server = Server::new(Api::new());
        assert_eq!(server.accept_errors(), AcceptErrors::default());
        server
            .accept_errors
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record_error(&emfile);
        let recorded = server.accept_errors();
        assert_eq!(recorded.count, 1);
        assert_eq!(recorded.last_kind, Some(emfile.kind()));
        assert_eq!(recorded.last_message, Some(emfile.to_string()));
    }

    #[test]
    fn healthz_reports_accept_errors() {
        // A fresh server: count zero, no last error, and the JSON body
        // keeps `status`/`revision` and omits `lastKind`/`lastMessage`.
        let server = Server::new(Api::new());
        let fresh = server.health_body();
        assert_eq!(fresh.status, "ok");
        assert_eq!(fresh.accept_errors, HealthAcceptErrors::default());
        let body = serde_json::to_value(&fresh).unwrap();
        assert_eq!(body["status"], "ok");
        assert_eq!(body["revision"], fresh.revision);
        assert_eq!(body["acceptErrors"]["count"], 0);
        assert!(body["acceptErrors"].get("lastKind").is_none());
        assert!(body["acceptErrors"].get("lastMessage").is_none());

        // Record through the same seam `serve_with` uses on an accept
        // failure; healthz then reports the count and last error, still
        // as an "ok" body (reporting, not a readiness gate).
        let emfile = std::io::Error::from_raw_os_error(24);
        server
            .accept_errors
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record_error(&emfile);
        let after = server.health_body();
        assert_eq!(after.status, "ok");
        assert_eq!(after.accept_errors.count, 1);
        assert_eq!(
            after.accept_errors.last_kind.as_deref(),
            Some(format!("{:?}", emfile.kind()).as_str())
        );
        assert_eq!(after.accept_errors.last_message, Some(emfile.to_string()));
        let body = serde_json::to_value(&after).unwrap();
        assert_eq!(body["acceptErrors"]["count"], 1);
        assert_eq!(
            body["acceptErrors"]["lastKind"],
            format!("{:?}", emfile.kind())
        );
        assert_eq!(body["acceptErrors"]["lastMessage"], emfile.to_string());

        // A body from a server predating `acceptErrors` still parses,
        // as zero recorded errors.
        let old: Health = serde_json::from_str(r#"{"status":"ok","revision":7}"#).unwrap();
        assert_eq!(old.revision, 7);
        assert_eq!(old.accept_errors, HealthAcceptErrors::default());
    }
}

#[cfg(test)]
mod role_tests {
    use super::*;

    #[test]
    fn identities_map_to_roles() {
        assert_eq!(role_of(""), None);
        assert_eq!(role_of("admin"), Some(Role::Admin));
        assert_eq!(role_of("Admin"), Some(Role::Agent));
        assert_eq!(role_of("admin2"), Some(Role::Agent));
        assert_eq!(role_of("node-1"), Some(Role::Node));
        assert_eq!(role_of("node-042"), Some(Role::Node));
        for other in ["node-", "node-x", "node-1x", "node1", "agent-a", "alice"] {
            assert_eq!(role_of(other), Some(Role::Agent), "{other}");
        }
    }

    #[test]
    fn configured_identity_roles_take_precedence_over_defaults() {
        // No map installed: the defaults decide, so `ops` is a plain Agent
        // and cannot read the audit log (Admin only in the matrix).
        let server = Server::new(Api::new());
        let audit = |who: &str| {
            server
                .authorize_request(who, &Method::POST, &["v1", "audit"], "", b"{}")
                .is_ok()
        };
        assert!(!audit("ops"));
        assert!(audit("admin"));

        // A configured identity gets its configured role's access: `ops`
        // renamed to Admin, and a second agent identity added explicitly.
        server.set_identity_roles(BTreeMap::from([
            ("ops".to_string(), Role::Admin),
            ("agent-b".to_string(), Role::Agent),
            // Demoting the default admin takes effect too: the configured
            // entry wins over the built-in default.
            ("admin".to_string(), Role::Agent),
            // An empty identity stays fail-closed even when configured.
            (String::new(), Role::Admin),
        ]));
        assert!(audit("ops"), "configured Admin identity must pass");
        assert!(!audit("admin"), "configured override of admin must deny");
        assert_eq!(server.role("agent-b"), Some(Role::Agent));
        assert_eq!(server.role(""), None);
        assert!(!audit(""));

        // An unconfigured unknown identity keeps today's default (Agent):
        // denied the Admin-only routes exactly as before, never promoted.
        assert_eq!(server.role("mallory"), Some(Role::Agent));
        assert!(!audit("mallory"));
        // Unconfigured defaults are untouched by the map.
        assert_eq!(server.role("node-3"), Some(Role::Node));

        // Installing an empty map restores the defaults wholesale.
        server.set_identity_roles(BTreeMap::new());
        assert!(audit("admin"));
        assert!(!audit("ops"));
    }

    #[test]
    fn matrix_spot_checks() {
        let get = &Method::GET;
        let ok = |who: &str, m: &Method, segs: &[&str], q: &str, b: &str| {
            authorize(who, role_of(who), m, segs, q, b.as_bytes(), None, false).is_ok()
        };
        // An Agent writes Pod status only for Pods bound to its own Node
        // (fleetr-api#100): another Node's, unbound and missing Pods deny.
        let status = &Method::PUT;
        let pod_status = &["v1", "Pod", "p", "status"];
        assert!(authorize(
            "agent-a",
            role_of("agent-a"),
            status,
            pod_status,
            "",
            b"",
            Some("agent-a"),
            false
        )
        .is_ok());
        assert!(authorize(
            "agent-a",
            role_of("agent-a"),
            status,
            pod_status,
            "",
            b"",
            Some("agent-b"),
            false
        )
        .is_err());
        assert!(authorize(
            "agent-a",
            role_of("agent-a"),
            status,
            pod_status,
            "",
            b"",
            None,
            false
        )
        .is_err());
        // Other roles keep their Pod status rights regardless of binding.
        assert!(authorize(
            "node-1",
            role_of("node-1"),
            status,
            pod_status,
            "",
            b"",
            None,
            false
        )
        .is_ok());
        assert!(authorize(
            "admin",
            role_of("admin"),
            status,
            pod_status,
            "",
            b"",
            Some("agent-b"),
            false
        )
        .is_ok());
        // An Agent updates its own Node only within `capacity`
        // (fleetr-api#133, fleetr-api#135): registration (create) sets
        // the spec, a change beyond capacity or a missing stored Node
        // denies the update, another Node denies either way (even for a
        // capacity-only change), and Admin/Node roles may change any
        // Node's spec. The capacity-only computation itself is tested
        // against stored specs in `types` tests.
        let put = &Method::PUT;
        let own_node = &["v1", "Node", "agent-a"];
        let node_body = r#"{"metadata":{"name":"agent-a"},"spec":{"capacity":{"cpuMillis":1,"memoryBytes":1}}}"#;
        assert!(authorize(
            "agent-a",
            role_of("agent-a"),
            &Method::POST,
            &["v1", "Node"],
            "",
            node_body.as_bytes(),
            None,
            false
        )
        .is_ok());
        assert!(authorize(
            "agent-a",
            role_of("agent-a"),
            put,
            own_node,
            "",
            node_body.as_bytes(),
            None,
            true
        )
        .is_ok());
        assert!(authorize(
            "agent-a",
            role_of("agent-a"),
            put,
            own_node,
            "",
            node_body.as_bytes(),
            None,
            false
        )
        .is_err());
        assert!(authorize(
            "agent-a",
            role_of("agent-a"),
            put,
            &["v1", "Node", "agent-b"],
            "",
            node_body.as_bytes(),
            None,
            true
        )
        .is_err());
        // The Agent's own Lease update is not spec-guarded.
        assert!(ok("agent-a", put, &["v1", "Lease", "agent-a"], "", ""));
        for who in ["admin", "node-1"] {
            assert!(authorize(
                who,
                role_of(who),
                put,
                own_node,
                "",
                node_body.as_bytes(),
                None,
                false
            )
            .is_ok());
        }
        assert!(ok("agent-a", get, &["v1", "Pod"], "", ""));
        // Agents read Services (proxy/DNS) but never write one; the Node-role
        // controller writes Service status (cluster IP + endpoints).
        assert!(ok("agent-a", get, &["v1", "Service"], "", ""));
        // Agents read Ingresses (the Ingress controller routes from them)
        // but never write one.
        assert!(ok("agent-a", get, &["v1", "Ingress"], "", ""));
        assert!(!ok(
            "agent-a",
            &Method::DELETE,
            &["v1", "Ingress", "shop"],
            "",
            ""
        ));
        assert!(!ok(
            "agent-a",
            &Method::PUT,
            &["v1", "Service", "web", "status"],
            "",
            ""
        ));
        assert!(!ok(
            "agent-a",
            &Method::DELETE,
            &["v1", "Service", "web"],
            "",
            ""
        ));
        assert!(ok(
            "node-1",
            &Method::PUT,
            &["v1", "Service", "web", "status"],
            "",
            ""
        ));
        // Volume status is written by the volume controller in the Node
        // control loop (fleetr-api#117); agents may not write it.
        assert!(ok(
            "node-1",
            &Method::PUT,
            &["v1", "Volume", "data", "status"],
            "",
            ""
        ));
        assert!(!ok(
            "agent-a",
            &Method::PUT,
            &["v1", "Volume", "data", "status"],
            "",
            ""
        ));
        assert!(!ok("agent-a", get, &["v1", "Pod"], "rev=3", ""));
        assert!(!ok("agent-a", get, &["v1", "Volume"], "", ""));
        assert!(ok("node-1", get, &["v1", "Volume"], "", ""));
        assert!(!ok("node-1", get, &["v1", "Pod"], "time=3", ""));
        assert!(ok("admin", get, &["v1", "Pod"], "time=3", ""));
        assert!(ok("admin", get, &["v1", "Pod", "p", "logs"], "", ""));
        assert!(!ok("agent-a", get, &["v1", "Pod", "p", "logs"], "", ""));
        assert!(!ok("node-1", get, &["v1", "Pod", "p", "logs"], "", ""));
        assert!(ok("admin", get, &["v1", "metrics"], "", ""));
        assert!(!ok("agent-a", get, &["v1", "metrics"], "", ""));
        assert!(!ok("node-1", get, &["v1", "metrics"], "", ""));
        let post = &Method::POST;
        assert!(ok(
            "agent-a",
            post,
            &["v1", "Node"],
            "",
            r#"{"metadata":{"name":"agent-a"}}"#
        ));
        assert!(!ok(
            "agent-a",
            post,
            &["v1", "Node"],
            "",
            r#"{"metadata":{"name":"x"}}"#
        ));
        assert!(!ok("agent-a", post, &["v1", "Node"], "", "not json"));
        assert!(!ok(
            "agent-a",
            post,
            &["v1", "Pod"],
            "",
            r#"{"metadata":{"name":"agent-a"}}"#
        ));
    }

    #[test]
    fn default_verb_matrix_is_the_old_hard_coded_matrix() {
        use MatrixVerb::*;
        let matrix = VerbMatrix::default();
        // The exact verb sets of the pre-configuration matrix: Admin
        // everything, Node the controller verbs, Agent the agent verbs.
        assert_eq!(
            matrix.verbs(Role::Admin),
            &MatrixVerb::ALL.into_iter().collect::<BTreeSet<_>>()
        );
        assert_eq!(
            matrix.verbs(Role::Node),
            &[Health, Read, Bind, Create, Update, Status, Delete]
                .into_iter()
                .collect::<BTreeSet<_>>()
        );
        assert_eq!(
            matrix.verbs(Role::Agent),
            &[Health, Read, Create, Update, Status, PodCsr, ServiceCsr]
                .into_iter()
                .collect::<BTreeSet<_>>()
        );
        // And the decisions: one route per verb the default denies to
        // Node/Agent, allowed to Admin, through the default `authorize`.
        let ok = |who: &str, m: &Method, segs: &[&str], q: &str| {
            authorize(who, role_of(who), m, segs, q, b"{}", None, false).is_ok()
        };
        for (m, segs, q) in [
            (&Method::POST, &["v1", "plan"][..], ""),
            (&Method::GET, &["v1", "watch"][..], ""),
            (&Method::POST, &["v1", "audit"][..], ""),
            (&Method::GET, &["v1", "metrics"][..], ""),
            (&Method::GET, &["v1", "Pod", "p", "logs"][..], ""),
            (&Method::GET, &["v1", "Pod"][..], "rev=3"),
        ] {
            assert!(ok("admin", m, segs, q), "admin {m} {segs:?}");
            assert!(!ok("node-1", m, segs, q), "node {m} {segs:?}");
            assert!(!ok("agent-a", m, segs, q), "agent {m} {segs:?}");
        }
        // Bind and Pod delete are Node (and Admin) verbs, never Agent.
        for (m, segs) in [
            (&Method::POST, &["v1", "Pod", "p", "bind"][..]),
            (&Method::DELETE, &["v1", "Pod", "p"][..]),
        ] {
            assert!(ok("admin", m, segs, ""));
            assert!(ok("node-1", m, segs, ""));
            assert!(!ok("agent-a", m, segs, ""));
        }
    }

    #[test]
    fn pod_csr_is_agent_only_for_pods_bound_to_the_agent() {
        // fleetr-api#153: the matrix arm needs the verb, the Agent
        // role and the binding; Admin holds every verb by default and
        // is still denied, as is Node.
        let segs = ["v1", "Pod", "web", "csr"];
        let ok = |who: &str, bound: Option<&str>| {
            authorize(
                who,
                role_of(who),
                &Method::POST,
                &segs,
                "",
                b"{}",
                bound,
                false,
            )
            .is_ok()
        };
        assert!(ok("agent-a", Some("agent-a")));
        assert!(!ok("agent-a", Some("agent-b")), "bound to another Node");
        assert!(!ok("agent-a", None), "missing or unbound Pod");
        assert!(!ok("admin", Some("admin")));
        assert!(!ok("node-1", Some("node-1")));
        // Granting the verb to Admin/Node changes nothing (the role
        // guardrail is not configurable); revoking it from Agent
        // denies even its own Pod.
        let matrix = VerbMatrix::default()
            .grant(Role::Node, MatrixVerb::PodCsr)
            .revoke(Role::Agent, MatrixVerb::PodCsr)
            .unwrap();
        for (who, bound) in [
            ("admin", "admin"),
            ("node-1", "node-1"),
            ("agent-a", "agent-a"),
        ] {
            assert!(
                authorize_with_matrix(
                    &matrix,
                    who,
                    role_of(who),
                    &Method::POST,
                    &segs,
                    "",
                    b"{}",
                    Some(bound),
                    false,
                )
                .is_err(),
                "{who} must not pod-csr under a configured matrix"
            );
        }
        assert_eq!(MatrixVerb::PodCsr.name(), "pod-csr");
        assert_eq!(
            route_template(&Method::POST, "/v1/Pod/web/csr"),
            "POST /v1/Pod/{name}/csr"
        );
        // The RBAC question carries the binding for self-scope.
        let request = policy_request(
            "agent-a",
            &Method::POST,
            &segs,
            "",
            b"{}",
            |_| Some("agent-a".to_string()),
            |_, _| None,
            |_, _| false,
        )
        .unwrap();
        assert_eq!(request.verb, Verb::PodCsr);
        assert_eq!(request.pod_node_name.as_deref(), Some("agent-a"));
    }

    #[test]
    fn service_csr_is_agent_only_for_endpoint_pods_bound_to_the_agent() {
        // fleetr-api#159: the matrix arm needs the verb, the Agent
        // role and the endpoint binding; Admin holds every verb by
        // default and is still denied, as is Node. The binding
        // argument is filled only for a selector-designated
        // endpoint, so `None` covers a missing Service, a missing
        // or unbound Pod and a non-endpoint Pod alike.
        let segs = ["v1", "Service", "web", "csr"];
        let ok = |who: &str, bound: Option<&str>| {
            authorize(
                who,
                role_of(who),
                &Method::POST,
                &segs,
                "",
                b"{}",
                bound,
                false,
            )
            .is_ok()
        };
        assert!(ok("agent-a", Some("agent-a")));
        assert!(!ok("agent-a", Some("agent-b")), "bound to another Node");
        assert!(!ok("agent-a", None), "no designated endpoint");
        assert!(!ok("admin", Some("admin")));
        assert!(!ok("node-1", Some("node-1")));
        // Granting the verb to Admin/Node changes nothing (the role
        // guardrail is not configurable); revoking it from Agent
        // denies even its own endpoint.
        let matrix = VerbMatrix::default()
            .grant(Role::Node, MatrixVerb::ServiceCsr)
            .revoke(Role::Agent, MatrixVerb::ServiceCsr)
            .unwrap();
        for (who, bound) in [
            ("admin", "admin"),
            ("node-1", "node-1"),
            ("agent-a", "agent-a"),
        ] {
            assert!(
                authorize_with_matrix(
                    &matrix,
                    who,
                    role_of(who),
                    &Method::POST,
                    &segs,
                    "",
                    b"{}",
                    Some(bound),
                    false,
                )
                .is_err(),
                "{who} must not service-csr under a configured matrix"
            );
        }
        assert_eq!(MatrixVerb::ServiceCsr.name(), "service-csr");
        assert_eq!(
            route_template(&Method::POST, "/v1/Service/web/csr"),
            "POST /v1/Service/{name}/csr"
        );
        // The RBAC question carries the endpoint binding for
        // self-scope, from the endpoint closure, not the Pod one.
        let request = policy_request(
            "agent-a",
            &Method::POST,
            &segs,
            "",
            b"{}",
            |_| Some("agent-b".to_string()),
            |name, _| {
                assert_eq!(name, "web");
                Some("agent-a".to_string())
            },
            |_, _| false,
        )
        .unwrap();
        assert_eq!(request.verb, Verb::ServiceCsr);
        assert_eq!(request.pod_node_name.as_deref(), Some("agent-a"));
    }

    #[test]
    fn decode_csr_pem_accepts_exactly_one_csr_block() {
        let der = [0x30u8, 0x03, 0x02, 0x01, 0x05];
        let pem_text = pem::encode(&pem::Pem::new("CERTIFICATE REQUEST", der.to_vec()));
        assert_eq!(decode_csr_pem(&pem_text).unwrap(), der);
        // The legacy tag openssl writes is accepted too.
        let legacy = pem::encode(&pem::Pem::new("NEW CERTIFICATE REQUEST", der.to_vec()));
        assert_eq!(decode_csr_pem(&legacy).unwrap(), der);
        for bad_text in [
            String::new(),
            "not pem".to_string(),
            pem::encode(&pem::Pem::new("CERTIFICATE", der.to_vec())),
            format!("{pem_text}{pem_text}"),
            format!("garbage\n{pem_text}"),
            format!("{pem_text}garbage\n"),
        ] {
            assert!(
                matches!(decode_csr_pem(&bad_text), Err(ClientError::BadRequest(_))),
                "{bad_text:?} must be a bad request"
            );
        }
    }

    #[test]
    fn configured_verb_matrix_grants_and_denies_both_ways() {
        // Grant: Agent gains `audit` and `delete` (verbs the default
        // denies it); deny: Node loses `delete` and Admin loses
        // `audit` (verbs the default grants them), so Admin is not a
        // bypass around a configured matrix.
        let matrix = VerbMatrix::default()
            .grant(Role::Agent, MatrixVerb::Audit)
            .grant(Role::Agent, MatrixVerb::Delete)
            .revoke(Role::Node, MatrixVerb::Delete)
            .unwrap()
            .revoke(Role::Admin, MatrixVerb::Audit)
            .unwrap();
        let ok = |who: &str, m: &Method, segs: &[&str]| {
            authorize_with_matrix(&matrix, who, role_of(who), m, segs, "", b"{}", None, false)
                .is_ok()
        };
        assert!(ok("agent-a", &Method::POST, &["v1", "audit"]));
        assert!(!ok("admin", &Method::POST, &["v1", "audit"]));
        assert!(!ok("node-1", &Method::DELETE, &["v1", "Pod", "p"]));
        // A granted verb keeps its self-scope guardrail: the Agent may
        // delete its own Lease, not another identity's, and not a Pod.
        assert!(ok("agent-a", &Method::DELETE, &["v1", "Lease", "agent-a"]));
        assert!(!ok("agent-a", &Method::DELETE, &["v1", "Lease", "agent-b"]));
        assert!(!ok("agent-a", &Method::DELETE, &["v1", "Pod", "p"]));
        // Untouched verbs keep their default decisions.
        assert!(ok("agent-a", &Method::GET, &["v1", "Pod"]));
        assert!(!ok("agent-a", &Method::GET, &["v1", "metrics"]));

        // End to end through the server: installing the matrix flips
        // the Agent audit decision, restoring the default flips it back.
        let server = Server::new(Api::new());
        let audit = |who: &str| {
            server
                .authorize_request(who, &Method::POST, &["v1", "audit"], "", b"{}")
                .is_ok()
        };
        assert!(!audit("agent-a"));
        server.set_verb_matrix(matrix);
        assert!(audit("agent-a"), "configured grant must reach authorize");
        assert!(!audit("admin"), "configured deny must reach authorize");
        // The `health` verb is enforced on the server path too, not
        // only in `authorize`: revoking it denies the probe route.
        let health = |who: &str| {
            server
                .authorize_request(who, &Method::GET, &["healthz"], "", b"")
                .is_ok()
        };
        assert!(health("agent-a"));
        server.set_verb_matrix(
            VerbMatrix::default()
                .revoke(Role::Agent, MatrixVerb::Health)
                .unwrap(),
        );
        assert!(!health("agent-a"));
        assert!(health("admin"));
        server.set_verb_matrix(VerbMatrix::default());
        assert!(health("agent-a"));
        assert!(!audit("agent-a"));
        assert!(audit("admin"));
    }

    #[test]
    fn invalid_verb_matrix_is_rejected_at_construction() {
        // Missing a role would silently lock that role out.
        let err = VerbMatrix::new(BTreeMap::from([(Role::Admin, BTreeSet::new())])).unwrap_err();
        assert!(err.contains("missing role"), "{err}");
        // Granting nothing to anyone locks everyone out.
        let err = VerbMatrix::new(BTreeMap::from([
            (Role::Admin, BTreeSet::new()),
            (Role::Node, BTreeSet::new()),
            (Role::Agent, BTreeSet::new()),
        ]))
        .unwrap_err();
        assert!(err.contains("lock everyone out"), "{err}");
        // One empty role is a deliberate deny, allowed while others
        // keep verbs; revoking the last verb overall is not.
        let only_agent_read = VerbMatrix::new(BTreeMap::from([
            (Role::Admin, BTreeSet::new()),
            (Role::Node, BTreeSet::new()),
            (Role::Agent, BTreeSet::from([MatrixVerb::Read])),
        ]))
        .unwrap();
        assert!(only_agent_read
            .revoke(Role::Agent, MatrixVerb::Read)
            .is_err());
        // Names: unknown role, unknown verb and a repeated role are
        // errors naming the offender, never silently applied.
        let err = VerbMatrix::from_names([("root", &["read"][..])]).unwrap_err();
        assert!(err.contains("unknown role"), "{err}");
        let err = VerbMatrix::from_names([("agent", &["reed"][..])]).unwrap_err();
        assert!(err.contains("unknown verb"), "{err}");
        let err = VerbMatrix::from_names([("agent", &["read"][..]), ("agent", &["audit"][..])])
            .unwrap_err();
        assert!(err.contains("twice"), "{err}");
        // Emptying every role by name is the lockout again.
        assert!(VerbMatrix::from_names([
            ("admin", &[][..]),
            ("node", &[][..]),
            ("agent", &[][..]),
        ])
        .is_err());
        // A named entry replaces that role wholesale; unnamed roles
        // keep their defaults.
        let matrix = VerbMatrix::from_names([("agent", &["read", "audit"][..])]).unwrap();
        assert!(matrix.allows(Role::Agent, MatrixVerb::Audit));
        assert!(!matrix.allows(Role::Agent, MatrixVerb::Create));
        assert_eq!(
            matrix.verbs(Role::Node),
            VerbMatrix::default().verbs(Role::Node)
        );
    }

    #[test]
    fn agent_may_update_own_node_capacity_only() {
        // fleetr-api#135, end to end through `authorize_request` against a
        // stored Node: capacity-only and unchanged updates by the owning
        // Agent land; capacity+`unschedulable` is denied; another Agent's
        // capacity-only update is denied. Log-only would-deny must agree:
        // only the two denied cases record a would-deny line.
        let mut api = Api::new();
        let stored: Node = crate::types::from_json(
            r#"{"metadata":{"name":"agent-a"},"spec":{"capacity":{"cpuMillis":1000,"memoryBytes":1024}}}"#,
        )
        .unwrap();
        api.create(stored, Audit::new("admin", None)).unwrap();
        let server = Server::new(api);
        let put = |who: &str, name: &str, body: &str| {
            server
                .authorize_request(
                    who,
                    &Method::PUT,
                    &["v1", "Node", name],
                    "",
                    body.as_bytes(),
                )
                .is_ok()
        };
        let capacity_only = r#"{"metadata":{"name":"agent-a"},"spec":{"capacity":{"cpuMillis":2000,"memoryBytes":2048}}}"#;
        let unchanged = r#"{"metadata":{"name":"agent-a"},"spec":{"capacity":{"cpuMillis":1000,"memoryBytes":1024}}}"#;
        let capacity_and_unschedulable = r#"{"metadata":{"name":"agent-a"},"spec":{"capacity":{"cpuMillis":2000,"memoryBytes":2048},"unschedulable":true}}"#;
        assert!(put("agent-a", "agent-a", capacity_only));
        assert!(put("agent-a", "agent-a", unchanged));
        assert!(!put("agent-a", "agent-a", capacity_and_unschedulable));
        assert!(!put("agent-b", "agent-a", capacity_only));
        assert_eq!(server.rbac_would_deny().len(), 2);
    }
}

#[cfg(test)]
mod log_query_tests {
    use super::*;

    #[test]
    fn parse_log_query_rejects_typos_duplicates_and_bad_selectors() {
        assert_eq!(parse_log_query("").unwrap(), LogQuery::default());
        // A typo'd parameter must not silently become a plain live fetch.
        for bad_query in [
            "since=1000",
            "since_ms=1000&since_ms=2000",
            "since_ms=soon",
            "label=app",
            "label=%zz",
            "label=app=web&label=app=db",
            "since_ms=2000&until_ms=1000",
            "label==web",
        ] {
            let err = parse_log_query(bad_query).unwrap_err();
            assert!(
                matches!(err, ClientError::BadRequest(_)),
                "{bad_query}: {err:?}"
            );
        }
        let parsed = parse_log_query("until_ms=2000&label=app%3Dweb&since_ms=1000").unwrap();
        assert_eq!(parsed.since_ms, Some(1000));
        assert_eq!(parsed.until_ms, Some(2000));
        assert_eq!(parsed.labels["app"], "web");
    }

    #[test]
    fn parse_metrics_query_defaults_and_rejects_bad_windows() {
        assert_eq!(
            parse_metrics_query("").unwrap(),
            MetricsQuery { window_ms: 60_000 }
        );
        assert_eq!(
            parse_metrics_query("window_ms=1000").unwrap().window_ms,
            1000
        );
        assert_eq!(
            parse_metrics_query("window_ms=3600000").unwrap().window_ms,
            3_600_000
        );
        // Out-of-range, typo'd, duplicate and non-numeric windows are bad
        // requests, never a silent default.
        for bad_query in [
            "window_ms=0",
            "window_ms=999",
            "window_ms=3600001",
            "window_ms=soon",
            "window=60000",
            "window_ms=60000&window_ms=30000",
            "window_ms",
        ] {
            let err = parse_metrics_query(bad_query).unwrap_err();
            assert!(
                matches!(err, ClientError::BadRequest(_)),
                "{bad_query}: {err:?}"
            );
        }
    }
}
