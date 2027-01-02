//! RBAC policy types, validation, and pure evaluation (fleetr-api#78).
//!
//! This is step 1 of the landing order in `docs/rbac.md` (fleetr#137):
//! types plus a pure evaluation function, no behaviour change. Nothing here
//! does IO, reads a clock, or enforces anything; enforcement
//! (fleetr-api#79), `Role`/`Binding` resources and seeding
//! (fleetr-api#80), identity migration (fleetr#138), and denial audit
//! (fleetr#139) build on these types.
//!
//! The model, from the design doc:
//!
//! - A [`PolicyRole`] is a named set of [`Rule`]s; a [`PolicyBinding`]
//!   names one subject identity and one or more roles. Rules are additive
//!   only: the union of the rules bound to an identity decides, and no
//!   matching rule means deny (default-deny).
//! - The identity `admin` holds the built-in `cluster-admin` grant in
//!   code, checked before stored policy: no stored role or binding can
//!   shadow, narrow, or delete it, and it works while the policy snapshot
//!   is still [`PolicySnapshot::Unready`]. Every other identity is denied
//!   while the snapshot is unready (fail-closed startup).
//! - Verbs are per API operation; `plan`, `audit` and `metrics` are kindless (a rule
//!   with an empty `kinds` list). Time-travel reads ride on `get`/`list`
//!   plus `history: true`. `watch` without a kind requires `watch` with
//!   scope `all` on every kind.
//! - Scope is `all`, `names: [..]`, or `self`. `self` is the object whose
//!   name equals the caller's identity, except `status`/`logs`/`pod-csr`
//!   on `Pod`, where it is Pods bound to the identity (`spec.node_name`),
//!   and `service-csr` on `Service`, where it is Services with an
//!   endpoint Pod incarnation bound to the identity (fleetr-api#159),
//!   and `update` on `Node`, where the submitted spec must also differ from
//!   the stored spec at most in `capacity` (fleetr-api#133,
//!   fleetr-api#135): a `self` grant registers a Node (`create`, any
//!   spec) and may then update its capacity, but never changes
//!   `unschedulable` after registration. Changing a Node's spec beyond
//!   capacity needs scope `all` or `names`.
//!
//! Stored JSON shape: verbs are lowercase strings (`"get"`), kinds are the
//! kind names (`"Pod"`), scope is `"all"`, `"self"`, or
//! `{"names": ["web"]}`, and a subject is the identity string, with
//! `"node-*"` the one pattern subject (seeded only; see
//! [`PolicyBinding::validate_stored_write`]). An unknown verb or kind is
//! rejected while parsing, so it can never be stored.

use crate::types::{is_dns_label, Kind, Reason, ValidationError, MAX_STRING_LEN};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;

/// Rules on one role: far above any hand-written policy, small enough that
/// evaluating one identity stays bounded work.
pub const MAX_POLICY_RULES: usize = 256;
/// Names in one `names` scope.
pub const MAX_SCOPE_NAMES: usize = 256;
/// Roles named by one binding.
pub const MAX_BINDING_ROLES: usize = 64;
/// Roles or bindings in one policy snapshot.
pub const MAX_POLICY_OBJECTS: usize = 1024;

/// One distinguishable API operation a rule can grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verb {
    Get,
    List,
    Watch,
    Create,
    Update,
    Delete,
    /// `PUT .../status`.
    Status,
    /// `POST .../bind` (Pod only; on any other kind it grants nothing).
    Bind,
    /// `GET /v1/Pod/{name}/logs` (Pod only; on any other kind it grants
    /// nothing, and `get Pod` does not imply it).
    Logs,
    /// `POST /v1/plan`; kindless.
    Plan,
    /// `POST /v1/audit`; kindless.
    Audit,
    /// `GET /v1/metrics`; kindless.
    Metrics,
    /// `POST /v1/Pod/{name}/csr` (Pod only; on any other kind it grants
    /// nothing): request a Pod leaf certificate for a Pod bound to the
    /// caller (fleetr-api#153). Appended last so the cluster wire tags
    /// of the earlier verbs (`cluster::verb_tag`, by position in
    /// [`Verb::ALL`]) do not shift.
    #[serde(rename = "pod-csr")]
    PodCsr,
    /// `POST /v1/Service/{name}/csr` (Service only; on any other kind
    /// it grants nothing): request a Service leaf certificate for an
    /// endpoint Pod incarnation bound to the caller
    /// (fleetr-api#159). Appended last, like `PodCsr`, so the cluster
    /// wire tags of the earlier verbs do not shift.
    #[serde(rename = "service-csr")]
    ServiceCsr,
}

impl Verb {
    /// Every verb, in design-doc order.
    pub const ALL: [Verb; 14] = [
        Verb::Get,
        Verb::List,
        Verb::Watch,
        Verb::Create,
        Verb::Update,
        Verb::Delete,
        Verb::Status,
        Verb::Bind,
        Verb::Logs,
        Verb::Plan,
        Verb::Audit,
        Verb::Metrics,
        Verb::PodCsr,
        Verb::ServiceCsr,
    ];

    /// The wire name, as in stored rules and denial messages.
    pub fn as_str(self) -> &'static str {
        match self {
            Verb::Get => "get",
            Verb::List => "list",
            Verb::Watch => "watch",
            Verb::Create => "create",
            Verb::Update => "update",
            Verb::Delete => "delete",
            Verb::Status => "status",
            Verb::Bind => "bind",
            Verb::Logs => "logs",
            Verb::Plan => "plan",
            Verb::Audit => "audit",
            Verb::Metrics => "metrics",
            Verb::PodCsr => "pod-csr",
            Verb::ServiceCsr => "service-csr",
        }
    }

    /// `plan`, `audit` and `metrics` act on no kind.
    pub fn is_kindless(self) -> bool {
        matches!(self, Verb::Plan | Verb::Audit | Verb::Metrics)
    }
}

impl fmt::Display for Verb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A kind a rule can name: every API kind, including the policy kinds
/// `Role` and `Binding` (stored resources since fleetr-api#80). A future
/// kind is denied to everyone except `admin` until a rule can name it:
/// default-deny covers kinds that do not exist yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PolicyKind {
    Node,
    Pod,
    Deployment,
    Service,
    Ingress,
    Lease,
    Volume,
    VolumeClaim,
    Role,
    Binding,
}

impl PolicyKind {
    /// Every kind, in design-doc order. Watch-all denials name the first
    /// missing kind in this order.
    pub const ALL: [PolicyKind; 10] = [
        PolicyKind::Node,
        PolicyKind::Pod,
        PolicyKind::Deployment,
        PolicyKind::Service,
        PolicyKind::Ingress,
        PolicyKind::Lease,
        PolicyKind::Volume,
        PolicyKind::VolumeClaim,
        PolicyKind::Role,
        PolicyKind::Binding,
    ];

    /// The kind name, as in stored rules and denial messages.
    pub fn as_str(self) -> &'static str {
        match self {
            PolicyKind::Node => "Node",
            PolicyKind::Pod => "Pod",
            PolicyKind::Deployment => "Deployment",
            PolicyKind::Service => "Service",
            PolicyKind::Ingress => "Ingress",
            PolicyKind::Lease => "Lease",
            PolicyKind::Volume => "Volume",
            PolicyKind::VolumeClaim => "VolumeClaim",
            PolicyKind::Role => "Role",
            PolicyKind::Binding => "Binding",
        }
    }
}

impl fmt::Display for PolicyKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<Kind> for PolicyKind {
    fn from(kind: Kind) -> Self {
        match kind {
            Kind::Node => PolicyKind::Node,
            Kind::Pod => PolicyKind::Pod,
            Kind::Deployment => PolicyKind::Deployment,
            Kind::Service => PolicyKind::Service,
            Kind::Ingress => PolicyKind::Ingress,
            Kind::Lease => PolicyKind::Lease,
            Kind::Volume => PolicyKind::Volume,
            Kind::VolumeClaim => PolicyKind::VolumeClaim,
            Kind::Role => PolicyKind::Role,
            Kind::Binding => PolicyKind::Binding,
        }
    }
}

/// Which objects of a rule's kinds the rule covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    /// Every object of those kinds.
    All,
    /// Only objects with those exact names.
    Names(Vec<String>),
    /// Only the object named after the caller; for
    /// `status`/`logs`/`pod-csr` on `Pod`, only Pods bound to the
    /// caller, and for `service-csr` on `Service`, only Services
    /// with an endpoint Pod incarnation bound to the caller.
    SelfScope,
}

impl Serialize for Scope {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        match self {
            Scope::All => serializer.serialize_str("all"),
            Scope::SelfScope => serializer.serialize_str("self"),
            Scope::Names(names) => {
                let mut map = serializer.serialize_map(Some(1))?;
                map.serialize_entry("names", names)?;
                map.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for Scope {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct NamesRepr {
            names: Vec<String>,
        }
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Word(String),
            Names(NamesRepr),
        }
        match Repr::deserialize(deserializer)? {
            Repr::Word(word) => match word.as_str() {
                "all" => Ok(Scope::All),
                "self" => Ok(Scope::SelfScope),
                other => Err(serde::de::Error::custom(format!(
                    "unknown scope {other:?}: expected \"all\", \"self\", or {{\"names\": [..]}}"
                ))),
            },
            Repr::Names(NamesRepr { names }) => Ok(Scope::Names(names)),
        }
    }
}

/// One grant: `verbs` on `kinds` within `scope`. `history: true` extends
/// `get`/`list` to time-travel reads (`?rev=` / `?time=`); a history grant
/// also covers latest reads, a plain grant never covers history reads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Rule {
    pub verbs: Vec<Verb>,
    /// Empty only for kindless verbs (`plan`/`audit`/`metrics`); see
    /// [`Rule::validate`].
    #[serde(default)]
    pub kinds: Vec<PolicyKind>,
    pub scope: Scope,
    #[serde(default)]
    pub history: bool,
}

/// A named set of rules (the stored `Role` resource's payload).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyRole {
    pub name: String,
    #[serde(default)]
    pub rules: Vec<Rule>,
}

/// Who a binding applies to. Pattern subjects exist only for the seeded
/// system bindings; stored writes reject them
/// ([`PolicyBinding::validate_stored_write`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Subject {
    /// One exact certificate identity, e.g. `alice` or `agent-a`.
    Exact(String),
    /// The seeded `node-*` pattern: matches `node-<digits>` only, the same
    /// shape the hard-coded matrix accepts today, not any string starting
    /// with `node-`.
    Pattern(String),
}

impl Subject {
    /// The one pattern subject the design allows.
    pub const NODE_PATTERN: &'static str = "node-*";

    pub fn matches(&self, identity: &str) -> bool {
        if identity.is_empty() {
            return false;
        }
        match self {
            Subject::Exact(name) => name == identity,
            Subject::Pattern(pattern) => {
                pattern == Self::NODE_PATTERN
                    && identity
                        .strip_prefix("node-")
                        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
            }
        }
    }
}

impl Serialize for Subject {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Subject::Exact(name) | Subject::Pattern(name) => serializer.serialize_str(name),
        }
    }
}

impl<'de> Deserialize<'de> for Subject {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        if s == Self::NODE_PATTERN {
            Ok(Subject::Pattern(s))
        } else if s.contains('*') {
            Err(serde::de::Error::custom(format!(
                "invalid subject {s:?}: the only pattern subject is \"node-*\""
            )))
        } else {
            Ok(Subject::Exact(s))
        }
    }
}

/// One subject bound to one or more roles by name (the stored `Binding`
/// resource's payload). A role name that does not resolve grants nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyBinding {
    pub name: String,
    pub subject: Subject,
    #[serde(default)]
    pub roles: Vec<String>,
}

/// A whole policy: every stored role and binding at one revision.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Policy {
    #[serde(default)]
    pub roles: Vec<PolicyRole>,
    #[serde(default)]
    pub bindings: Vec<PolicyBinding>,
}

/// The policy one API member evaluates against. `Unready` (no initial list
/// yet) is not an empty policy: non-`admin` identities are denied with
/// [`DenyReason::SnapshotNotReady`] until the first snapshot is ready.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicySnapshot {
    Unready,
    Ready {
        /// Store revision the policy was built from; denial audit records
        /// carry it so a denial can be replayed (fleetr#139).
        revision: u64,
        policy: Policy,
    },
}

impl PolicySnapshot {
    /// The snapshot revision, `None` while unready.
    pub fn revision(&self) -> Option<u64> {
        match self {
            PolicySnapshot::Unready => None,
            PolicySnapshot::Ready { revision, .. } => Some(*revision),
        }
    }
}

/// What a request acts on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestTarget {
    /// One kind, and the object name when the operation names one (`list`
    /// and kinded `watch` have none).
    Kind {
        kind: PolicyKind,
        name: Option<String>,
    },
    /// `plan`, `audit` or `metrics`.
    Kindless,
    /// `watch` with no kind: requires `watch`/`all` on every kind.
    WatchAll,
}

/// One authorization question: may `identity` do `verb` on `target`?
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub identity: String,
    pub verb: Verb,
    pub target: RequestTarget,
    /// A time-travel read (`?rev=` / `?time=`); only meaningful for
    /// `get`/`list`, and denied for every other verb.
    pub history: bool,
    /// For `status`/`logs`/`pod-csr` on a `Pod`: the stored Pod's
    /// `spec.node_name`. For `service-csr` on a `Service`: the
    /// `spec.node_name` of the endpoint Pod incarnation the request
    /// names, when that Pod exists and the Service selector
    /// designates it an endpoint. `None` (missing Pod or Service, a
    /// Pod the selector does not designate, or not such a request)
    /// matches no `self` grant.
    pub pod_node_name: Option<String>,
    /// For `update` on a `Node`: the submitted spec differs from the
    /// stored Node's spec at most in `capacity`. `false` (another field
    /// differs, Node missing or unparseable, or not a Node update)
    /// matches no `self` grant for that update (fleetr-api#133,
    /// fleetr-api#135); `create` is unaffected, so registration still
    /// sets the initial spec.
    pub node_spec_capacity_only: bool,
}

impl Request {
    /// A request on one kind, naming an object when `name` is given.
    pub fn kinded(
        identity: impl Into<String>,
        verb: Verb,
        kind: PolicyKind,
        name: Option<impl Into<String>>,
    ) -> Self {
        Request {
            identity: identity.into(),
            verb,
            target: RequestTarget::Kind {
                kind,
                name: name.map(Into::into),
            },
            history: false,
            pod_node_name: None,
            node_spec_capacity_only: false,
        }
    }

    /// A `plan`/`audit`/`metrics` request.
    pub fn kindless(identity: impl Into<String>, verb: Verb) -> Self {
        Request {
            identity: identity.into(),
            verb,
            target: RequestTarget::Kindless,
            history: false,
            pod_node_name: None,
            node_spec_capacity_only: false,
        }
    }

    /// A `watch` request with no kind.
    pub fn watch_all(identity: impl Into<String>) -> Self {
        Request {
            identity: identity.into(),
            verb: Verb::Watch,
            target: RequestTarget::WatchAll,
            history: false,
            pod_node_name: None,
            node_spec_capacity_only: false,
        }
    }

    pub fn with_history(mut self, history: bool) -> Self {
        self.history = history;
        self
    }

    pub fn with_pod_node_name(mut self, node_name: Option<impl Into<String>>) -> Self {
        self.pod_node_name = node_name.map(Into::into);
        self
    }

    pub fn with_node_spec_capacity_only(mut self, capacity_only: bool) -> Self {
        self.node_spec_capacity_only = capacity_only;
        self
    }
}

/// Why a request was denied. The wire message is the [`Denial`]'s
/// `Display`; tests and audit assert on these fields, not strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DenyReason {
    NoMatchingRule,
    SnapshotNotReady,
}

impl DenyReason {
    /// The stable reason text inside the denial message's parentheses.
    pub fn as_str(self) -> &'static str {
        match self {
            DenyReason::NoMatchingRule => "no matching rule",
            DenyReason::SnapshotNotReady => "policy snapshot not ready",
        }
    }
}

/// A denied request, structurally. `kind` and `name` are `None` for
/// kindless verbs and watch-all; `missing_kind` names the first kind a
/// watch-all denial lacks, in [`PolicyKind::ALL`] order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Denial {
    pub identity: String,
    pub verb: Verb,
    pub kind: Option<PolicyKind>,
    pub name: Option<String>,
    pub history: bool,
    pub reason: DenyReason,
    pub missing_kind: Option<PolicyKind>,
}

impl fmt::Display for Denial {
    /// The stable, parseable 403 message from the design doc, e.g.
    /// `forbidden: identity "alice" may not get Pod/web (no matching rule)`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "forbidden: identity {:?} may not {}",
            self.identity, self.verb
        )?;
        match (self.kind, &self.name, self.missing_kind) {
            (Some(kind), Some(name), _) => write!(f, " {kind}/{name}")?,
            (Some(kind), None, _) => write!(f, " {kind}")?,
            (None, _, Some(missing)) => {
                write!(
                    f,
                    " all kinds ({}; missing watch on {missing})",
                    self.reason.as_str()
                )?;
                if self.history {
                    write!(f, " (history)")?;
                }
                return Ok(());
            }
            (None, _, None) => {}
        }
        write!(f, " ({})", self.reason.as_str())?;
        if self.history {
            write!(f, " (history)")?;
        }
        Ok(())
    }
}

impl std::error::Error for Denial {}

/// The outcome of [`evaluate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny(Denial),
}

impl Decision {
    pub fn is_allow(&self) -> bool {
        matches!(self, Decision::Allow)
    }
}

/// One coalesced denial, ready to record as a dedicated audit record
/// (docs/rbac.md section 4): identity, verb, kind, name, reason, the policy
/// revision that decided, and how many denials collapsed into it. `name` is
/// the first name seen in the window; later names in the same
/// (identity, verb, kind) burst are counted, not named.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DenialRecord {
    pub identity: String,
    pub verb: Verb,
    pub kind: Option<PolicyKind>,
    pub name: Option<String>,
    pub reason: String,
    pub policy_revision: Option<u64>,
    pub count: u64,
}

/// Coalescing window for denial audit records (docs/rbac.md section 4).
pub const DENIAL_WINDOW_MS: u64 = 60_000;
/// Most denial records one member emits per window; beyond it denials are
/// dropped and counted in [`DenialCoalescer::dropped`], so a misconfigured
/// or hostile client cannot flood the Raft log.
pub const DENIAL_CAP_PER_WINDOW: usize = 64;
/// Most distinct (identity, verb, kind) bursts tracked at once.
pub const DENIAL_MAX_PENDING: usize = 256;

struct PendingDenial {
    record: DenialRecord,
    window_start_ms: u64,
}

/// Pure denial coalescer (sans-IO: the caller supplies the clock). Denials
/// coalesce per (identity, verb, kind) over [`DENIAL_WINDOW_MS`]; a burst
/// becomes one [`DenialRecord`] with a count when its window expires, which
/// the caller observes through [`DenialCoalescer::observe`] (returns the
/// records that expired before this denial) and
/// [`DenialCoalescer::flush`] (call on a tick). Emission is capped per
/// window; dropped records are counted, never silently lost from the count.
#[derive(Default)]
pub struct DenialCoalescer {
    pending: std::collections::BTreeMap<(String, Verb, Option<PolicyKind>), PendingDenial>,
    /// Start of the current emission-cap window and records emitted in it.
    cap_window_start_ms: u64,
    emitted_in_window: usize,
    dropped: u64,
}

impl DenialCoalescer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Denials (or coalesced records) dropped by the cap or the pending
    /// bound since startup.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Note one denial at `now_ms` (`record.count` is how many denials it
    /// already represents, usually 1); returns records whose window expired
    /// before it and are ready to emit.
    pub fn observe(&mut self, record: DenialRecord, now_ms: u64) -> Vec<DenialRecord> {
        let ready = self.flush(now_ms);
        let key = (record.identity.clone(), record.verb, record.kind);
        match self.pending.get_mut(&key) {
            Some(p) => p.record.count += record.count,
            None => {
                if self.pending.len() >= DENIAL_MAX_PENDING {
                    self.dropped += record.count;
                } else {
                    self.pending.insert(
                        key,
                        PendingDenial {
                            record,
                            window_start_ms: now_ms,
                        },
                    );
                }
            }
        }
        ready
    }

    /// Note a structured [`Denial`] at `now_ms`.
    pub fn observe_denial(
        &mut self,
        denial: &Denial,
        policy_revision: Option<u64>,
        now_ms: u64,
    ) -> Vec<DenialRecord> {
        self.observe(
            DenialRecord {
                identity: denial.identity.clone(),
                verb: denial.verb,
                kind: denial.kind,
                name: denial.name.clone(),
                reason: denial.reason.as_str().to_string(),
                policy_revision,
                count: 1,
            },
            now_ms,
        )
    }

    /// Every pending record, window or not: the shutdown flush, so a
    /// stopping member does not lose the last window's denials. Bypasses
    /// the emission cap (pending is already bounded).
    pub fn flush_all(&mut self) -> Vec<DenialRecord> {
        std::mem::take(&mut self.pending)
            .into_values()
            .map(|p| p.record)
            .collect()
    }

    /// Records whose coalescing window has expired by `now_ms`, subject to
    /// the per-window emission cap.
    pub fn flush(&mut self, now_ms: u64) -> Vec<DenialRecord> {
        if now_ms >= self.cap_window_start_ms + DENIAL_WINDOW_MS {
            self.cap_window_start_ms = now_ms;
            self.emitted_in_window = 0;
        }
        let expired: Vec<_> = self
            .pending
            .iter()
            .filter(|(_, p)| now_ms >= p.window_start_ms + DENIAL_WINDOW_MS)
            .map(|(k, _)| k.clone())
            .collect();
        let mut ready = Vec::new();
        for key in expired {
            let p = self.pending.remove(&key).expect("key from pending");
            if self.emitted_in_window >= DENIAL_CAP_PER_WINDOW {
                self.dropped += p.record.count;
            } else {
                self.emitted_in_window += 1;
                ready.push(p.record);
            }
        }
        ready
    }
}

/// The built-in break-glass identity.
pub const ADMIN_IDENTITY: &str = "admin";

/// Evaluate one request against a snapshot. Pure: no IO, no clock.
///
/// `admin` is allowed everything, even while the snapshot is unready and
/// whatever stored policy says. Every other identity needs a matching rule
/// bound to it; an empty identity matches nothing.
pub fn evaluate(snapshot: &PolicySnapshot, request: &Request) -> Decision {
    if request.identity == ADMIN_IDENTITY {
        return Decision::Allow;
    }
    let policy = match snapshot {
        PolicySnapshot::Ready { policy, .. } => policy,
        PolicySnapshot::Unready => {
            return Decision::Deny(denial(request, DenyReason::SnapshotNotReady, None));
        }
    };
    if request.identity.is_empty() {
        return Decision::Deny(denial(request, DenyReason::NoMatchingRule, None));
    }
    let rules = policy.effective_rules(&request.identity);
    match &request.target {
        RequestTarget::WatchAll => {
            if request.verb != Verb::Watch || request.history {
                return Decision::Deny(denial(request, DenyReason::NoMatchingRule, None));
            }
            for kind in PolicyKind::ALL {
                let covered = rules.iter().any(|rule| {
                    rule.verbs.contains(&Verb::Watch)
                        && rule.kinds.contains(&kind)
                        && rule.scope == Scope::All
                });
                if !covered {
                    return Decision::Deny(denial(request, DenyReason::NoMatchingRule, Some(kind)));
                }
            }
            Decision::Allow
        }
        _ if rules.iter().any(|rule| rule_matches(rule, request)) => Decision::Allow,
        _ => Decision::Deny(denial(request, DenyReason::NoMatchingRule, None)),
    }
}

fn denial(request: &Request, reason: DenyReason, missing_kind: Option<PolicyKind>) -> Denial {
    let (kind, name) = match &request.target {
        RequestTarget::Kind { kind, name } => (Some(*kind), name.clone()),
        RequestTarget::Kindless | RequestTarget::WatchAll => (None, None),
    };
    Denial {
        identity: request.identity.clone(),
        verb: request.verb,
        kind,
        name,
        history: request.history,
        reason,
        missing_kind,
    }
}

/// Does one rule grant this request? Invalid rules (see [`Rule::validate`])
/// grant nothing beyond their valid reading: a `names`/`self` list or watch
/// never matches, `self` never matches `bind`, `logs`/`bind`/`pod-csr`
/// on a kind other than `Pod` never match, and `service-csr` on a kind
/// other than `Service` never matches.
fn rule_matches(rule: &Rule, request: &Request) -> bool {
    if !rule.verbs.contains(&request.verb) {
        return false;
    }
    match &request.target {
        RequestTarget::Kindless => {
            request.verb.is_kindless()
                && !request.history
                && rule.kinds.is_empty()
                && rule.scope == Scope::All
                && !rule.history
        }
        RequestTarget::WatchAll => false, // handled per kind in evaluate
        RequestTarget::Kind { kind, name } => {
            if request.verb.is_kindless() || !rule.kinds.contains(kind) {
                return false;
            }
            if matches!(request.verb, Verb::Logs | Verb::Bind | Verb::PodCsr)
                && *kind != PolicyKind::Pod
            {
                return false;
            }
            if request.verb == Verb::ServiceCsr && *kind != PolicyKind::Service {
                return false;
            }
            // History reads need the flag; latest reads accept either.
            // History on any other verb is not a real request and matches
            // nothing.
            if request.history && (!matches!(request.verb, Verb::Get | Verb::List) || !rule.history)
            {
                return false;
            }
            match &rule.scope {
                Scope::All => true,
                Scope::Names(names) => {
                    !matches!(request.verb, Verb::List | Verb::Watch)
                        && name.as_ref().is_some_and(|n| names.contains(n))
                }
                Scope::SelfScope => {
                    if !matches!(
                        request.verb,
                        Verb::Get
                            | Verb::Create
                            | Verb::Update
                            | Verb::Delete
                            | Verb::Status
                            | Verb::Logs
                            | Verb::PodCsr
                            | Verb::ServiceCsr
                    ) {
                        return false;
                    }
                    if *kind == PolicyKind::Node && request.verb == Verb::Update {
                        // Registration (`create`) sets the spec; a `self`
                        // update may change at most `capacity`, never
                        // `unschedulable` (fleetr-api#133, fleetr-api#135).
                        name.as_deref() == Some(request.identity.as_str())
                            && request.node_spec_capacity_only
                    } else if (*kind == PolicyKind::Pod
                        && matches!(request.verb, Verb::Status | Verb::Logs | Verb::PodCsr))
                        || (*kind == PolicyKind::Service && request.verb == Verb::ServiceCsr)
                    {
                        // For `service-csr` the caller filled
                        // `pod_node_name` only when the named Pod is
                        // a selector-designated endpoint of this
                        // Service, so equality is "an endpoint
                        // incarnation bound to the caller"; the
                        // issuer core re-checks all of it.
                        request.pod_node_name.as_deref() == Some(request.identity.as_str())
                    } else {
                        name.as_deref() == Some(request.identity.as_str())
                    }
                }
            }
        }
    }
}

impl Policy {
    /// Every rule bound to `identity`, in binding order. Roles that do not
    /// resolve contribute nothing. This is the writer's effective grant set
    /// the escalation guard checks containment against.
    pub fn effective_rules(&self, identity: &str) -> Vec<&Rule> {
        let mut rules = Vec::new();
        if identity.is_empty() {
            return rules;
        }
        for binding in &self.bindings {
            if !binding.subject.matches(identity) {
                continue;
            }
            for role_name in &binding.roles {
                for role in &self.roles {
                    if &role.name == role_name {
                        rules.extend(role.rules.iter());
                    }
                }
            }
        }
        rules
    }

    /// Evaluate against this policy as a ready snapshot.
    pub fn evaluate(&self, request: &Request) -> Decision {
        evaluate(
            &PolicySnapshot::Ready {
                revision: 0,
                policy: self.clone(),
            },
            request,
        )
    }
}

/// The seeded default policy of design doc section 5, as data: subject
/// pattern `node-*` gets the `node` role (today's Node matrix row) and
/// `agent-a` gets the `agent` role (today's Agent row, tightened so Pod
/// status is `self`-scoped and a `self` Node update can change at most
/// the Node's capacity, fleetr-api#133/fleetr-api#135). `admin` needs
/// no binding (built-in
/// cluster-admin). Enforcement (fleetr-api#79) uses this as the default
/// snapshot while it is gated log-only, so would-deny comparisons run
/// against the policy a fresh cluster will seed; storing and seeding
/// these objects exactly once landed in fleetr-api#80
/// (`crate::api::seeded_objects`), and turning enforcement on at startup
/// is fleetr#138. Unknown identities get nothing.
pub fn seeded_policy() -> Policy {
    use PolicyKind as K;
    use Verb as V;
    let rule = |verbs: Vec<Verb>, kinds: Vec<PolicyKind>, scope: Scope| Rule {
        verbs,
        kinds,
        scope,
        history: false,
    };
    // The eight resource kinds that exist today; Role/Binding reads are
    // not granted to the system roles (default-deny for new kinds).
    let resource_kinds = vec![
        K::Node,
        K::Pod,
        K::Deployment,
        K::Service,
        K::Ingress,
        K::Lease,
        K::Volume,
        K::VolumeClaim,
    ];
    Policy {
        roles: vec![
            PolicyRole {
                name: "node".into(),
                rules: vec![
                    rule(vec![V::Get, V::List], resource_kinds, Scope::All),
                    rule(
                        vec![V::Create, V::Delete, V::Bind],
                        vec![K::Pod],
                        Scope::All,
                    ),
                    rule(vec![V::Update], vec![K::Pod, K::Node], Scope::All),
                    rule(
                        vec![V::Status],
                        vec![K::Pod, K::Node, K::Deployment, K::Service, K::Volume],
                        Scope::All,
                    ),
                ],
            },
            PolicyRole {
                name: "agent".into(),
                rules: vec![
                    rule(
                        vec![V::Get, V::List],
                        vec![
                            K::Node,
                            K::Pod,
                            K::Deployment,
                            K::Service,
                            K::Ingress,
                            K::Lease,
                        ],
                        Scope::All,
                    ),
                    rule(
                        vec![V::Create, V::Update],
                        vec![K::Node, K::Lease],
                        Scope::SelfScope,
                    ),
                    rule(vec![V::Status], vec![K::Node, K::Pod], Scope::SelfScope),
                    // Pod leaf issuance for Pods bound to this agent
                    // only (fleetr-api#153); the issuer core re-checks
                    // the binding and incarnation at signing time.
                    rule(vec![V::PodCsr], vec![K::Pod], Scope::SelfScope),
                    // Service leaf issuance for endpoint Pod
                    // incarnations bound to this agent only
                    // (fleetr-api#159); the issuer core re-checks
                    // the binding, incarnation and selector.
                    rule(vec![V::ServiceCsr], vec![K::Service], Scope::SelfScope),
                ],
            },
        ],
        bindings: vec![
            PolicyBinding {
                name: "node".into(),
                subject: Subject::Pattern(Subject::NODE_PATTERN.into()),
                roles: vec!["node".into()],
            },
            PolicyBinding {
                name: "agent-a".into(),
                subject: Subject::Exact("agent-a".into()),
                roles: vec!["agent".into()],
            },
        ],
    }
}

/// May `identity` set the server-owned status field of `kind`
/// (`Node.status.podCidr`, `Service.status.clusterIp`)? Only `status` with
/// scope `all` on that kind qualifies; a `names`/`self` grant covering the
/// object does not, and neither do `create`/`update` grants. Other kinds
/// have no server-owned field, so this is `false` for them. Enforcement
/// (fleetr-api#79) strips the field instead of denying when this is false.
pub fn may_set_server_owned_field(
    snapshot: &PolicySnapshot,
    identity: &str,
    kind: PolicyKind,
) -> bool {
    if !matches!(kind, PolicyKind::Node | PolicyKind::Service) {
        return false;
    }
    if identity == ADMIN_IDENTITY {
        return true;
    }
    let PolicySnapshot::Ready { policy, .. } = snapshot else {
        return false;
    };
    policy.effective_rules(identity).iter().any(|rule| {
        rule.verbs.contains(&Verb::Status) && rule.kinds.contains(&kind) && rule.scope == Scope::All
    })
}

/// Escalation-guard containment (design doc section 1): is every grant in
/// `proposed` covered by `held`? The caller exempts `cluster-admin`
/// (`admin`) and checks the resulting state of a Role/Binding write, not
/// the delta; a shrink-only update is contained by the previously stored
/// rules under this same check. An invalid proposed rule is never
/// contained.
pub fn rules_contained(held: &[Rule], proposed: &[Rule]) -> bool {
    proposed
        .iter()
        .all(|rule| rule.validate().is_ok() && rule_contained(held, rule))
}

/// One `Role`/`Binding` create or update, for the escalation guard.
/// `stored` is the object being replaced (`None` on create). Deletes need
/// no guard: they cannot widen access (docs/rbac.md §1).
#[derive(Debug, Clone, Copy)]
pub enum PolicyWrite<'a> {
    Role {
        proposed: &'a PolicyRole,
        stored: Option<&'a PolicyRole>,
    },
    Binding {
        proposed: &'a PolicyBinding,
        stored: Option<&'a PolicyBinding>,
    },
}

/// Escalation guard (docs/rbac.md §1, fleetr-api#80): a non-`admin`
/// identity may not grant what it does not itself hold, checked against
/// the resulting state, not the delta. Returns the denial message, or
/// `None` when the write may proceed. `admin` (built-in `cluster-admin`)
/// is exempt. A shrink-only update — resulting rules covered by the
/// previously stored Role, or a Binding keeping its subject and naming a
/// subset of its stored roles — needs no containment check, because it
/// cannot widen anyone's access. Binding a role requires every rule in
/// that role, as stored in `policy`, to be contained in the writer's
/// effective grants; a role name that does not resolve grants nothing.
pub fn escalation_denial(policy: &Policy, identity: &str, write: PolicyWrite) -> Option<String> {
    if identity == ADMIN_IDENTITY {
        return None;
    }
    let held: Vec<Rule> = policy
        .effective_rules(identity)
        .into_iter()
        .cloned()
        .collect();
    let contained = |rules: &[Rule]| rules_contained(&held, rules);
    let (kind, name, ok) = match write {
        PolicyWrite::Role { proposed, stored } => {
            let shrink = stored.is_some_and(|s| rules_contained(&s.rules, &proposed.rules));
            ("Role", &proposed.name, shrink || contained(&proposed.rules))
        }
        PolicyWrite::Binding { proposed, stored } => {
            let shrink = stored.is_some_and(|s| {
                s.subject == proposed.subject && proposed.roles.iter().all(|r| s.roles.contains(r))
            });
            let rules: Vec<Rule> = proposed
                .roles
                .iter()
                .filter_map(|name| policy.roles.iter().find(|r| &r.name == name))
                .flat_map(|role| role.rules.iter().cloned())
                .collect();
            ("Binding", &proposed.name, shrink || contained(&rules))
        }
    };
    if ok {
        None
    } else {
        Some(format!(
            "forbidden: identity {identity:?} may not grant permissions it does not hold \
             via {kind}/{name} (escalation guard)"
        ))
    }
}

fn rule_contained(held: &[Rule], proposed: &Rule) -> bool {
    for verb in &proposed.verbs {
        if verb.is_kindless() {
            let covered = held.iter().any(|rule| {
                rule.verbs.contains(verb) && rule.kinds.is_empty() && rule.scope == Scope::All
            });
            if !covered {
                return false;
            }
            continue;
        }
        for kind in &proposed.kinds {
            // Held rules for this (verb, kind); a proposed history grant
            // needs held history, a plain one is covered either way.
            let held_for: Vec<&Rule> = held
                .iter()
                .filter(|rule| {
                    rule.verbs.contains(verb)
                        && rule.kinds.contains(kind)
                        && (!proposed.history || rule.history)
                })
                .collect();
            let covered = match &proposed.scope {
                Scope::All => held_for.iter().any(|rule| rule.scope == Scope::All),
                Scope::Names(names) => {
                    held_for.iter().any(|rule| rule.scope == Scope::All)
                        || names.iter().all(|name| {
                            held_for.iter().any(|rule| match &rule.scope {
                                Scope::Names(held_names) => held_names.contains(name),
                                _ => false,
                            })
                        })
                }
                // Held `names` never covers `self`.
                Scope::SelfScope => held_for
                    .iter()
                    .any(|rule| matches!(rule.scope, Scope::All | Scope::SelfScope)),
            };
            if !covered {
                return false;
            }
        }
    }
    true
}

// Validation. Every problem found is returned, with JSON-style paths, like
// the resource types. Validation rejects nonsense shape, not useless
// policy: `bind` on `Node` validates and grants nothing.

struct Errors(Vec<ValidationError>);

impl Errors {
    fn push(&mut self, path: impl Into<String>, reason: Reason) {
        self.0.push(ValidationError {
            path: path.into(),
            reason,
        });
    }

    fn invalid(&mut self, path: impl Into<String>, message: impl Into<String>) {
        self.push(path, Reason::InvalidPolicy(message.into()));
    }

    fn cap_len(&mut self, path: impl Into<String>, len: usize, max: usize) {
        if len > max {
            self.push(
                path,
                Reason::OutOfRange {
                    min: 0,
                    max: max as u64,
                    actual: len as u64,
                },
            );
        }
    }

    fn name(&mut self, path: impl Into<String>, name: &str) {
        if !is_dns_label(name) {
            self.push(path, Reason::InvalidName(name.to_string()));
        }
    }

    fn finish(self) -> Result<(), Vec<ValidationError>> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(self.0)
        }
    }
}

fn check_duplicates<T: Ord + fmt::Display>(errors: &mut Errors, path: &str, items: &[T]) {
    let mut seen = BTreeSet::new();
    for item in items {
        if !seen.insert(item) {
            errors.push(path.to_string(), Reason::Duplicate(item.to_string()));
        }
    }
}

impl Rule {
    pub fn validate(&self) -> Result<(), Vec<ValidationError>> {
        let mut errors = Errors(Vec::new());
        self.validate_at(&mut errors, "rule");
        errors.finish()
    }

    fn validate_at(&self, errors: &mut Errors, path: &str) {
        if self.verbs.is_empty() {
            errors.push(format!("{path}.verbs"), Reason::Empty);
        }
        check_duplicates(errors, &format!("{path}.verbs"), &self.verbs);
        check_duplicates(errors, &format!("{path}.kinds"), &self.kinds);
        let kindless = self.verbs.iter().filter(|v| v.is_kindless()).count();
        if self.kinds.is_empty() {
            if kindless != self.verbs.len() {
                errors.invalid(
                    format!("{path}.kinds"),
                    "empty kinds is valid only when every verb is plan, audit or metrics",
                );
            }
            if self.scope != Scope::All {
                errors.invalid(
                    format!("{path}.scope"),
                    "a kindless rule must have scope all",
                );
            }
            if self.history {
                errors.invalid(
                    format!("{path}.history"),
                    "a kindless rule must not set history",
                );
            }
        } else if kindless > 0 {
            errors.invalid(
                format!("{path}.verbs"),
                "plan, audit and metrics may not appear in a rule with non-empty kinds",
            );
        }
        if self.history
            && self
                .verbs
                .iter()
                .any(|v| !matches!(v, Verb::Get | Verb::List))
        {
            errors.invalid(
                format!("{path}.history"),
                "history is valid only with get and list",
            );
        }
        match &self.scope {
            Scope::All => {}
            Scope::Names(names) => {
                if names.is_empty() {
                    errors.push(format!("{path}.scope.names"), Reason::Empty);
                }
                errors.cap_len(format!("{path}.scope.names"), names.len(), MAX_SCOPE_NAMES);
                check_duplicates(errors, &format!("{path}.scope.names"), names);
                for name in names {
                    errors.name(format!("{path}.scope.names"), name);
                }
                if self
                    .verbs
                    .iter()
                    .any(|v| matches!(v, Verb::List | Verb::Watch))
                {
                    errors.invalid(
                        format!("{path}.scope"),
                        "list and watch require scope all; split the rule",
                    );
                }
            }
            Scope::SelfScope => {
                if self.verbs.iter().any(|v| {
                    !matches!(
                        v,
                        Verb::Get
                            | Verb::Create
                            | Verb::Update
                            | Verb::Delete
                            | Verb::Status
                            | Verb::Logs
                            | Verb::PodCsr
                            | Verb::ServiceCsr
                    )
                }) {
                    errors.invalid(
                        format!("{path}.scope"),
                        "self scope is valid only with get, create, update, delete, status, logs, pod-csr, and service-csr",
                    );
                }
            }
        }
    }
}

impl PolicyRole {
    pub fn validate(&self) -> Result<(), Vec<ValidationError>> {
        let mut errors = Errors(Vec::new());
        self.validate_at(&mut errors, "role");
        errors.finish()
    }

    fn validate_at(&self, errors: &mut Errors, path: &str) {
        errors.name(format!("{path}.name"), &self.name);
        errors.cap_len(format!("{path}.rules"), self.rules.len(), MAX_POLICY_RULES);
        for (i, rule) in self.rules.iter().enumerate() {
            rule.validate_at(errors, &format!("{path}.rules[{i}]"));
        }
    }
}

impl PolicyBinding {
    /// Structural validation. A pattern subject is structurally valid (the
    /// seeded binding carries one); use
    /// [`PolicyBinding::validate_stored_write`] for operator writes.
    pub fn validate(&self) -> Result<(), Vec<ValidationError>> {
        let mut errors = Errors(Vec::new());
        self.validate_at(&mut errors, "binding");
        errors.finish()
    }

    /// Validation for a stored write: pattern subjects are rejected on
    /// every stored write, including `admin`'s; only the seeding system
    /// write creates them.
    pub fn validate_stored_write(&self) -> Result<(), Vec<ValidationError>> {
        let mut errors = Errors(Vec::new());
        self.validate_at(&mut errors, "binding");
        if matches!(self.subject, Subject::Pattern(_)) {
            errors.invalid(
                "binding.subject",
                "pattern subjects are created only by seeding",
            );
        }
        errors.finish()
    }

    fn validate_at(&self, errors: &mut Errors, path: &str) {
        errors.name(format!("{path}.name"), &self.name);
        match &self.subject {
            Subject::Exact(identity) => {
                if identity.is_empty() {
                    errors.push(format!("{path}.subject"), Reason::Empty);
                }
                if identity.contains('*') {
                    errors.invalid(
                        format!("{path}.subject"),
                        "an exact subject must not contain '*'; the only pattern subject is \"node-*\"",
                    );
                }
                errors.cap_len(format!("{path}.subject"), identity.len(), MAX_STRING_LEN);
            }
            Subject::Pattern(pattern) => {
                if pattern != Subject::NODE_PATTERN {
                    errors.invalid(
                        format!("{path}.subject"),
                        "the only pattern subject is \"node-*\"",
                    );
                }
            }
        }
        if self.roles.is_empty() {
            errors.push(format!("{path}.roles"), Reason::Empty);
        }
        errors.cap_len(format!("{path}.roles"), self.roles.len(), MAX_BINDING_ROLES);
        check_duplicates(errors, &format!("{path}.roles"), &self.roles);
        for role in &self.roles {
            errors.name(format!("{path}.roles"), role);
        }
    }
}

impl Policy {
    /// Structural validation of a whole snapshot. Binding role references
    /// need not resolve: a deleted role grants nothing, it does not make
    /// the snapshot invalid.
    pub fn validate(&self) -> Result<(), Vec<ValidationError>> {
        let mut errors = Errors(Vec::new());
        errors.cap_len("roles", self.roles.len(), MAX_POLICY_OBJECTS);
        errors.cap_len("bindings", self.bindings.len(), MAX_POLICY_OBJECTS);
        check_duplicates(
            &mut errors,
            "roles",
            &self.roles.iter().map(|r| &r.name).collect::<Vec<_>>(),
        );
        check_duplicates(
            &mut errors,
            "bindings",
            &self.bindings.iter().map(|b| &b.name).collect::<Vec<_>>(),
        );
        for (i, role) in self.roles.iter().enumerate() {
            role.validate_at(&mut errors, &format!("roles[{i}]"));
        }
        for (i, binding) in self.bindings.iter().enumerate() {
            binding.validate_at(&mut errors, &format!("bindings[{i}]"));
        }
        errors.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(verbs: Vec<Verb>, kinds: Vec<PolicyKind>, scope: Scope) -> Rule {
        Rule {
            verbs,
            kinds,
            scope,
            history: false,
        }
    }

    fn policy_with(rules: Vec<Rule>) -> Policy {
        Policy {
            roles: vec![PolicyRole {
                name: "r".into(),
                rules,
            }],
            bindings: vec![PolicyBinding {
                name: "b".into(),
                subject: Subject::Exact("alice".into()),
                roles: vec!["r".into()],
            }],
        }
    }

    fn ready(policy: Policy) -> PolicySnapshot {
        PolicySnapshot::Ready {
            revision: 7,
            policy,
        }
    }

    fn allowed(snapshot: &PolicySnapshot, request: &Request) -> bool {
        evaluate(snapshot, request).is_allow()
    }

    fn get(identity: &str, kind: PolicyKind, name: &str) -> Request {
        Request::kinded(identity, Verb::Get, kind, Some(name))
    }

    #[test]
    fn empty_policy_denies_everything_except_admin() {
        let snapshot = ready(Policy::default());
        for verb in Verb::ALL {
            for kind in PolicyKind::ALL {
                assert!(
                    !allowed(&snapshot, &Request::kinded("alice", verb, kind, Some("x"))),
                    "{verb} {kind}"
                );
                assert!(allowed(
                    &snapshot,
                    &Request::kinded("admin", verb, kind, Some("x"))
                ));
            }
            assert!(!allowed(&snapshot, &Request::kindless("alice", verb)));
            assert!(allowed(&snapshot, &Request::kindless("admin", verb)));
        }
        assert!(!allowed(&snapshot, &Request::watch_all("alice")));
        assert!(allowed(&snapshot, &Request::watch_all("admin")));
        assert!(!allowed(&snapshot, &get("", PolicyKind::Pod, "x")));
    }

    #[test]
    fn unready_snapshot_denies_non_admin_with_distinct_reason() {
        let snapshot = PolicySnapshot::Unready;
        assert!(allowed(&snapshot, &get("admin", PolicyKind::Pod, "x")));
        assert!(allowed(&snapshot, &Request::kindless("admin", Verb::Plan)));
        match evaluate(&snapshot, &get("alice", PolicyKind::Pod, "x")) {
            Decision::Deny(denial) => {
                assert_eq!(denial.reason, DenyReason::SnapshotNotReady);
                assert_eq!(
                    denial.to_string(),
                    "forbidden: identity \"alice\" may not get Pod/x (policy snapshot not ready)"
                );
            }
            Decision::Allow => panic!("unready snapshot allowed alice"),
        }
        // An empty ready policy is a different state: no matching rule.
        match evaluate(
            &ready(Policy::default()),
            &get("alice", PolicyKind::Pod, "x"),
        ) {
            Decision::Deny(denial) => assert_eq!(denial.reason, DenyReason::NoMatchingRule),
            Decision::Allow => panic!("empty policy allowed alice"),
        }
    }

    #[test]
    fn stored_policy_cannot_shadow_or_narrow_admin() {
        // A stored Role/cluster-admin with no rules, bound to admin and to
        // alice: admin keeps the built-in grant, alice gets only the
        // stored (empty) rules, not the wildcard.
        let policy = Policy {
            roles: vec![PolicyRole {
                name: "cluster-admin".into(),
                rules: vec![],
            }],
            bindings: vec![
                PolicyBinding {
                    name: "shadow".into(),
                    subject: Subject::Exact("admin".into()),
                    roles: vec!["cluster-admin".into()],
                },
                PolicyBinding {
                    name: "hopeful".into(),
                    subject: Subject::Exact("alice".into()),
                    roles: vec!["cluster-admin".into()],
                },
            ],
        };
        let snapshot = ready(policy);
        assert!(allowed(&snapshot, &get("admin", PolicyKind::Role, "x")));
        assert!(!allowed(&snapshot, &get("alice", PolicyKind::Role, "x")));
    }

    #[test]
    fn matrix_verbs_kinds_scopes() {
        // One rule per scope; check every verb x kind against hand-written
        // expectations for identity alice on object "alice" / "web".
        for scope in [
            Scope::All,
            Scope::Names(vec!["web".into()]),
            Scope::SelfScope,
        ] {
            let snapshot = ready(policy_with(vec![rule(
                Verb::ALL.to_vec(),
                PolicyKind::ALL.to_vec(),
                scope.clone(),
            )]));
            for verb in Verb::ALL {
                for kind in PolicyKind::ALL {
                    for name in ["alice", "web", "other"] {
                        let mut request = Request::kinded("alice", verb, kind, Some(name));
                        if (kind == PolicyKind::Pod
                            && matches!(verb, Verb::Status | Verb::Logs | Verb::PodCsr))
                            || (kind == PolicyKind::Service && verb == Verb::ServiceCsr)
                        {
                            request = request.with_pod_node_name(Some("alice"));
                        }
                        if kind == PolicyKind::Node && verb == Verb::Update {
                            // The matrix cell is the capacity-only update;
                            // a change beyond capacity under `self` denies.
                            request = request.with_node_spec_capacity_only(true);
                        }
                        // A kinded rule never grants plan/audit;
                        // logs/bind/pod-csr on a non-Pod kind and
                        // service-csr on a non-Service kind grant
                        // nothing.
                        let expected = if verb.is_kindless()
                            || (matches!(verb, Verb::Logs | Verb::Bind | Verb::PodCsr)
                                && kind != PolicyKind::Pod)
                            || (verb == Verb::ServiceCsr && kind != PolicyKind::Service)
                        {
                            false
                        } else {
                            match &scope {
                                Scope::All => true,
                                Scope::Names(_) => {
                                    !matches!(verb, Verb::List | Verb::Watch) && name == "web"
                                }
                                Scope::SelfScope => {
                                    matches!(
                                        verb,
                                        Verb::Get
                                            | Verb::Create
                                            | Verb::Update
                                            | Verb::Delete
                                            | Verb::Status
                                            | Verb::Logs
                                            | Verb::PodCsr
                                            | Verb::ServiceCsr
                                    ) && (name == "alice"
                                        || (kind == PolicyKind::Pod
                                            && matches!(
                                                verb,
                                                Verb::Status | Verb::Logs | Verb::PodCsr
                                            ))
                                        || (kind == PolicyKind::Service
                                            && verb == Verb::ServiceCsr))
                                }
                            }
                        };
                        assert_eq!(
                            allowed(&snapshot, &request),
                            expected,
                            "scope {scope:?} {verb} {kind}/{name}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn kindless_plan_audit_metrics() {
        let snapshot = ready(policy_with(vec![rule(
            vec![Verb::Plan],
            vec![],
            Scope::All,
        )]));
        assert!(allowed(&snapshot, &Request::kindless("alice", Verb::Plan)));
        assert!(!allowed(
            &snapshot,
            &Request::kindless("alice", Verb::Audit)
        ));
        // A plan grant does not imply metrics; a metrics grant does.
        assert!(!allowed(
            &snapshot,
            &Request::kindless("alice", Verb::Metrics)
        ));
        let metrics = ready(policy_with(vec![rule(
            vec![Verb::Metrics],
            vec![],
            Scope::All,
        )]));
        assert!(allowed(
            &metrics,
            &Request::kindless("alice", Verb::Metrics)
        ));
        assert!(!allowed(&metrics, &Request::kindless("alice", Verb::Plan)));
        // Metrics in a rule with kinds is invalid and grants nothing.
        let kinded_metrics = ready(policy_with(vec![rule(
            vec![Verb::Metrics],
            vec![PolicyKind::Pod],
            Scope::All,
        )]));
        assert!(!allowed(
            &kinded_metrics,
            &Request::kindless("alice", Verb::Metrics)
        ));
        assert!(rule(vec![Verb::Metrics], vec![], Scope::All)
            .validate()
            .is_ok());
        assert!(rule(vec![Verb::Metrics], vec![PolicyKind::Pod], Scope::All)
            .validate()
            .is_err());
        // A kindless rule grants no kinded request.
        assert!(!allowed(&snapshot, &get("alice", PolicyKind::Pod, "x")));
        // A kinded rule grants no kindless verb.
        let kinded = ready(policy_with(vec![rule(
            vec![Verb::Plan, Verb::Audit],
            vec![PolicyKind::Pod],
            Scope::All,
        )]));
        assert!(!allowed(&kinded, &Request::kindless("alice", Verb::Plan)));
        assert!(!allowed(&kinded, &Request::kindless("alice", Verb::Audit)));
        match evaluate(&snapshot, &Request::kindless("alice", Verb::Audit)) {
            Decision::Deny(denial) => {
                assert_eq!(denial.kind, None);
                assert_eq!(denial.name, None);
                assert_eq!(
                    denial.to_string(),
                    "forbidden: identity \"alice\" may not audit (no matching rule)"
                );
            }
            Decision::Allow => panic!("plan grant allowed audit"),
        }
    }

    #[test]
    fn logs_is_its_own_verb() {
        let get_pod = ready(policy_with(vec![rule(
            vec![Verb::Get],
            vec![PolicyKind::Pod],
            Scope::All,
        )]));
        let logs = Request::kinded("alice", Verb::Logs, PolicyKind::Pod, Some("web"));
        assert!(!allowed(&get_pod, &logs), "get Pod must not imply logs");
        let logs_pod = ready(policy_with(vec![rule(
            vec![Verb::Logs],
            vec![PolicyKind::Pod],
            Scope::All,
        )]));
        assert!(allowed(&logs_pod, &logs));
        assert!(!allowed(&logs_pod, &get("alice", PolicyKind::Pod, "web")));
        // logs on a non-Pod kind validates but grants nothing.
        let logs_node = rule(vec![Verb::Logs], vec![PolicyKind::Node], Scope::All);
        assert_eq!(logs_node.validate(), Ok(()));
        let snapshot = ready(policy_with(vec![logs_node]));
        assert!(!allowed(
            &snapshot,
            &Request::kinded("alice", Verb::Logs, PolicyKind::Node, Some("n1"))
        ));
        match evaluate(&get_pod, &logs) {
            Decision::Deny(denial) => assert_eq!(
                denial.to_string(),
                "forbidden: identity \"alice\" may not logs Pod/web (no matching rule)"
            ),
            Decision::Allow => panic!("get Pod allowed logs"),
        }
    }

    #[test]
    fn self_scope_pod_status_logs_and_pod_csr_follow_binding() {
        let snapshot = ready(policy_with(vec![rule(
            vec![Verb::Status, Verb::Logs, Verb::PodCsr],
            vec![PolicyKind::Pod],
            Scope::SelfScope,
        )]));
        for verb in [Verb::Status, Verb::Logs, Verb::PodCsr] {
            let mine = Request::kinded("alice", verb, PolicyKind::Pod, Some("web"))
                .with_pod_node_name(Some("alice"));
            assert!(allowed(&snapshot, &mine), "{verb} own Pod");
            let theirs = Request::kinded("alice", verb, PolicyKind::Pod, Some("web"))
                .with_pod_node_name(Some("bob"));
            assert!(!allowed(&snapshot, &theirs), "{verb} other's Pod");
            // A missing Pod matches no self grant, even named after her.
            let missing = Request::kinded("alice", verb, PolicyKind::Pod, Some("alice"));
            assert!(!allowed(&snapshot, &missing), "{verb} missing Pod");
        }
        // Self on other kinds is name equality.
        let node = ready(policy_with(vec![rule(
            vec![Verb::Update],
            vec![PolicyKind::Node],
            Scope::SelfScope,
        )]));
        assert!(allowed(
            &node,
            &Request::kinded("alice", Verb::Update, PolicyKind::Node, Some("alice"))
                .with_node_spec_capacity_only(true)
        ));
        // A change beyond capacity under a `self` grant denies even on
        // the own Node (fleetr-api#133, fleetr-api#135); registration
        // (`create`) sets the spec.
        assert!(!allowed(
            &node,
            &Request::kinded("alice", Verb::Update, PolicyKind::Node, Some("alice"))
        ));
        assert!(!allowed(
            &node,
            &Request::kinded("alice", Verb::Update, PolicyKind::Node, Some("bob"))
                .with_node_spec_capacity_only(true)
        ));
    }

    #[test]
    fn history_needs_the_flag() {
        let plain = ready(policy_with(vec![rule(
            vec![Verb::Get, Verb::List],
            vec![PolicyKind::Pod],
            Scope::All,
        )]));
        let latest = get("alice", PolicyKind::Pod, "web");
        assert!(allowed(&plain, &latest));
        assert!(!allowed(&plain, &latest.clone().with_history(true)));
        let mut history_rule = rule(
            vec![Verb::Get, Verb::List],
            vec![PolicyKind::Pod],
            Scope::All,
        );
        history_rule.history = true;
        let history = ready(policy_with(vec![history_rule]));
        assert!(allowed(&history, &latest.clone().with_history(true)));
        assert!(allowed(&history, &latest), "history grant covers latest");
        match evaluate(&plain, &latest.with_history(true)) {
            Decision::Deny(denial) => assert_eq!(
                denial.to_string(),
                "forbidden: identity \"alice\" may not get Pod/web (no matching rule) (history)"
            ),
            Decision::Allow => panic!("plain grant allowed history read"),
        }
    }

    #[test]
    fn watch_all_needs_every_kind() {
        let all_kinds = ready(policy_with(vec![rule(
            vec![Verb::Watch],
            PolicyKind::ALL.to_vec(),
            Scope::All,
        )]));
        assert!(allowed(&all_kinds, &Request::watch_all("alice")));
        // Drop Service and Role: the denial names Service, first in
        // kind-list order.
        let kinds: Vec<PolicyKind> = PolicyKind::ALL
            .into_iter()
            .filter(|k| !matches!(k, PolicyKind::Service | PolicyKind::Role))
            .collect();
        let partial = ready(policy_with(vec![rule(
            vec![Verb::Watch],
            kinds,
            Scope::All,
        )]));
        match evaluate(&partial, &Request::watch_all("alice")) {
            Decision::Deny(denial) => {
                assert_eq!(denial.kind, None);
                assert_eq!(denial.missing_kind, Some(PolicyKind::Service));
                assert_eq!(
                    denial.to_string(),
                    "forbidden: identity \"alice\" may not watch all kinds \
                     (no matching rule; missing watch on Service)"
                );
            }
            Decision::Allow => panic!("partial watch allowed watch-all"),
        }
        // Name-scoped watch does not count toward watch-all.
        let scoped = ready(policy_with(vec![rule(
            vec![Verb::Watch],
            PolicyKind::ALL.to_vec(),
            Scope::Names(vec!["web".into()]),
        )]));
        assert!(!allowed(&scoped, &Request::watch_all("alice")));
        // Kinded watch needs scope all too.
        assert!(allowed(
            &all_kinds,
            &Request::kinded("alice", Verb::Watch, PolicyKind::Pod, None::<&str>)
        ));
        assert!(!allowed(
            &scoped,
            &Request::kinded("alice", Verb::Watch, PolicyKind::Pod, None::<&str>)
        ));
    }

    #[test]
    fn pattern_subject_matches_node_digits_only() {
        let subject = Subject::Pattern(Subject::NODE_PATTERN.into());
        assert!(subject.matches("node-1"));
        assert!(subject.matches("node-042"));
        for other in ["node-", "node-x", "node-1x", "nodes-1", "agent-a", ""] {
            assert!(!subject.matches(other), "{other}");
        }
        assert!(!Subject::Exact("alice".into()).matches("alice2"));
        assert!(!Subject::Exact(String::new()).matches(""));
    }

    #[test]
    fn seeded_policy_matches_design_section_5() {
        let policy = seeded_policy();
        assert_eq!(policy.validate(), Ok(()));
        let snapshot = ready(policy);
        let ok = |r: Request| allowed(&snapshot, &r);
        // node-*: reads everything latest, writes Pods, status all (so it
        // may set server-owned fields); no watch/logs/plan/audit/history.
        assert!(ok(get("node-3", PolicyKind::Volume, "v")));
        // The volume controller runs in the Node control loop, so the node
        // role may write Volume status (fleetr-api#117); agents may not.
        assert!(ok(Request::kinded(
            "node-3",
            Verb::Status,
            PolicyKind::Volume,
            Some("v")
        )));
        assert!(!ok(Request::kinded(
            "agent-a",
            Verb::Status,
            PolicyKind::Volume,
            Some("v")
        )));
        assert!(ok(Request::kinded(
            "node-3",
            Verb::Bind,
            PolicyKind::Pod,
            Some("web")
        )));
        assert!(may_set_server_owned_field(
            &snapshot,
            "node-3",
            PolicyKind::Node
        ));
        assert!(may_set_server_owned_field(
            &snapshot,
            "node-3",
            PolicyKind::Service
        ));
        for verb in [Verb::Watch, Verb::Logs] {
            assert!(!ok(Request::kinded(
                "node-3",
                verb,
                PolicyKind::Pod,
                Some("web")
            )));
        }
        assert!(!ok(Request::kindless("node-3", Verb::Plan)));
        assert!(!ok(get("node-3", PolicyKind::Pod, "web").with_history(true)));
        assert!(
            !ok(get("node-x", PolicyKind::Pod, "web")),
            "pattern is node-<digits>"
        );
        // agent-a: reads the six kinds, own Node/Lease, status self only.
        assert!(ok(get("agent-a", PolicyKind::Service, "web")));
        assert!(!ok(get("agent-a", PolicyKind::Volume, "v")));
        assert!(ok(Request::kinded(
            "agent-a",
            Verb::Create,
            PolicyKind::Node,
            Some("agent-a")
        )));
        assert!(!ok(Request::kinded(
            "agent-a",
            Verb::Create,
            PolicyKind::Node,
            Some("other")
        )));
        // A `self` Node update may change at most `capacity`; changing
        // `unschedulable` after registration is denied (fleetr-api#133,
        // fleetr-api#135), while the node role's scope-`all` update may
        // change any Node's spec.
        assert!(ok(Request::kinded(
            "agent-a",
            Verb::Update,
            PolicyKind::Node,
            Some("agent-a")
        )
        .with_node_spec_capacity_only(true)));
        assert!(!ok(Request::kinded(
            "agent-a",
            Verb::Update,
            PolicyKind::Node,
            Some("agent-a")
        )));
        assert!(!ok(Request::kinded(
            "agent-a",
            Verb::Update,
            PolicyKind::Node,
            Some("other")
        )
        .with_node_spec_capacity_only(true)));
        assert!(ok(Request::kinded(
            "node-3",
            Verb::Update,
            PolicyKind::Node,
            Some("agent-a")
        )));
        let own_pod = Request::kinded("agent-a", Verb::Status, PolicyKind::Pod, Some("web"))
            .with_pod_node_name(Some("agent-a"));
        assert!(ok(own_pod));
        let other_pod = Request::kinded("agent-a", Verb::Status, PolicyKind::Pod, Some("web"))
            .with_pod_node_name(Some("node-3"));
        assert!(!ok(other_pod));
        // pod-csr (fleetr-api#153): the seeded agent may request a leaf
        // only for a Pod bound to itself; a Pod bound elsewhere, a
        // missing/unbound Pod, the node role and unknown identities
        // may not. (`admin` passes policy as break-glass; the issuer
        // core still refuses a non-agent identity.)
        let csr = |who: &str, bound: Option<&str>| {
            Request::kinded(who, Verb::PodCsr, PolicyKind::Pod, Some("web"))
                .with_pod_node_name(bound)
        };
        assert!(ok(csr("agent-a", Some("agent-a"))));
        assert!(!ok(csr("agent-a", Some("agent-b"))));
        assert!(!ok(csr("agent-a", None)));
        assert!(!ok(csr("node-3", Some("node-3"))));
        assert!(!ok(csr("alice", Some("alice"))));
        assert_eq!(Verb::PodCsr.as_str(), "pod-csr");
        assert_eq!(serde_json::to_string(&Verb::PodCsr).unwrap(), "\"pod-csr\"");
        assert_eq!(
            serde_json::from_str::<Verb>("\"pod-csr\"").unwrap(),
            Verb::PodCsr
        );
        // service-csr (fleetr-api#159): the seeded agent may request
        // a Service leaf only when the endpoint Pod incarnation it
        // names is bound to itself (`pod_node_name` filled by the
        // caller only for a selector-designated endpoint); another
        // Node's endpoint, no endpoint, the node role and unknown
        // identities may not.
        let svc_csr = |who: &str, bound: Option<&str>| {
            Request::kinded(who, Verb::ServiceCsr, PolicyKind::Service, Some("web"))
                .with_pod_node_name(bound)
        };
        assert!(ok(svc_csr("agent-a", Some("agent-a"))));
        assert!(!ok(svc_csr("agent-a", Some("agent-b"))));
        assert!(!ok(svc_csr("agent-a", None)));
        assert!(!ok(svc_csr("node-3", Some("node-3"))));
        assert!(!ok(svc_csr("alice", Some("alice"))));
        assert_eq!(Verb::ServiceCsr.as_str(), "service-csr");
        assert_eq!(
            serde_json::to_string(&Verb::ServiceCsr).unwrap(),
            "\"service-csr\""
        );
        assert_eq!(
            serde_json::from_str::<Verb>("\"service-csr\"").unwrap(),
            Verb::ServiceCsr
        );
        // A `service-csr` grant on a non-Service kind grants
        // nothing, even with scope `all` and a matching binding.
        let wrong_kind = Policy {
            roles: vec![PolicyRole {
                name: "r".into(),
                rules: vec![rule(
                    vec![Verb::ServiceCsr],
                    vec![PolicyKind::Pod],
                    Scope::All,
                )],
            }],
            bindings: vec![PolicyBinding {
                name: "b".into(),
                subject: Subject::Exact("agent-a".into()),
                roles: vec!["r".into()],
            }],
        };
        assert_eq!(
            wrong_kind.evaluate(&Request::kinded(
                "agent-a",
                Verb::ServiceCsr,
                PolicyKind::Pod,
                Some("web"),
            )),
            Decision::Deny(Denial {
                identity: "agent-a".into(),
                verb: Verb::ServiceCsr,
                kind: Some(PolicyKind::Pod),
                name: Some("web".into()),
                history: false,
                reason: DenyReason::NoMatchingRule,
                missing_kind: None,
            })
        );
        assert!(!may_set_server_owned_field(
            &snapshot,
            "agent-a",
            PolicyKind::Node
        ));
        assert!(!ok(Request::kinded(
            "agent-a",
            Verb::Delete,
            PolicyKind::Pod,
            Some("web")
        )));
        // Unknown identities are powerless; admin is break-glass.
        assert!(!ok(get("alice", PolicyKind::Pod, "web")));
        assert!(ok(Request::kindless("admin", Verb::Audit)));
    }

    #[test]
    fn validation_table() {
        let ok = [
            rule(vec![Verb::Get], vec![PolicyKind::Pod], Scope::All),
            rule(vec![Verb::Plan, Verb::Audit], vec![], Scope::All),
            rule(
                vec![Verb::Get],
                vec![PolicyKind::Pod],
                Scope::Names(vec!["web".into()]),
            ),
            rule(vec![Verb::Status], vec![PolicyKind::Pod], Scope::SelfScope),
            rule(vec![Verb::PodCsr], vec![PolicyKind::Pod], Scope::SelfScope),
            rule(
                vec![Verb::ServiceCsr],
                vec![PolicyKind::Service],
                Scope::SelfScope,
            ),
            // Useless but well-shaped: stored as written.
            rule(vec![Verb::Bind], vec![PolicyKind::Node], Scope::All),
            rule(vec![Verb::Logs], vec![PolicyKind::Node], Scope::All),
            rule(vec![Verb::PodCsr], vec![PolicyKind::Node], Scope::All),
        ];
        for r in &ok {
            assert_eq!(r.validate(), Ok(()), "{r:?}");
        }
        let mut history_get = rule(vec![Verb::Get], vec![PolicyKind::Pod], Scope::All);
        history_get.history = true;
        assert_eq!(history_get.validate(), Ok(()));

        let mut history_update = rule(vec![Verb::Update], vec![PolicyKind::Pod], Scope::All);
        history_update.history = true;
        let mut history_kindless = rule(vec![Verb::Plan], vec![], Scope::All);
        history_kindless.history = true;
        let bad = [
            rule(vec![], vec![PolicyKind::Pod], Scope::All), // empty verbs
            rule(
                vec![Verb::Get, Verb::Get],
                vec![PolicyKind::Pod],
                Scope::All,
            ), // duplicate verb
            rule(
                vec![Verb::Get],
                vec![PolicyKind::Pod, PolicyKind::Pod],
                Scope::All,
            ), // duplicate kind
            rule(vec![Verb::Get], vec![], Scope::All),       // kinded verb, no kinds
            rule(vec![Verb::Plan], vec![PolicyKind::Pod], Scope::All), // kindless with kinds
            rule(vec![Verb::Plan], vec![], Scope::SelfScope), // kindless scope
            rule(vec![Verb::Plan], vec![], Scope::Names(vec!["web".into()])),
            history_update,
            history_kindless,
            rule(
                vec![Verb::List],
                vec![PolicyKind::Pod],
                Scope::Names(vec!["web".into()]),
            ), // list with names
            rule(vec![Verb::Watch], vec![PolicyKind::Pod], Scope::SelfScope),
            rule(vec![Verb::Bind], vec![PolicyKind::Pod], Scope::SelfScope),
            rule(vec![Verb::Get], vec![PolicyKind::Pod], Scope::Names(vec![])),
            rule(
                vec![Verb::Get],
                vec![PolicyKind::Pod],
                Scope::Names(vec!["web".into(), "web".into()]),
            ), // duplicate name
            rule(
                vec![Verb::Get],
                vec![PolicyKind::Pod],
                Scope::Names(vec!["Not A Name".into()]),
            ),
        ];
        for r in &bad {
            assert!(r.validate().is_err(), "should reject {r:?}");
        }
    }

    #[test]
    fn unknown_verb_kind_and_scope_are_rejected_at_parse() {
        for json in [
            r#"{"verbs":["fly"],"kinds":["Pod"],"scope":"all"}"#,
            r#"{"verbs":["get"],"kinds":["Widget"],"scope":"all"}"#,
            r#"{"verbs":["get"],"kinds":["Pod"],"scope":"everything"}"#,
            r#"{"verbs":["get"],"kinds":["Pod"],"scope":{"labels":["a=b"]}}"#,
            r#"{"verbs":["get"],"kinds":["Pod"],"scope":"all","extra":1}"#,
            r#"{"verbs":["get"],"kinds":["Pod"],"scope":{"names":["web"],"extra":1}}"#,
        ] {
            assert!(
                serde_json::from_str::<Rule>(json).is_err(),
                "should reject {json}"
            );
        }
        let parsed: Rule =
            serde_json::from_str(r#"{"verbs":["get"],"kinds":["Pod"],"scope":{"names":["web"]}}"#)
                .unwrap();
        assert_eq!(
            parsed,
            rule(
                vec![Verb::Get],
                vec![PolicyKind::Pod],
                Scope::Names(vec!["web".into()])
            )
        );
        // Round-trip is stable for every scope and subject shape.
        let policy = Policy {
            roles: vec![PolicyRole {
                name: "node".into(),
                rules: vec![
                    rule(vec![Verb::Get], vec![PolicyKind::Pod], Scope::All),
                    rule(vec![Verb::Plan], vec![], Scope::All),
                    rule(vec![Verb::Update], vec![PolicyKind::Node], Scope::SelfScope),
                ],
            }],
            bindings: vec![PolicyBinding {
                name: "nodes".into(),
                subject: Subject::Pattern(Subject::NODE_PATTERN.into()),
                roles: vec!["node".into()],
            }],
        };
        let json = serde_json::to_string(&policy).unwrap();
        assert!(json.contains(r#""subject":"node-*""#), "{json}");
        assert_eq!(serde_json::from_str::<Policy>(&json).unwrap(), policy);
        assert_eq!(policy.validate(), Ok(()));
        // The seeded pattern binding is not a legal stored write.
        assert!(policy.bindings[0].validate_stored_write().is_err());
        assert!(serde_json::from_str::<Subject>(r#""agent-*""#).is_err());
    }

    #[test]
    fn binding_and_policy_validation() {
        let binding = |subject: Subject, roles: Vec<&str>| PolicyBinding {
            name: "b".into(),
            subject,
            roles: roles.into_iter().map(Into::into).collect(),
        };
        assert_eq!(
            binding(Subject::Exact("alice".into()), vec!["r"]).validate_stored_write(),
            Ok(())
        );
        assert!(binding(Subject::Exact(String::new()), vec!["r"])
            .validate()
            .is_err());
        assert!(binding(Subject::Exact("a*".into()), vec!["r"])
            .validate()
            .is_err());
        assert!(binding(Subject::Pattern("agent-*".into()), vec!["r"])
            .validate()
            .is_err());
        assert!(binding(Subject::Exact("alice".into()), vec![])
            .validate()
            .is_err());
        assert!(binding(Subject::Exact("alice".into()), vec!["r", "r"])
            .validate()
            .is_err());

        // Duplicate role names in one snapshot are invalid; a binding to a
        // missing role is not (it grants nothing).
        let mut policy = policy_with(vec![]);
        policy.roles.push(policy.roles[0].clone());
        assert!(policy.validate().is_err());
        let dangling = Policy {
            roles: vec![],
            bindings: vec![binding(Subject::Exact("alice".into()), vec!["gone"])],
        };
        assert_eq!(dangling.validate(), Ok(()));
        assert!(!allowed(
            &ready(dangling),
            &get("alice", PolicyKind::Pod, "x")
        ));
    }

    #[test]
    fn server_owned_field_needs_status_all() {
        for kind in [PolicyKind::Node, PolicyKind::Service] {
            let all = ready(policy_with(vec![rule(
                vec![Verb::Status],
                vec![kind],
                Scope::All,
            )]));
            assert!(may_set_server_owned_field(&all, "alice", kind));
            for scope in [Scope::Names(vec!["alice".into()]), Scope::SelfScope] {
                let scoped = ready(policy_with(vec![rule(
                    vec![Verb::Status],
                    vec![kind],
                    scope,
                )]));
                assert!(!may_set_server_owned_field(&scoped, "alice", kind));
            }
            let update = ready(policy_with(vec![rule(
                vec![Verb::Update, Verb::Create],
                vec![kind],
                Scope::All,
            )]));
            assert!(!may_set_server_owned_field(&update, "alice", kind));
            assert!(may_set_server_owned_field(
                &PolicySnapshot::Unready,
                "admin",
                kind
            ));
            assert!(!may_set_server_owned_field(
                &PolicySnapshot::Unready,
                "alice",
                kind
            ));
        }
        // No server-owned field on other kinds.
        assert!(!may_set_server_owned_field(
            &ready(Policy::default()),
            "admin",
            PolicyKind::Pod
        ));
    }

    #[test]
    fn containment_cases() {
        let held = vec![
            rule(
                vec![Verb::Get, Verb::Update],
                vec![PolicyKind::Pod],
                Scope::Names(vec!["a".into()]),
            ),
            rule(
                vec![Verb::Get],
                vec![PolicyKind::Pod],
                Scope::Names(vec!["b".into()]),
            ),
            rule(vec![Verb::Status], vec![PolicyKind::Node], Scope::SelfScope),
            rule(vec![Verb::Plan], vec![], Scope::All),
        ];
        let contained = |proposed: Rule| rules_contained(&held, &[proposed]);
        // Names within the held union across rules.
        assert!(contained(rule(
            vec![Verb::Get],
            vec![PolicyKind::Pod],
            Scope::Names(vec!["a".into(), "b".into()])
        )));
        assert!(!contained(rule(
            vec![Verb::Get],
            vec![PolicyKind::Pod],
            Scope::Names(vec!["c".into()])
        )));
        // all from names, and self from names, are escalation.
        assert!(!contained(rule(
            vec![Verb::Get],
            vec![PolicyKind::Pod],
            Scope::All
        )));
        assert!(!contained(rule(
            vec![Verb::Get],
            vec![PolicyKind::Pod],
            Scope::SelfScope
        )));
        // Self from self; kindless held.
        assert!(contained(rule(
            vec![Verb::Status],
            vec![PolicyKind::Node],
            Scope::SelfScope
        )));
        assert!(contained(rule(vec![Verb::Plan], vec![], Scope::All)));
        assert!(!contained(rule(vec![Verb::Audit], vec![], Scope::All)));
        // History from a plain grant is escalation; plain from history is not.
        let mut history = rule(
            vec![Verb::Get],
            vec![PolicyKind::Pod],
            Scope::Names(vec!["a".into()]),
        );
        history.history = true;
        assert!(!contained(history.clone()));
        let held_history = vec![history];
        assert!(rules_contained(
            &held_history,
            &[rule(
                vec![Verb::Get],
                vec![PolicyKind::Pod],
                Scope::Names(vec!["a".into()])
            )]
        ));
        // status/all on Node (the server-owned-field right) from self.
        assert!(!contained(rule(
            vec![Verb::Status],
            vec![PolicyKind::Node],
            Scope::All
        )));
        // An invalid proposed rule is never contained.
        assert!(!contained(rule(vec![], vec![PolicyKind::Pod], Scope::All)));
        // Held all covers everything kinded.
        let held_all = vec![rule(vec![Verb::Get], vec![PolicyKind::Pod], Scope::All)];
        assert!(rules_contained(
            &held_all,
            &[rule(
                vec![Verb::Get],
                vec![PolicyKind::Pod],
                Scope::SelfScope
            )]
        ));
    }

    // Deterministic pseudo-random policies: default-deny, monotonicity,
    // break-glass, and equivalence with a naive reference evaluator written
    // directly from design-doc section 2.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            // xorshift64*
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
        fn pick<T: Copy>(&mut self, items: &[T]) -> T {
            items[self.below(items.len())]
        }
    }

    fn random_rule(rng: &mut Rng) -> Rule {
        let verbs: Vec<Verb> = (0..=rng.below(3))
            .map(|_| rng.pick(&Verb::ALL))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let kinds: Vec<PolicyKind> = (0..=rng.below(3))
            .map(|_| rng.pick(&PolicyKind::ALL))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let scope = match rng.below(3) {
            0 => Scope::All,
            1 => Scope::Names(vec!["alice".into(), "web".into()][..=rng.below(1)].to_vec()),
            _ => Scope::SelfScope,
        };
        Rule {
            verbs,
            kinds,
            scope,
            history: rng.below(2) == 0,
        }
    }

    fn random_policy(rng: &mut Rng) -> Policy {
        let roles = (0..rng.below(3))
            .map(|i| PolicyRole {
                name: format!("role-{i}"),
                rules: (0..rng.below(4)).map(|_| random_rule(rng)).collect(),
            })
            .collect();
        let bindings = (0..rng.below(3))
            .map(|i| PolicyBinding {
                name: format!("binding-{i}"),
                subject: Subject::Exact(["alice", "bob", "node-1"][rng.below(3)].to_string()),
                roles: (0..rng.below(3))
                    .map(|_| format!("role-{}", rng.below(3)))
                    .collect(),
            })
            .collect();
        Policy { roles, bindings }
    }

    fn random_request(rng: &mut Rng) -> Request {
        let identity = ["alice", "bob", "node-1", "mallory", ""][rng.below(5)];
        let verb = rng.pick(&Verb::ALL);
        let mut request = match rng.below(4) {
            0 => Request::kindless(identity, verb),
            1 => Request::watch_all(identity),
            _ => Request::kinded(
                identity,
                verb,
                rng.pick(&PolicyKind::ALL),
                Some(["alice", "web", "other"][rng.below(3)]),
            ),
        };
        request.history = rng.below(3) == 0;
        if rng.below(2) == 0 {
            request.pod_node_name = Some(["alice", "bob"][rng.below(2)].to_string());
        }
        request.node_spec_capacity_only = rng.below(2) == 0;
        request
    }

    /// Naive reference: expand every bound rule and test it directly
    /// against section 2, with no shared helper from the implementation.
    fn reference_allow(policy: &Policy, request: &Request) -> bool {
        if request.identity == "admin" {
            return true;
        }
        if request.identity.is_empty() {
            return false;
        }
        let mut bound: Vec<&Rule> = Vec::new();
        for binding in &policy.bindings {
            let subject_matches = match &binding.subject {
                Subject::Exact(name) => name == &request.identity,
                Subject::Pattern(_) => {
                    request.identity.starts_with("node-")
                        && request.identity[5..].chars().all(|c| c.is_ascii_digit())
                        && request.identity.len() > 5
                }
            };
            if subject_matches {
                for role in &policy.roles {
                    if binding.roles.contains(&role.name) {
                        bound.extend(&role.rules);
                    }
                }
            }
        }
        if let RequestTarget::WatchAll = request.target {
            return request.verb == Verb::Watch
                && !request.history
                && PolicyKind::ALL.iter().all(|kind| {
                    bound.iter().any(|r| {
                        r.verbs.contains(&Verb::Watch)
                            && r.kinds.contains(kind)
                            && r.scope == Scope::All
                    })
                });
        }
        bound.iter().any(|r| {
            if !r.verbs.contains(&request.verb) {
                return false;
            }
            match &request.target {
                RequestTarget::Kindless => {
                    matches!(request.verb, Verb::Plan | Verb::Audit | Verb::Metrics)
                        && r.kinds.is_empty()
                        && r.scope == Scope::All
                        && !r.history
                        && !request.history
                }
                RequestTarget::WatchAll => false,
                RequestTarget::Kind { kind, name } => {
                    if matches!(request.verb, Verb::Plan | Verb::Audit | Verb::Metrics)
                        || !r.kinds.contains(kind)
                    {
                        return false;
                    }
                    if matches!(request.verb, Verb::Logs | Verb::Bind | Verb::PodCsr)
                        && *kind != PolicyKind::Pod
                    {
                        return false;
                    }
                    if request.history
                        && (!matches!(request.verb, Verb::Get | Verb::List) || !r.history)
                    {
                        return false;
                    }
                    match &r.scope {
                        Scope::All => true,
                        Scope::Names(names) => {
                            !matches!(request.verb, Verb::List | Verb::Watch)
                                && name.as_ref().is_some_and(|n| names.contains(n))
                        }
                        Scope::SelfScope => {
                            if !matches!(
                                request.verb,
                                Verb::Get
                                    | Verb::Create
                                    | Verb::Update
                                    | Verb::Delete
                                    | Verb::Status
                                    | Verb::Logs
                                    | Verb::PodCsr
                            ) {
                                return false;
                            }
                            if *kind == PolicyKind::Node && request.verb == Verb::Update {
                                name.as_deref() == Some(request.identity.as_str())
                                    && request.node_spec_capacity_only
                            } else if *kind == PolicyKind::Pod
                                && matches!(request.verb, Verb::Status | Verb::Logs | Verb::PodCsr)
                            {
                                request.pod_node_name.as_deref() == Some(request.identity.as_str())
                            } else {
                                name.as_deref() == Some(request.identity.as_str())
                            }
                        }
                    }
                }
            }
        })
    }

    #[test]
    fn generated_policies_match_reference_and_stay_monotone() {
        let mut rng = Rng(0x853c_49e6_748f_ea9b);
        for _ in 0..2000 {
            let policy = random_policy(&mut rng);
            let request = random_request(&mut rng);
            let snapshot = ready(policy.clone());
            assert_eq!(
                allowed(&snapshot, &request),
                reference_allow(&policy, &request),
                "policy {policy:?} request {request:?}"
            );
            // Break-glass: admin is allowed whatever the stored policy.
            let mut admin_request = request.clone();
            admin_request.identity = "admin".into();
            assert!(allowed(&snapshot, &admin_request));
            // Monotonicity: adding a rule and a binding for the caller
            // never turns an allow into a deny.
            let mut grown = policy.clone();
            grown.roles.push(PolicyRole {
                name: "extra".into(),
                rules: vec![random_rule(&mut rng)],
            });
            grown.bindings.push(PolicyBinding {
                name: "extra".into(),
                subject: Subject::Exact(request.identity.clone()),
                roles: vec!["extra".into()],
            });
            if allowed(&snapshot, &request) {
                assert!(allowed(&ready(grown), &request), "monotonicity {request:?}");
            }
        }
    }

    #[test]
    fn denial_coalescer_collapses_a_burst_into_one_counted_record() {
        let mut c = DenialCoalescer::new();
        for i in 0..5 {
            let ready = c.observe(
                DenialRecord {
                    identity: "mallory".into(),
                    verb: Verb::Delete,
                    kind: Some(PolicyKind::Deployment),
                    name: Some("web".into()),
                    reason: "no matching rule".into(),
                    policy_revision: Some(9),
                    count: 1,
                },
                1_000 + i,
            );
            assert!(ready.is_empty(), "nothing emits inside the window");
        }
        // A different verb is a different burst.
        c.observe(
            DenialRecord {
                identity: "mallory".into(),
                verb: Verb::Get,
                kind: Some(PolicyKind::Pod),
                name: Some("web-0".into()),
                reason: "no matching rule".into(),
                policy_revision: Some(9),
                count: 1,
            },
            2_000,
        );
        assert!(c.flush(1_000 + DENIAL_WINDOW_MS - 1).is_empty());
        let ready = c.flush(1_000 + DENIAL_WINDOW_MS);
        assert_eq!(ready.len(), 1, "only the expired burst emits: {ready:?}");
        assert_eq!(ready[0].identity, "mallory");
        assert_eq!(ready[0].verb, Verb::Delete);
        assert_eq!(ready[0].kind, Some(PolicyKind::Deployment));
        assert_eq!(ready[0].name.as_deref(), Some("web"));
        assert_eq!(ready[0].reason, "no matching rule");
        assert_eq!(ready[0].policy_revision, Some(9));
        assert_eq!(ready[0].count, 5);
        let ready = c.flush(2_000 + DENIAL_WINDOW_MS);
        assert_eq!(ready.len(), 1);
        assert_eq!(ready[0].count, 1);
        assert_eq!(c.dropped(), 0);
    }

    #[test]
    fn denial_coalescer_caps_emission_per_window_and_counts_drops() {
        let mut c = DenialCoalescer::new();
        for i in 0..(DENIAL_CAP_PER_WINDOW + 3) {
            c.observe(
                DenialRecord {
                    identity: format!("id-{i}"),
                    verb: Verb::Get,
                    kind: Some(PolicyKind::Pod),
                    name: None,
                    reason: "no matching rule".into(),
                    policy_revision: Some(1),
                    count: 1,
                },
                0,
            );
        }
        let ready = c.flush(DENIAL_WINDOW_MS);
        assert_eq!(ready.len(), DENIAL_CAP_PER_WINDOW);
        assert_eq!(c.dropped(), 3);
        // The next window emits again.
        c.observe(
            DenialRecord {
                identity: "mallory".into(),
                verb: Verb::Get,
                kind: Some(PolicyKind::Pod),
                name: None,
                reason: "no matching rule".into(),
                policy_revision: Some(1),
                count: 1,
            },
            DENIAL_WINDOW_MS,
        );
        assert_eq!(c.flush(2 * DENIAL_WINDOW_MS).len(), 1);
    }
}
