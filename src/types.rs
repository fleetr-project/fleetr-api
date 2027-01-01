//! Resource types shared by every fleetr crate: Node, Pod, Deployment, Service,
//! Ingress, Lease, Volume, VolumeClaim, Role, Binding.
//!
//! The JSON produced by [`to_canonical_json`] is the canonical form: field
//! order is fixed by the struct definitions, maps are sorted (`BTreeMap`),
//! and every field is always emitted. Unknown fields are rejected on input,
//! because the server must not silently drop what a client sent.
//!
//! Validation never panics; it returns every problem found as a
//! [`ValidationError`] with a JSON-style path such as `spec.replicas`.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// The kind of a resource, used in `dependsOn` references.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Kind {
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

/// The condition a dependency must reach. Only `Ready` exists in Phase 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Condition {
    Ready,
}

/// "Start only after `kind/name` reaches `condition`."
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DependsOn {
    pub kind: Kind,
    pub name: String,
    pub condition: Condition,
}

/// Metadata common to all resources.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ObjectMeta {
    pub name: String,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    /// Store revision of the last write; 0 means "not stored yet".
    /// Writes compare it for optimistic concurrency.
    #[serde(default)]
    pub resource_version: u64,
    /// Store revision at which this incarnation of the object was created; 0 means
    /// "not stored yet". Server-owned and read-only: filled from the store on reads,
    /// ignored on writes, and stored as 0. A delete followed by a re-create under the
    /// same name yields a larger value, so it tells incarnations apart where
    /// `resource_version` (which moves on every write) cannot.
    #[serde(default)]
    pub create_revision: u64,
    /// Server-assigned identity of this incarnation of the object, unique per
    /// incarnation and never reused after a delete and re-create of the same
    /// name; empty means "not stored yet" (or a pre-uid serialized object).
    /// Server-owned and read-only, like `create_revision`: derived by the
    /// server from the kind, name and `create_revision` (see
    /// [`ObjectMeta::fill_uid`]), filled on reads, ignored on writes, and
    /// stored empty. Deriving it instead of minting a random value keeps the
    /// core sans-IO and makes every replica, restart and time-travel read
    /// agree on the same uid for the same incarnation.
    #[serde(default)]
    pub uid: String,
    #[serde(default)]
    pub depends_on: Vec<DependsOn>,
    /// The object that owns this one (for example the Deployment of a Pod). Immutable
    /// after create. Serialized as `null` when absent: no `skip_serializing_if`, so the
    /// KCL schema probe still sees the field as omittable (fleetr-api#24 review).
    #[serde(default)]
    pub owner: Option<OwnerRef>,
}

impl ObjectMeta {
    /// Fill `uid` from this object's `kind`, `name` and `create_revision`:
    /// `Kind/name@createRevision`, or empty when `create_revision` is 0 (not
    /// stored yet). The triple is unique per incarnation -- the kind and name
    /// separate objects created in one transaction, and the create revision
    /// separates incarnations of the same name -- and it never repeats,
    /// because store revisions only grow. Parsing the kind up to the first
    /// `/` and the revision after the last `@` recovers the triple, so no
    /// two triples collide even if a name contains those characters.
    pub(crate) fn fill_uid(&mut self, kind: Kind) {
        self.uid = if self.create_revision == 0 {
            String::new()
        } else {
            format!("{kind:?}/{}@{}", self.name, self.create_revision)
        };
    }
}

/// Reference to an owning object, used by controllers for garbage collection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OwnerRef {
    pub kind: Kind,
    pub name: String,
    /// The owner's `resource_version` when the child was created. This tells a
    /// child of a previous same-name incarnation from a current one (the
    /// owner's `uid` names the same incarnation; migrating to it is follow-up
    /// work in the controller).
    pub incarnation: u64,
}

/// Compute and memory amounts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Resources {
    pub cpu_millis: u64,
    pub memory_bytes: u64,
}

/// How to check a container's health.
///
/// Every variant carries the same optional per-probe timing fields
/// (`periodMs`, `timeoutMs`, `successThreshold`, `failureThreshold` in
/// JSON). An absent field (`None`) means the agent's global default
/// applies; a present field overrides it for this probe only. The
/// thresholds are counts of *consecutive* successes/failures. What a
/// threshold crossing means -- readiness gating traffic versus liveness
/// requesting a restart -- stays the agent's interpretation, based on
/// which slot (`readiness`/`liveness`) the probe sits in. Absent fields
/// are omitted when serializing, so manifests and stored objects without
/// them keep their exact previous JSON form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum Probe {
    Tcp {
        port: u16,
        /// Time between two runs of this probe, in milliseconds.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        period_ms: Option<u64>,
        /// A run that has not finished after this many milliseconds fails.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u64>,
        /// Consecutive successes before the probe counts as succeeding.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        success_threshold: Option<u32>,
        /// Consecutive failures before the probe counts as failing.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        failure_threshold: Option<u32>,
    },
    Http {
        path: String,
        port: u16,
        /// Time between two runs of this probe, in milliseconds.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        period_ms: Option<u64>,
        /// A run that has not finished after this many milliseconds fails.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u64>,
        /// Consecutive successes before the probe counts as succeeding.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        success_threshold: Option<u32>,
        /// Consecutive failures before the probe counts as failing.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        failure_threshold: Option<u32>,
    },
    Exec {
        command: Vec<String>,
        /// Time between two runs of this probe, in milliseconds.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        period_ms: Option<u64>,
        /// A run that has not finished after this many milliseconds fails.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u64>,
        /// Consecutive successes before the probe counts as succeeding.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        success_threshold: Option<u32>,
        /// Consecutive failures before the probe counts as failing.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        failure_threshold: Option<u32>,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Container {
    pub name: String,
    pub image: String,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub resources: Resources,
    #[serde(default)]
    pub readiness: Option<Probe>,
    #[serde(default)]
    pub liveness: Option<Probe>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NodeSpec {
    pub capacity: Resources,
    #[serde(default)]
    pub unschedulable: bool,
}

impl NodeSpec {
    /// Whether this submitted spec differs from the `stored` spec at most
    /// in `capacity` (an identical spec counts). This is the one spec
    /// change an Agent may make to its own Node through the spec route
    /// (fleetr-api#135); every other field must match the stored value.
    /// Normalizing `capacity` and comparing the whole spec keeps any
    /// future field guarded by default.
    pub fn differs_at_most_in_capacity(&self, stored: &NodeSpec) -> bool {
        let mut normalized = self.clone();
        normalized.capacity = stored.capacity;
        normalized == *stored
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NodeStatus {
    #[serde(default)]
    pub ready: bool,
    /// Where the Node's agent serves Pod log segments (`IP:port`), registered by the
    /// agent itself; `None` until it does. The API's Pod log route dials it through
    /// the host-installed fetcher. Serialized as `null` when absent, like
    /// `ObjectMeta::owner`, so the KCL schema probe sees the field as omittable.
    #[serde(default)]
    pub log_address: Option<String>,
    /// The server-allocated slice of the cluster Pod CIDR this Node's Pods draw
    /// their IPs from (docs/networking.md in fleetr, decided by fleetr#120), as an
    /// IPv4 CIDR such as `10.42.1.0/24`; `None` until the controller allocates
    /// one. Server-owned: only Admin/Node-role status writes may set it (see the
    /// field-ownership docs in `api`); the agent reads it and writes the rest of
    /// the status around it. Serialized as `null` when absent, like
    /// `log_address`, so the KCL schema probe sees the field as omittable.
    #[serde(default)]
    pub pod_cidr: Option<String>,
    /// The Node's host IPv4 address (docs/cross-node-networking.md in
    /// fleetr, decided by fleetr#132): the next hop peers route this
    /// Node's Pod slice to. Written by its own agent; `None` until it
    /// registers one. `Option<String>` serialized as `null` when absent,
    /// like `log_address`, so the KCL schema probe sees the field as
    /// omittable -- deliberately not `Option<Ipv4Addr>`.
    #[serde(default)]
    pub address: Option<String>,
    /// The agent's latest per-Service connection-activity report
    /// (docs/scale-to-zero.md section 2 in fleetr, fleetr#141): the
    /// idle signal the controller aggregates for scale-to-zero.
    /// Written by the Node's own agent on its tick; `None` until the
    /// first report (an agent that never reports fails awake, never
    /// idle). Serialized as `null` when absent, like `log_address`,
    /// so the KCL schema probe sees the field as omittable.
    #[serde(default)]
    pub service_activity: Option<ServiceActivityReport>,
    /// The agent's latest latched Node conditions (disk error, memory
    /// pressure) for evacuation risk scoring (fleetr-agent#25,
    /// fleetr-api#98). Written by the Node's own agent on its tick;
    /// `None` until the first report (a Node that never reports is
    /// unknown, never healthy). Serialized as `null` when absent, like
    /// `log_address`, so the KCL schema probe sees the field as
    /// omittable.
    #[serde(default)]
    pub conditions: Option<NodeConditionsReport>,
}

/// One agent's latched Node conditions, as published in its Node's
/// status (fleetr-agent#25). `reported_at_ms` is this report's
/// heartbeat: freshness is judged on it alone, and a stale report is
/// unknown, never healthy. Within a present report, a `None`
/// `*_since_ms` means that condition is not latched; a `Some` value is
/// when the underlying signal first turned bad (for disk: the error
/// time; for memory: the start of the sustained-pressure run that
/// latched). Times are wall-clock milliseconds on the agent's clock.
///
/// Hypothesis: the latch thresholds behind this report are unverified
/// guesses (fleetr-agent#25). Verification is the fleetr-sim
/// fault-injection sweep measuring the false-evacuation rate.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NodeConditionsReport {
    #[serde(default)]
    pub reported_at_ms: u64,
    #[serde(default)]
    pub disk_error_since_ms: Option<u64>,
    #[serde(default)]
    pub memory_pressure_since_ms: Option<u64>,
}

/// One agent's per-Service connection activity, as published in its
/// Node's status (docs/scale-to-zero.md section 2 in fleetr). The
/// three times are distinct facts and conflating them is a bug:
/// `reported_at_ms` is this report's heartbeat (freshness is judged
/// on it alone), each Service's `last_connection_ms` is its last
/// accepted connection (`0` = reporting, never connected), and
/// `observed_since_ms` is when this agent started reporting that
/// Service. A Service absent from `services` means "not reporting",
/// which is different from `last_connection_ms: 0`. Times are
/// wall-clock milliseconds on the agent's clock.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServiceActivityReport {
    #[serde(default)]
    pub reported_at_ms: u64,
    #[serde(default)]
    pub services: BTreeMap<String, ServiceActivity>,
}

/// Activity for one Service in a [`ServiceActivityReport`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServiceActivity {
    /// Last accepted connection, or `0` for "reporting this Service
    /// and never saw a connection to it". While a connection is
    /// open the agent keeps advancing this, so a long-lived
    /// connection is activity however quiet.
    #[serde(default)]
    pub last_connection_ms: u64,
    /// When this agent started reporting this Service (agent start,
    /// or the Service first appearing). Resets on agent restart, so
    /// absence of connections is only proven from here.
    #[serde(default)]
    pub observed_since_ms: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Node {
    pub metadata: ObjectMeta,
    pub spec: NodeSpec,
    #[serde(default)]
    pub status: NodeStatus,
}

/// What the agent does when a container exits (`spec.restartPolicy`,
/// fleetr-agent#43). `Always` is the default, so manifests and stored
/// objects without the field keep the historical behaviour.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum RestartPolicy {
    /// Restart after every exit, whatever the code.
    #[default]
    Always,
    /// Restart only after a non-zero exit; exit 0 completes the Pod.
    OnFailure,
    /// Never restart; the first exit decides the Pod phase.
    Never,
}

impl RestartPolicy {
    /// Whether an exit with `code` is restarted under this policy. A
    /// non-restarted exit is terminal for that container: exit 0
    /// completes it, a non-zero exit fails it.
    pub fn restarts_on_exit(self, code: i32) -> bool {
        match self {
            RestartPolicy::Always => true,
            RestartPolicy::OnFailure => code != 0,
            RestartPolicy::Never => false,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PodSpec {
    pub containers: Vec<Container>,
    /// Set by the scheduler's bind; `None` means unscheduled.
    #[serde(default)]
    pub node_name: Option<String>,
    /// A Pod fits a Node only if every pair is present in the Node's labels.
    /// The filter itself lives in fleetr-sched.
    #[serde(default)]
    pub node_selector: BTreeMap<String, String>,
    /// Names of VolumeClaims in the same namespace that this Pod mounts (no duplicates).
    #[serde(default)]
    pub volume_claims: Vec<String>,
    /// Share the host network namespace instead of a per-Pod netns
    /// (docs/networking.md in fleetr, decided by fleetr#120): no Pod IP,
    /// no resolver injection, probes dial 127.0.0.1, and the Pod can bind
    /// host ports — the documented risk this opt-in accepts. Default
    /// `false`; the agent honours it once fleetr-runtime#29 flips Pods to
    /// their own netns.
    #[serde(default)]
    pub host_network: bool,
    /// Restart policy for the Pod's containers; absent means `Always`
    /// (see [`RestartPolicy`]). Serialized even when `Always`, like the
    /// other defaulted fields, so the generated KCL schema keeps it
    /// omittable.
    #[serde(default)]
    pub restart_policy: RestartPolicy,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum PodPhase {
    #[default]
    Pending,
    Running,
    Succeeded,
    Failed,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PodStatus {
    #[serde(default)]
    pub phase: PodPhase,
    #[serde(default)]
    pub ready: bool,
    /// Per-container runtime status, one entry per container name. Always serialized
    /// (no `skip_serializing_if`) so the generated KCL schema keeps the field optional
    /// (see fleetr-project/fleetr-api#24).
    #[serde(default)]
    pub container_statuses: Vec<ContainerStatus>,
    /// The Pod's IPv4 address, allocated by the Node's agent from the Node's
    /// `status.podCidr` slice and written back here (docs/networking.md in
    /// fleetr, decided by fleetr#120); `None` until the agent assigns one, and
    /// for `hostNetwork` Pods, which have no Pod IP. Serialized as `null` when
    /// absent, like `NodeStatus::log_address`, so the KCL schema probe sees the
    /// field as omittable.
    #[serde(default)]
    pub pod_ip: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ContainerStatus {
    /// Matches a `spec.containers[].name`.
    pub name: String,
    /// How many times the agent restarted this container.
    #[serde(default)]
    pub restart_count: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Pod {
    pub metadata: ObjectMeta,
    pub spec: PodSpec,
    #[serde(default)]
    pub status: PodStatus,
}

/// Labels and spec stamped onto every Pod a Deployment creates.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PodTemplate {
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    pub spec: PodSpec,
}

/// Opt-in scale-to-zero block on a Deployment (docs/scale-to-zero.md in
/// fleetr, decided by fleetr#140): after `idle_after_seconds` with no
/// Service traffic the Deployment runs zero Pods, and the next connection
/// wakes it to `wake_replicas` (then `spec.replicas`, the awake target,
/// which is never rewritten to express sleep). Absent means disabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScaleToZero {
    /// Idle window before scaling to zero; required when the block is
    /// present, bounds `5..=86400` (checked in `validate()`). Signed so
    /// that a negative input is a validation error, not a parse error.
    pub idle_after_seconds: i64,
    /// Pods to create on wake-up; defaults to 1, bounds
    /// `1 <= wake_replicas <= spec.replicas` (checked in `validate()`).
    #[serde(default = "default_wake_replicas")]
    pub wake_replicas: i64,
}

fn default_wake_replicas() -> i64 {
    1
}

/// Rollout-analysis rule declared on a Deployment (`spec.rollout.analysis`,
/// fleetr-api#108): the controller evaluates the named indicator over
/// `window_ms` and only verdicts once at least `min_samples` samples are in.
/// Mirrors `fleetr-metrics`' `AnalysisRule` plus the indicator name, without
/// depending on that crate; converting to the metrics rule is the
/// controller's job. Signed integers so a negative input is a validation
/// error, not a parse error.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AnalysisSpec {
    /// Indicator to evaluate (e.g. an error ratio or a latency quantile);
    /// must be non-empty (checked in `validate()`).
    pub indicator: String,
    /// Breach when the measured value is strictly above this; must be
    /// finite (checked in `validate()`), since a NaN threshold would
    /// declare every rollout healthy.
    pub threshold: f64,
    /// Evaluation window in milliseconds; must be positive (checked in
    /// `validate()`).
    pub window_ms: i64,
    /// Minimum samples before any verdict other than insufficient-data;
    /// must be at least 1 (checked in `validate()`), so a rule can never
    /// verdict on no data.
    pub min_samples: i64,
}

/// Rollout block on a Deployment (`spec.rollout`). Only `analysis` exists
/// today; absent means no rollout analysis.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RolloutSpec {
    #[serde(default)]
    pub analysis: Option<AnalysisSpec>,
}

// No `Eq`: `rollout.analysis.threshold` is an `f64`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeploymentSpec {
    /// Signed so that a negative input is a validation error, not a parse error.
    pub replicas: i64,
    /// Pods whose labels contain all of these belong to the Deployment.
    pub selector: BTreeMap<String, String>,
    pub template: PodTemplate,
    /// Scale-to-zero opt-in; `None` (the default, and what objects stored
    /// before fleetr-api#81 parse as) means disabled. Serialized as `null`
    /// when absent, like `PodStatus::pod_ip`, so the KCL schema probe sees
    /// the field as omittable.
    #[serde(default)]
    pub scale_to_zero: Option<ScaleToZero>,
    /// Rollout-analysis opt-in; `None` (the default, and what objects
    /// stored before fleetr-api#108 parse as) means no analysis.
    /// Serialized as `null` when absent, like `scale_to_zero`, so the KCL
    /// schema probe sees the field as omittable.
    #[serde(default)]
    pub rollout: Option<RolloutSpec>,
}

/// Persisted rollout-analysis rollback state (`status.rollback`,
/// fleetr-api#149), written by the controller so a new leader resumes
/// rollback decisions instead of re-baselining on the current template
/// and losing the ability to roll back a rollout that started under
/// the old leader. A plain data mirror of the controller's tracked
/// rollout record plus `fleetr-ctrl`'s `RollbackState`, without
/// depending on that crate; converting between the two is the
/// integration repo's job. Every field defaults, so a partial block
/// parses, and the block itself is optional in [`DeploymentStatus`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeploymentRollbackStatus {
    /// `createRevision` of the Deployment incarnation this record
    /// belongs to; a same-name recreate starts over. `0` means
    /// unknown (not read from the store).
    #[serde(default)]
    pub create_revision: u64,
    /// Template as last observed by the controller. Kept so a leader
    /// that takes over after a template change can still tell which
    /// template the rollout replaced.
    #[serde(default)]
    pub template: PodTemplate,
    /// Rollout revision: the Deployment's `resourceVersion` when
    /// `template` was first observed. Stable for the whole rollout,
    /// because later status writes move only the listed
    /// `resourceVersion`, not this record.
    #[serde(default)]
    pub revision: u64,
    /// Revision `previous_template` was first observed at, when a
    /// previous template is recorded.
    #[serde(default)]
    pub previous_revision: Option<u64>,
    /// Template `template` replaced, recorded before the rollout
    /// started; the rollback target. `None` on first sight (nothing
    /// to roll back to).
    #[serde(default)]
    pub previous_template: Option<PodTemplate>,
    /// `template` is the one a rollback restored (or a manual revert
    /// to it): analysis stays off for it, so the rollback landing
    /// cannot itself accumulate breaches. The next template change
    /// clears it.
    #[serde(default)]
    pub rolled_back: bool,
    /// Rollout revision the analysis state below belongs to; `None`
    /// before the first analysis tick. When present it must equal
    /// `revision` (checked in `validate()`): a state recorded for a
    /// different rollout must never seed this one.
    #[serde(default)]
    pub state_revision: Option<u64>,
    /// Timestamps (ms) of the breaches accumulated for
    /// `state_revision` since the last healthy verdict, oldest
    /// first. Bounded by [`MAX_ROLLBACK_BREACH_TIMES`] and
    /// non-decreasing (checked in `validate()`).
    #[serde(default)]
    pub breach_times_ms: Vec<u64>,
    /// Latched once rollback is decided for `state_revision`; later
    /// verdicts for that revision keep the decision.
    #[serde(default)]
    pub decided: bool,
    /// Latched once the rollback action for `state_revision` has
    /// been emitted, so the sticky decision produces exactly one
    /// action per rollout revision.
    #[serde(default)]
    pub action_emitted: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeploymentStatus {
    #[serde(default)]
    pub replicas: u64,
    #[serde(default)]
    pub ready_replicas: u64,
    /// Scale-to-zero state (docs/scale-to-zero.md section 6 in fleetr),
    /// written by the controller: `scaled_to_zero` distinguishes asleep
    /// (`0/0`, true) from broken (`0/0`, false). All four default to
    /// `false`/`0` so objects stored before fleetr-ctrl#28 parse unchanged.
    #[serde(default)]
    pub scaled_to_zero: bool,
    /// When the Deployment fell asleep; activity newer than this wakes it.
    #[serde(default)]
    pub scaled_to_zero_since_ms: u64,
    /// When the Deployment last woke; `0` if it never slept.
    #[serde(default)]
    pub awake_since_ms: u64,
    /// First ready observation after the wake; anchors warm-up/cooldown.
    #[serde(default)]
    pub wake_ready_since_ms: u64,
    /// Persisted rollout-analysis rollback state (fleetr-api#149),
    /// written by the controller. `None` (the default, and what
    /// objects stored before this field parse as) means no rollout
    /// is being tracked. Serialized as `null` when absent, like
    /// `spec.rollout`, so the KCL schema probe sees the field as
    /// omittable. Status-owned like the rest of this struct: create
    /// resets it and a spec write carries the stored value, so a
    /// manifest cannot forge or erase a rollback decision.
    #[serde(default)]
    pub rollback: Option<DeploymentRollbackStatus>,
}

// No `Eq`: see `DeploymentSpec`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Deployment {
    pub metadata: ObjectMeta,
    pub spec: DeploymentSpec,
    #[serde(default)]
    pub status: DeploymentStatus,
}

/// Transport protocol of a [`ServicePort`]. Only TCP is implemented in this
/// phase (docs/networking.md in fleetr, decided by fleetr#120): `Udp` exists
/// so validation can reject it with a field path instead of a parse error,
/// rather than accepting a Service that silently does nothing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Protocol {
    #[default]
    Tcp,
    Udp,
}

/// One port a Service listens on, forwarded to `target_port` on its endpoints.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServicePort {
    pub name: String,
    /// The port on the cluster IP; 0 is invalid.
    #[serde(default)]
    pub port: u16,
    /// The port on each endpoint Pod; 0 (including omitted) is invalid, so a
    /// manifest must name it explicitly.
    #[serde(default)]
    pub target_port: u16,
    #[serde(default)]
    pub protocol: Protocol,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServiceSpec {
    /// Pods whose labels contain all of these are this Service's endpoints.
    pub selector: BTreeMap<String, String>,
    pub ports: Vec<ServicePort>,
}

/// One ready Pod behind a Service, as computed by the controller into
/// [`ServiceStatus::endpoints`]. `node` is where the Pod is bound (`None`
/// only for a status written before the Pod was bound); the proxy child
/// (fleetr#121) routes only to endpoints on its own Node.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Endpoint {
    pub pod: String,
    /// The Pod's IPv4 address (`PodStatus::pod_ip` when observed).
    pub ip: String,
    #[serde(default)]
    pub node: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServiceStatus {
    /// The server-allocated cluster IP from the Service CIDR
    /// (docs/networking.md in fleetr, decided by fleetr#120); `None` until
    /// the controller allocates one. Server-owned like
    /// `NodeStatus::pod_cidr`: only Admin/Node-role status writes may set
    /// it, and a client-supplied value is never honoured (create resets the
    /// status, spec writes carry the stored status). Serialized as `null`
    /// when absent, like `NodeStatus::log_address`, so the KCL schema probe
    /// sees the field as omittable. There are no headless Services in this
    /// phase: every Service gets a cluster IP.
    #[serde(default)]
    pub cluster_ip: Option<String>,
    /// Ready Pods matching the selector that have a Pod IP, by Pod name;
    /// recomputed by the controller on every pass. Always serialized (no
    /// `skip_serializing_if`) so the generated KCL schema keeps the field
    /// optional (see fleetr-project/fleetr-api#24).
    #[serde(default)]
    pub endpoints: Vec<Endpoint>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Service {
    pub metadata: ObjectMeta,
    pub spec: ServiceSpec,
    #[serde(default)]
    pub status: ServiceStatus,
}

impl Service {
    /// The endpoint set for this Service over `pods`: Pods that are ready,
    /// carry every selector label, and have a Pod IP to dial (a
    /// `hostNetwork` Pod has none and is not an endpoint in this phase),
    /// sorted by Pod name so the status is deterministic. Pure; the
    /// controller writes the result into `status.endpoints`.
    pub fn endpoints_for(&self, pods: &[Pod]) -> Vec<Endpoint> {
        let mut out: Vec<Endpoint> = pods
            .iter()
            .filter(|p| p.status.ready)
            .filter(|p| {
                self.spec
                    .selector
                    .iter()
                    .all(|(k, v)| p.metadata.labels.get(k) == Some(v))
            })
            .filter_map(|p| {
                p.status.pod_ip.as_ref().map(|ip| Endpoint {
                    pod: p.metadata.name.clone(),
                    ip: ip.clone(),
                    node: p.spec.node_name.clone(),
                })
            })
            .collect();
        out.sort_by(|a, b| a.pod.cmp(&b.pod));
        out
    }
}

/// One host/path-prefix route of an [`Ingress`] to a backend Service port
/// (docs/networking.md in fleetr, decided by fleetr#120). An empty `host`
/// matches any host; a non-empty host matches exactly (case-insensitively,
/// port ignored). `path` is a prefix matched on path-element boundaries:
/// `/api` matches `/api` and `/api/users`, not `/apix`; `/` matches all.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IngressRule {
    #[serde(default)]
    pub host: String,
    #[serde(default = "default_ingress_path")]
    pub path: String,
    /// Name of the backend Service.
    pub backend_service: String,
    /// Port on the backend Service's cluster IP (a `ServicePort::port`,
    /// not the target port); 0 (including omitted) is invalid.
    #[serde(default)]
    pub backend_port: u16,
}

fn default_ingress_path() -> String {
    "/".to_string()
}

impl Default for IngressRule {
    fn default() -> Self {
        IngressRule {
            host: String::new(),
            path: default_ingress_path(),
            backend_service: String::new(),
            backend_port: 0,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IngressSpec {
    pub rules: Vec<IngressRule>,
}

/// External HTTP routing to Services by host and path prefix. Spec-only:
/// the per-agent Ingress controller (fleetr#123) holds no status to report
/// in this phase, so there is no `status` field.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Ingress {
    pub metadata: ObjectMeta,
    pub spec: IngressSpec,
}

impl IngressRule {
    /// Whether this rule matches request `host` (already stripped of any
    /// port; compared case-insensitively) and `path` (no query string).
    /// Pure; the controller picks the best match across rules.
    pub fn matches(&self, host: &str, path: &str) -> bool {
        (self.host.is_empty() || self.host.eq_ignore_ascii_case(host))
            && path_prefix_matches(&self.path, path)
    }
}

/// Path-prefix match on element boundaries: `/` matches everything,
/// `/api` matches `/api` and `/api/...` but not `/apix`, and a rule path
/// with a trailing slash (`/api/`) matches only below it.
pub fn path_prefix_matches(prefix: &str, path: &str) -> bool {
    if prefix == "/" {
        return path.starts_with('/');
    }
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| prefix.ends_with('/') || rest.starts_with('/'))
}

/// Whether `s` is a valid Ingress rule host: dot-separated DNS labels,
/// total at most 253 chars, no wildcard in this phase.
pub fn is_hostname(s: &str) -> bool {
    // Like `is_dns_label` per label, but uppercase is allowed: hostnames
    // are case-insensitive and matching folds case.
    let label = |l: &str| {
        let b = l.as_bytes();
        (1..=63).contains(&b.len())
            && b[0].is_ascii_alphanumeric()
            && b[b.len() - 1].is_ascii_alphanumeric()
            && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
    };
    !s.is_empty() && s.len() <= 253 && s.split('.').all(label)
}

/// The lowest free cluster IP in `service_cidr` given the addresses already
/// allocated (`used`, read back from the stored Services, which is all the
/// allocator state there is: a restart re-lists and recomputes the same
/// set, so an allocated address is never reissued while its Service
/// exists, and deleting the Service releases it). The range's first and
/// last addresses are never allocated (docs/networking.md: `.0` and
/// `.255.255` of the default `10.96.0.0/16`). `None` when the CIDR is not a
/// valid IPv4 network of prefix at most /30, or the range is exhausted.
pub fn lowest_free_cluster_ip(
    service_cidr: &str,
    used: &BTreeSet<std::net::Ipv4Addr>,
) -> Option<std::net::Ipv4Addr> {
    let (network, prefix) = parse_ipv4_cidr(service_cidr)?;
    if prefix > 30 {
        return None;
    }
    let host_mask = u32::MAX >> prefix;
    let first = u32::from(network) + 1;
    let last = (u32::from(network) | host_mask) - 1;
    let mut candidate = first;
    while candidate <= last && used.contains(&std::net::Ipv4Addr::from(candidate)) {
        candidate += 1;
    }
    (candidate <= last).then(|| std::net::Ipv4Addr::from(candidate))
}

/// Whether two IPv4 CIDRs share any address; `None` when either does not
/// parse as a network address. The server refuses to start when the Pod
/// CIDR and the Service CIDR overlap (docs/networking.md).
pub fn cidrs_overlap(a: &str, b: &str) -> Option<bool> {
    let range = |s: &str| {
        let (network, prefix) = parse_ipv4_cidr(s)?;
        let start = u64::from(u32::from(network));
        let end = start + (1u64 << (32 - prefix)) - 1;
        Some((start, end))
    };
    let (a, b) = (range(a)?, range(b)?);
    Some(a.0 <= b.1 && b.0 <= a.1)
}

/// Liveness of the Node with the same name. The Node's agent renews it by writing a new
/// `renew_time_ms`; the writer chooses the value (wall-clock ms since the Unix epoch), and the
/// write's audit entry records who renewed it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
///
/// Expiry hint (for the controller that consumes this): agent clocks can be skewed, so judge
/// expiry on the observer's clock, i.e. when the Lease's `resourceVersion` last changed,
/// rather than by comparing `renew_time_ms` with the controller's own clock.
pub struct LeaseSpec {
    pub renew_time_ms: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Lease {
    pub metadata: ObjectMeta,
    pub spec: LeaseSpec,
}

/// How many Pods may use a volume at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AccessMode {
    ReadWriteOnce,
    ReadWriteMany,
}

fn default_volume_replicas() -> u64 {
    3
}

/// A replicated volume. Counts are `u64` so that out-of-range input is a validation error
/// with a field path, not a parse error.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VolumeSpec {
    pub size_bytes: u64,
    /// Number of replicas, 1..=5; defaults to 3.
    #[serde(default = "default_volume_replicas")]
    pub replicas: u64,
    pub access_mode: AccessMode,
    /// The replica chain: ordered node names. When set, its length must equal `replicas`.
    #[serde(default)]
    pub nodes: Option<Vec<String>>,
}

/// Sync state of one Volume replica, as the volume controller observes it
/// (fleetr-api#117). The three states are exactly what fleetr-volume can
/// report today: a chain replica that is faulted (found diverged from the
/// chain history, terminal until wiped) is `Diverged`; one still being
/// verified by its predecessor (`Replica::is_verifying`) is `CatchingUp`;
/// any other chain member is `InSync`. `CatchingUp` is the default, so a
/// status entry written before its state was known never claims sync.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReplicaSyncState {
    #[default]
    CatchingUp,
    InSync,
    Diverged,
}

/// One replica's entry in [`VolumeStatus`]: the Node holding the replica,
/// its sync state, the store generation (write sequence number) it had
/// applied when last observed -- the same generation fleetr-volume's scrub
/// `ReplicaReport` carries -- and how many of its extents failed CRC
/// verification in the last scrub. A replica can be `InSync` with corrupt
/// extents (bit rot after the write landed); the count keeps that visible
/// instead of folding it into the sync state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VolumeReplicaStatus {
    /// The Node holding this replica; matches a `spec.nodes` entry while
    /// the chain is stable.
    pub node: String,
    #[serde(default)]
    pub state: ReplicaSyncState,
    #[serde(default)]
    pub generation: u64,
    #[serde(default)]
    pub corrupt_extents: u64,
}

/// Observed state of a [`Volume`], written by the volume controller through
/// the status path (see the field-ownership docs in `api`): controller-owned
/// like a Deployment's status, not server-owned -- no field here is
/// allocated by the server, so there is nothing for a status write to forge
/// beyond what the status role itself may claim. Spec-route writes cannot
/// set it: create resets it and a spec update carries the stored status.
///
/// `ready` is the summary consumers gate on, like `NodeStatus::ready`: the
/// writer sets it only when the chain is complete and every replica is
/// `InSync` with no corrupt extents. No existing kind carries an
/// observed-revision field, so none is invented here; `replicas` is the
/// per-replica detail behind `ready`, empty until the controller first
/// reports (which is also what objects stored before fleetr-api#117 parse
/// as). Always serialized (no `skip_serializing_if`) so the generated KCL
/// schema keeps the field optional (see fleetr-project/fleetr-api#24).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VolumeStatus {
    #[serde(default)]
    pub ready: bool,
    #[serde(default)]
    pub replicas: Vec<VolumeReplicaStatus>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Volume {
    pub metadata: ObjectMeta,
    pub spec: VolumeSpec,
    #[serde(default)]
    pub status: VolumeStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VolumeClaimSpec {
    pub size_bytes: u64,
    pub access_mode: AccessMode,
    /// The Volume this claim is bound to; binding itself is not done by this crate.
    #[serde(default)]
    pub volume_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VolumeClaim {
    pub metadata: ObjectMeta,
    pub spec: VolumeClaimSpec,
}

/// RBAC policy (docs/rbac.md in fleetr, fleetr-api#80): a `Role` is a named
/// set of rules, stored like every other kind under `Role/<name>` so policy
/// is watchable, auditable, time-travelable, and replicated by the same log
/// as the objects it protects. The rule shape and its validation live in
/// [`crate::policy`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RoleSpec {
    #[serde(default)]
    pub rules: Vec<crate::policy::Rule>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Role {
    pub metadata: ObjectMeta,
    pub spec: RoleSpec,
}

/// One subject identity bound to one or more roles by name, stored under
/// `Binding/<name>`. A role name that does not resolve grants nothing.
/// Pattern subjects (`node-*`) exist only in the seeded system binding:
/// [`Binding::validate`] rejects them on every stored write, including
/// `admin`'s; only the seeding system write creates one (docs/rbac.md §1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BindingSpec {
    pub subject: crate::policy::Subject,
    #[serde(default)]
    pub roles: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Binding {
    pub metadata: ObjectMeta,
    pub spec: BindingSpec,
}

// Upper bounds on input magnitudes. They are generous on purpose: the goal is that one apply
// cannot ask for an unbounded amount of work or memory, not to model real capacity limits.
// Every cap is checked in `validate()`, which every write path calls.

/// Deployment replicas: far above any single-cluster need, small enough that the reconciler
/// creating that many Pods is a bounded burst rather than an OOM.
pub const MAX_REPLICAS: u64 = 10_000;
/// Scale-to-zero idle window bounds in seconds (docs/scale-to-zero.md
/// section 1): the low end lets the synthetic-traffic E2E run in seconds,
/// the high end is one day.
pub const MIN_IDLE_AFTER_SECONDS: u64 = 5;
pub const MAX_IDLE_AFTER_SECONDS: u64 = 86_400;
/// Containers per Pod: a Pod is a small co-scheduled group, not a fleet.
pub const MAX_CONTAINERS: usize = 64;
/// Entries in any label, selector, nodeSelector or env map.
pub const MAX_MAP_ENTRIES: usize = 64;
/// `dependsOn` references on one object: dependency graphs are walked on every reconcile.
pub const MAX_DEPENDS_ON: usize = 64;
/// VolumeClaims one Pod can mount.
pub const MAX_VOLUME_CLAIMS: usize = 64;
/// Arguments in a container command or an exec probe.
pub const MAX_COMMAND_ARGS: usize = 256;
/// Bytes in any free-form string (image, command argument, env or label value, probe path):
/// the same order as a long file path, and well under the API's request body limit.
pub const MAX_STRING_LEN: usize = 4096;
/// CPU in millicores: 1000 cores, above any single node.
pub const MAX_CPU_MILLIS: u64 = 1_000_000;
/// Memory, volume and claim sizes in bytes: 1 PiB, above any single node or volume here.
pub const MAX_BYTES: u64 = 1 << 50;
/// Ports on one Service.
pub const MAX_SERVICE_PORTS: usize = 64;
/// Endpoints in one Service status: far above any selector's Pod count here.
pub const MAX_ENDPOINTS: usize = 1024;
/// Rules on one Ingress.
pub const MAX_INGRESS_RULES: usize = 64;
/// Services in one Node activity report: one entry per Service the
/// agent proxies, so the bound is on cluster Service count.
pub const MAX_ACTIVITY_SERVICES: usize = 4096;
/// Replica entries in one Volume status. `spec.replicas` is at most 5, but
/// a chain replacement may briefly report the old and new members together;
/// the bound only stops an unbounded status write.
pub const MAX_VOLUME_STATUS_REPLICAS: usize = 16;
/// Per-probe period and timeout in milliseconds: at most one day, the same
/// horizon as [`MAX_IDLE_AFTER_SECONDS`]. A probe checked less often than
/// daily is not a health check, and the bound keeps agent scheduling
/// arithmetic far from overflow. Both must also be non-zero when present.
pub const MAX_PROBE_PERIOD_MS: u64 = 86_400_000;
/// See [`MAX_PROBE_PERIOD_MS`].
pub const MAX_PROBE_TIMEOUT_MS: u64 = 86_400_000;
/// Breach timestamps in one persisted rollback state
/// (`status.rollback.breachTimesMs`). Rollback needs only a handful
/// of sustained breaches (the controller default is 3), so the bound
/// only stops an unbounded status write.
pub const MAX_ROLLBACK_BREACH_TIMES: usize = 1024;
/// Per-probe success/failure threshold (consecutive results): far above
/// any sane hysteresis (agent defaults are 1 and 3), small enough that a
/// threshold can always be reached within a bounded number of periods.
/// Must also be at least 1 when present.
pub const MAX_PROBE_THRESHOLD: u64 = 1_000;

/// Why a field is invalid.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Reason {
    /// Not a DNS label: 1-63 chars of `[a-z0-9-]`, alphanumeric at both ends.
    InvalidName(String),
    Empty,
    Duplicate(String),
    Negative(i64),
    InvalidPort,
    /// A protocol this phase does not implement (`Udp` on a Service port).
    UnsupportedProtocol,
    /// HTTP probe paths must start with `/`.
    InvalidPath(String),
    /// Not a valid Ingress rule host (dot-separated DNS labels, no wildcard).
    InvalidHost(String),
    /// Not a valid address for the field: a socket address (`IP:port`), an IPv4
    /// CIDR, or an IPv4 address.
    InvalidAddress(String),
    /// Selector label missing from (or different in) the Pod template.
    SelectorMismatch(String),
    SelfDependency,
    /// A field that cannot change after create was changed by an update.
    Immutable,
    /// `dependsOn` cannot reference a Lease, Role, or Binding (none has readiness),
    /// and a Lease cannot carry `dependsOn`.
    UnsupportedDependency,
    UnknownReference {
        kind: Kind,
        name: String,
    },
    /// A dependency cycle, as `Kind/name` steps; the first step is repeated at the end.
    Cycle(Vec<String>),
    /// A number outside its allowed inclusive range.
    OutOfRange {
        min: u64,
        max: u64,
        actual: u64,
    },
    /// An RBAC policy rule/binding shape the design rejects (see
    /// `crate::policy`); the string says which shape and why.
    InvalidPolicy(String),
    /// A float that must be finite was NaN or infinite.
    NotFinite,
    /// A list whose length must match another field.
    LengthMismatch {
        expected: u64,
        actual: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationError {
    /// JSON-style location, e.g. `spec.template.spec.containers[0].name`.
    pub path: String,
    pub reason: Reason,
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {:?}", self.path, self.reason)
    }
}

impl std::error::Error for ValidationError {}

/// Serialize to the canonical JSON form.
pub fn to_canonical_json<T: Serialize>(value: &T) -> String {
    // Only plain structs, string-keyed maps and scalars: serialization cannot fail.
    serde_json::to_string(value).expect("resource types always serialize")
}

/// Parse the canonical JSON form (unknown fields are rejected).
pub fn from_json<T: for<'de> Deserialize<'de>>(json: &str) -> Result<T, serde_json::Error> {
    serde_json::from_str(json)
}

struct Errors(Vec<ValidationError>);

impl Errors {
    fn push(&mut self, path: impl Into<String>, reason: Reason) {
        self.0.push(ValidationError {
            path: path.into(),
            reason,
        });
    }

    /// A collection may hold at most `max` entries.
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

    /// A free-form string may hold at most [`MAX_STRING_LEN`] bytes.
    fn cap_str(&mut self, path: impl Into<String>, s: &str) {
        self.cap_len(path, s.len(), MAX_STRING_LEN);
    }

    /// A number may be at most `max`.
    fn cap_num(&mut self, path: impl Into<String>, actual: u64, max: u64) {
        if actual > max {
            self.push(
                path,
                Reason::OutOfRange {
                    min: 0,
                    max,
                    actual,
                },
            );
        }
    }

    fn resources(&mut self, path: &str, r: &Resources) {
        self.cap_num(format!("{path}.cpuMillis"), r.cpu_millis, MAX_CPU_MILLIS);
        self.cap_num(format!("{path}.memoryBytes"), r.memory_bytes, MAX_BYTES);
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

/// Parse an IPv4 CIDR such as `10.42.1.0/24` into its network address and prefix
/// length. The host bits must be zero (the address is the network address, not a
/// host inside it) and the prefix must be in `0..=32`; a narrower allowed range
/// is the caller's to enforce. `None` for anything else: a missing or repeated
/// `/`, a non-IPv4 address, or a prefix that is not a plain decimal number.
pub fn parse_ipv4_cidr(s: &str) -> Option<(std::net::Ipv4Addr, u8)> {
    let (addr, prefix) = s.split_once('/')?;
    let addr: std::net::Ipv4Addr = addr.parse().ok()?;
    if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let prefix: u8 = prefix.parse().ok()?;
    if prefix > 32 {
        return None;
    }
    let host_mask = if prefix == 32 { 0 } else { u32::MAX >> prefix };
    if u32::from(addr) & host_mask != 0 {
        return None;
    }
    Some((addr, prefix))
}

/// 1-63 chars of `[a-z0-9-]`, starting and ending with an alphanumeric.
pub fn is_dns_label(s: &str) -> bool {
    let ok_char = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    let b = s.as_bytes();
    (1..=63).contains(&b.len())
        && ok_char(b[0])
        && ok_char(b[b.len() - 1])
        && b.iter().all(|&c| ok_char(c) || c == b'-')
}

fn validate_meta(e: &mut Errors, kind: Kind, m: &ObjectMeta) {
    e.name("metadata.name", &m.name);
    validate_labels(e, "metadata.labels", &m.labels);
    e.cap_len("metadata.dependsOn", m.depends_on.len(), MAX_DEPENDS_ON);
    if let Some(o) = &m.owner {
        e.name("metadata.owner.name", &o.name);
    }
    for (i, d) in m.depends_on.iter().enumerate() {
        let path = format!("metadata.dependsOn[{i}]");
        e.name(format!("{path}.name"), &d.name);
        if d.kind == kind && d.name == m.name {
            e.push(path.clone(), Reason::SelfDependency);
        }
        if matches!(d.kind, Kind::Lease | Kind::Role | Kind::Binding) {
            e.push(path, Reason::UnsupportedDependency);
        }
    }
}

fn validate_labels(e: &mut Errors, path: &str, labels: &BTreeMap<String, String>) {
    e.cap_len(path, labels.len(), MAX_MAP_ENTRIES);
    for (k, v) in labels {
        e.name(format!("{path}[{k}]"), k);
        e.cap_str(format!("{path}[{k}]"), v);
    }
}

fn validate_args(e: &mut Errors, path: &str, args: &[String]) {
    e.cap_len(path, args.len(), MAX_COMMAND_ARGS);
    for (i, a) in args.iter().enumerate() {
        e.cap_str(format!("{path}[{i}]"), a);
    }
}

/// A present per-probe timing/threshold field must lie in `1..=max`; the
/// error path names the field (e.g. `...readiness.periodMs`).
fn validate_probe_field(e: &mut Errors, path: &str, field: &str, value: Option<u64>, max: u64) {
    if let Some(actual) = value {
        if actual == 0 || actual > max {
            e.push(
                format!("{path}.{field}"),
                Reason::OutOfRange {
                    min: 1,
                    max,
                    actual,
                },
            );
        }
    }
}

fn validate_probe_timing(
    e: &mut Errors,
    path: &str,
    period_ms: Option<u64>,
    timeout_ms: Option<u64>,
    success_threshold: Option<u32>,
    failure_threshold: Option<u32>,
) {
    validate_probe_field(e, path, "periodMs", period_ms, MAX_PROBE_PERIOD_MS);
    validate_probe_field(e, path, "timeoutMs", timeout_ms, MAX_PROBE_TIMEOUT_MS);
    validate_probe_field(
        e,
        path,
        "successThreshold",
        success_threshold.map(u64::from),
        MAX_PROBE_THRESHOLD,
    );
    validate_probe_field(
        e,
        path,
        "failureThreshold",
        failure_threshold.map(u64::from),
        MAX_PROBE_THRESHOLD,
    );
}

fn validate_probe(e: &mut Errors, path: String, p: &Probe) {
    match p {
        Probe::Tcp {
            port,
            period_ms,
            timeout_ms,
            success_threshold,
            failure_threshold,
        } => {
            if *port == 0 {
                e.push(path.clone(), Reason::InvalidPort);
            }
            validate_probe_timing(
                e,
                &path,
                *period_ms,
                *timeout_ms,
                *success_threshold,
                *failure_threshold,
            );
        }
        Probe::Http {
            port,
            path: p,
            period_ms,
            timeout_ms,
            success_threshold,
            failure_threshold,
        } => {
            if *port == 0 {
                e.push(path.clone(), Reason::InvalidPort);
            }
            if !p.starts_with('/') {
                e.push(path.clone(), Reason::InvalidPath(p.clone()));
            }
            e.cap_str(path.clone(), p);
            validate_probe_timing(
                e,
                &path,
                *period_ms,
                *timeout_ms,
                *success_threshold,
                *failure_threshold,
            );
        }
        Probe::Exec {
            command,
            period_ms,
            timeout_ms,
            success_threshold,
            failure_threshold,
        } => {
            if command.is_empty() {
                e.push(path.clone(), Reason::Empty);
            }
            validate_args(e, &path, command);
            validate_probe_timing(
                e,
                &path,
                *period_ms,
                *timeout_ms,
                *success_threshold,
                *failure_threshold,
            );
        }
    }
}

fn validate_pod_spec(e: &mut Errors, path: &str, s: &PodSpec) {
    if s.containers.is_empty() {
        e.push(format!("{path}.containers"), Reason::Empty);
    }
    e.cap_len(
        format!("{path}.containers"),
        s.containers.len(),
        MAX_CONTAINERS,
    );
    let mut seen = BTreeSet::new();
    for (i, c) in s.containers.iter().enumerate() {
        let cp = format!("{path}.containers[{i}]");
        e.name(format!("{cp}.name"), &c.name);
        if !seen.insert(&c.name) {
            e.push(format!("{cp}.name"), Reason::Duplicate(c.name.clone()));
        }
        if c.image.is_empty() {
            e.push(format!("{cp}.image"), Reason::Empty);
        }
        e.cap_str(format!("{cp}.image"), &c.image);
        validate_args(e, &format!("{cp}.command"), &c.command);
        e.cap_len(format!("{cp}.env"), c.env.len(), MAX_MAP_ENTRIES);
        for (k, v) in &c.env {
            e.cap_str(format!("{cp}.env[{k}]"), k);
            e.cap_str(format!("{cp}.env[{k}]"), v);
        }
        e.resources(&format!("{cp}.resources"), &c.resources);
        if let Some(p) = &c.readiness {
            validate_probe(e, format!("{cp}.readiness"), p);
        }
        if let Some(p) = &c.liveness {
            validate_probe(e, format!("{cp}.liveness"), p);
        }
    }
    if let Some(n) = &s.node_name {
        e.name(format!("{path}.nodeName"), n);
    }
    validate_labels(e, &format!("{path}.nodeSelector"), &s.node_selector);
    e.cap_len(
        format!("{path}.volumeClaims"),
        s.volume_claims.len(),
        MAX_VOLUME_CLAIMS,
    );
    let mut claims = BTreeSet::new();
    for (i, c) in s.volume_claims.iter().enumerate() {
        e.name(format!("{path}.volumeClaims[{i}]"), c);
        if !claims.insert(c) {
            e.push(
                format!("{path}.volumeClaims[{i}]"),
                Reason::Duplicate(c.clone()),
            );
        }
    }
}

impl Node {
    /// Check this object on its own (cross-object references: [`validate_dependencies`]).
    pub fn validate(&self) -> Result<(), Vec<ValidationError>> {
        let mut e = Errors(Vec::new());
        validate_meta(&mut e, Kind::Node, &self.metadata);
        e.resources("spec.capacity", &self.spec.capacity);
        if let Some(addr) = &self.status.log_address {
            if addr.parse::<std::net::SocketAddr>().is_err() {
                e.push("status.logAddress", Reason::InvalidAddress(addr.clone()));
            }
        }
        if let Some(addr) = &self.status.address {
            if addr.parse::<std::net::Ipv4Addr>().is_err() {
                e.push("status.address", Reason::InvalidAddress(addr.clone()));
            }
        }
        if let Some(report) = &self.status.service_activity {
            e.cap_len(
                "status.serviceActivity.services",
                report.services.len(),
                MAX_ACTIVITY_SERVICES,
            );
            for name in report.services.keys() {
                e.name(format!("status.serviceActivity.services.{name}"), name);
            }
        }
        if let Some(cidr) = &self.status.pod_cidr {
            // A slice must hold at least a gateway and one Pod address besides
            // the network and broadcast addresses, so /31 and /32 are refused.
            match parse_ipv4_cidr(cidr) {
                Some((_, prefix)) if prefix <= 30 => {}
                _ => e.push("status.podCidr", Reason::InvalidAddress(cidr.clone())),
            }
        }
        e.finish()
    }
}

impl Lease {
    /// Check this object on its own (cross-object references: [`validate_dependencies`]).
    pub fn validate(&self) -> Result<(), Vec<ValidationError>> {
        let mut e = Errors(Vec::new());
        validate_meta(&mut e, Kind::Lease, &self.metadata);
        // Leases have no readiness to wait for and nothing to wait on; Lease targets were
        // already reported by `validate_meta`.
        for (i, d) in self.metadata.depends_on.iter().enumerate() {
            if d.kind != Kind::Lease {
                e.push(
                    format!("metadata.dependsOn[{i}]"),
                    Reason::UnsupportedDependency,
                );
            }
        }
        e.finish()
    }
}

impl Volume {
    /// Check this object on its own (cross-object references: [`validate_dependencies`]).
    pub fn validate(&self) -> Result<(), Vec<ValidationError>> {
        let mut e = Errors(Vec::new());
        validate_meta(&mut e, Kind::Volume, &self.metadata);
        let s = &self.spec;
        if s.size_bytes == 0 {
            e.push("spec.sizeBytes", Reason::Empty);
        }
        e.cap_num("spec.sizeBytes", s.size_bytes, MAX_BYTES);
        if !(1..=5).contains(&s.replicas) {
            e.push(
                "spec.replicas",
                Reason::OutOfRange {
                    min: 1,
                    max: 5,
                    actual: s.replicas,
                },
            );
        }
        if let Some(nodes) = &s.nodes {
            if nodes.len() as u64 != s.replicas {
                e.push(
                    "spec.nodes",
                    Reason::LengthMismatch {
                        expected: s.replicas,
                        actual: nodes.len() as u64,
                    },
                );
            }
            let mut seen = BTreeSet::new();
            for (i, n) in nodes.iter().enumerate() {
                e.name(format!("spec.nodes[{i}]"), n);
                if !seen.insert(n) {
                    e.push(format!("spec.nodes[{i}]"), Reason::Duplicate(n.clone()));
                }
            }
        }
        // The status is validated on its own, not against `spec.nodes`: a
        // chain change must not fail because the stored status still names
        // the old members (the controller rewrites it on its next pass).
        e.cap_len(
            "status.replicas",
            self.status.replicas.len(),
            MAX_VOLUME_STATUS_REPLICAS,
        );
        let mut seen = BTreeSet::new();
        for (i, r) in self.status.replicas.iter().enumerate() {
            e.name(format!("status.replicas[{i}].node"), &r.node);
            if !seen.insert(&r.node) {
                e.push(
                    format!("status.replicas[{i}].node"),
                    Reason::Duplicate(r.node.clone()),
                );
            }
        }
        e.finish()
    }
}

impl VolumeClaim {
    /// Check this object on its own (cross-object references: [`validate_dependencies`]).
    pub fn validate(&self) -> Result<(), Vec<ValidationError>> {
        let mut e = Errors(Vec::new());
        validate_meta(&mut e, Kind::VolumeClaim, &self.metadata);
        if self.spec.size_bytes == 0 {
            e.push("spec.sizeBytes", Reason::Empty);
        }
        e.cap_num("spec.sizeBytes", self.spec.size_bytes, MAX_BYTES);
        if let Some(n) = &self.spec.volume_name {
            e.name("spec.volumeName", n);
        }
        e.finish()
    }
}

impl Role {
    /// Check this object on its own: metadata plus the rule validation of
    /// [`crate::policy::PolicyRole`], with paths under `spec`.
    pub fn validate(&self) -> Result<(), Vec<ValidationError>> {
        let mut e = Errors(Vec::new());
        validate_meta(&mut e, Kind::Role, &self.metadata);
        let payload = crate::policy::PolicyRole {
            name: self.metadata.name.clone(),
            rules: self.spec.rules.clone(),
        };
        if let Err(errs) = payload.validate() {
            for err in errs {
                // `role.name` duplicates the metadata check above.
                if let Some(rest) = err.path.strip_prefix("role.rules") {
                    e.push(format!("spec.rules{rest}"), err.reason);
                }
            }
        }
        e.finish()
    }
}

impl Binding {
    /// Check this object on its own: metadata plus the stored-write
    /// validation of [`crate::policy::PolicyBinding`] (pattern subjects
    /// rejected; only seeding creates them), with paths under `spec`.
    pub fn validate(&self) -> Result<(), Vec<ValidationError>> {
        let mut e = Errors(Vec::new());
        validate_meta(&mut e, Kind::Binding, &self.metadata);
        let payload = crate::policy::PolicyBinding {
            name: self.metadata.name.clone(),
            subject: self.spec.subject.clone(),
            roles: self.spec.roles.clone(),
        };
        if let Err(errs) = payload.validate_stored_write() {
            for err in errs {
                // `binding.name` duplicates the metadata check above.
                if let Some(rest) = err.path.strip_prefix("binding.") {
                    if rest != "name" {
                        e.push(format!("spec.{rest}"), err.reason);
                    }
                }
            }
        }
        e.finish()
    }
}

impl Pod {
    /// Check this object on its own (cross-object references: [`validate_dependencies`]).
    pub fn validate(&self) -> Result<(), Vec<ValidationError>> {
        let mut e = Errors(Vec::new());
        validate_meta(&mut e, Kind::Pod, &self.metadata);
        validate_pod_spec(&mut e, "spec", &self.spec);
        e.cap_len(
            "status.containerStatuses",
            self.status.container_statuses.len(),
            MAX_CONTAINERS,
        );
        let mut seen = BTreeSet::new();
        for (i, c) in self.status.container_statuses.iter().enumerate() {
            let p = format!("status.containerStatuses[{i}].name");
            e.name(p.clone(), &c.name);
            if !seen.insert(&c.name) {
                e.push(p, Reason::Duplicate(c.name.clone()));
            }
        }
        if let Some(ip) = &self.status.pod_ip {
            if ip.parse::<std::net::Ipv4Addr>().is_err() {
                e.push("status.podIp", Reason::InvalidAddress(ip.clone()));
            }
        }
        e.finish()
    }
}

impl Deployment {
    /// Check this object on its own (cross-object references: [`validate_dependencies`]).
    pub fn validate(&self) -> Result<(), Vec<ValidationError>> {
        let mut e = Errors(Vec::new());
        validate_meta(&mut e, Kind::Deployment, &self.metadata);
        let s = &self.spec;
        if s.replicas < 0 {
            e.push("spec.replicas", Reason::Negative(s.replicas));
        } else {
            e.cap_num("spec.replicas", s.replicas as u64, MAX_REPLICAS);
        }
        if let Some(stz) = &s.scale_to_zero {
            // Bounds from docs/scale-to-zero.md section 1.
            if stz.idle_after_seconds < 0 {
                e.push(
                    "spec.scaleToZero.idleAfterSeconds",
                    Reason::Negative(stz.idle_after_seconds),
                );
            } else if !(MIN_IDLE_AFTER_SECONDS..=MAX_IDLE_AFTER_SECONDS)
                .contains(&(stz.idle_after_seconds as u64))
            {
                e.push(
                    "spec.scaleToZero.idleAfterSeconds",
                    Reason::OutOfRange {
                        min: MIN_IDLE_AFTER_SECONDS,
                        max: MAX_IDLE_AFTER_SECONDS,
                        actual: stz.idle_after_seconds as u64,
                    },
                );
            }
            if s.replicas == 0 {
                // No awake target to wake to. A plain `replicas: 0`
                // without the block keeps its meaning (target zero).
                e.push(
                    "spec.scaleToZero",
                    Reason::OutOfRange {
                        min: 1,
                        max: MAX_REPLICAS,
                        actual: 0,
                    },
                );
            }
            if stz.wake_replicas < 0 {
                e.push(
                    "spec.scaleToZero.wakeReplicas",
                    Reason::Negative(stz.wake_replicas),
                );
            } else if stz.wake_replicas == 0 || (s.replicas >= 1 && stz.wake_replicas > s.replicas)
            {
                e.push(
                    "spec.scaleToZero.wakeReplicas",
                    Reason::OutOfRange {
                        min: 1,
                        max: s.replicas.max(1) as u64,
                        actual: stz.wake_replicas as u64,
                    },
                );
            }
        }
        if let Some(analysis) = s.rollout.as_ref().and_then(|r| r.analysis.as_ref()) {
            if analysis.indicator.is_empty() {
                e.push("spec.rollout.analysis.indicator", Reason::Empty);
            }
            e.cap_str("spec.rollout.analysis.indicator", &analysis.indicator);
            if !analysis.threshold.is_finite() {
                e.push("spec.rollout.analysis.threshold", Reason::NotFinite);
            }
            if analysis.window_ms < 0 {
                e.push(
                    "spec.rollout.analysis.windowMs",
                    Reason::Negative(analysis.window_ms),
                );
            } else if analysis.window_ms == 0 {
                e.push(
                    "spec.rollout.analysis.windowMs",
                    Reason::OutOfRange {
                        min: 1,
                        max: u64::MAX,
                        actual: 0,
                    },
                );
            }
            if analysis.min_samples < 0 {
                e.push(
                    "spec.rollout.analysis.minSamples",
                    Reason::Negative(analysis.min_samples),
                );
            } else if analysis.min_samples == 0 {
                e.push(
                    "spec.rollout.analysis.minSamples",
                    Reason::OutOfRange {
                        min: 1,
                        max: u64::MAX,
                        actual: 0,
                    },
                );
            }
        }
        if s.selector.is_empty() {
            e.push("spec.selector", Reason::Empty);
        }
        validate_labels(&mut e, "spec.selector", &s.selector);
        validate_labels(&mut e, "spec.template.labels", &s.template.labels);
        for (k, v) in &s.selector {
            if s.template.labels.get(k) != Some(v) {
                e.push("spec.selector", Reason::SelectorMismatch(k.clone()));
            }
        }
        validate_pod_spec(&mut e, "spec.template.spec", &s.template.spec);
        if let Some(rb) = &self.status.rollback {
            // The recorded templates are restored verbatim by a
            // rollback, so they must be as valid as a spec template.
            validate_labels(
                &mut e,
                "status.rollback.template.labels",
                &rb.template.labels,
            );
            validate_pod_spec(&mut e, "status.rollback.template.spec", &rb.template.spec);
            if let Some(prev) = &rb.previous_template {
                validate_labels(
                    &mut e,
                    "status.rollback.previousTemplate.labels",
                    &prev.labels,
                );
                validate_pod_spec(&mut e, "status.rollback.previousTemplate.spec", &prev.spec);
            }
            // Analysis state recorded for another rollout revision
            // must never seed this one.
            if let Some(state_revision) = rb.state_revision {
                if state_revision != rb.revision {
                    e.push(
                        "status.rollback.stateRevision",
                        Reason::OutOfRange {
                            min: rb.revision,
                            max: rb.revision,
                            actual: state_revision,
                        },
                    );
                }
            }
            e.cap_len(
                "status.rollback.breachTimesMs",
                rb.breach_times_ms.len(),
                MAX_ROLLBACK_BREACH_TIMES,
            );
            // Oldest first: a decreasing pair is not a state the
            // decision core can have produced.
            for (i, pair) in rb.breach_times_ms.windows(2).enumerate() {
                if pair[1] < pair[0] {
                    e.push(
                        format!("status.rollback.breachTimesMs[{}]", i + 1),
                        Reason::OutOfRange {
                            min: pair[0],
                            max: u64::MAX,
                            actual: pair[1],
                        },
                    );
                }
            }
        }
        e.finish()
    }
}

impl Service {
    /// Check this object on its own (cross-object references: [`validate_dependencies`]).
    pub fn validate(&self) -> Result<(), Vec<ValidationError>> {
        let mut e = Errors(Vec::new());
        validate_meta(&mut e, Kind::Service, &self.metadata);
        let s = &self.spec;
        if s.selector.is_empty() {
            e.push("spec.selector", Reason::Empty);
        }
        validate_labels(&mut e, "spec.selector", &s.selector);
        if s.ports.is_empty() {
            e.push("spec.ports", Reason::Empty);
        }
        e.cap_len("spec.ports", s.ports.len(), MAX_SERVICE_PORTS);
        let mut names = BTreeSet::new();
        let mut ports = BTreeSet::new();
        for (i, p) in s.ports.iter().enumerate() {
            let pp = format!("spec.ports[{i}]");
            e.name(format!("{pp}.name"), &p.name);
            if !names.insert(&p.name) {
                e.push(format!("{pp}.name"), Reason::Duplicate(p.name.clone()));
            }
            if p.port == 0 {
                e.push(format!("{pp}.port"), Reason::InvalidPort);
            }
            if !ports.insert(p.port) {
                e.push(format!("{pp}.port"), Reason::Duplicate(p.port.to_string()));
            }
            if p.target_port == 0 {
                e.push(format!("{pp}.targetPort"), Reason::InvalidPort);
            }
            if p.protocol == Protocol::Udp {
                e.push(format!("{pp}.protocol"), Reason::UnsupportedProtocol);
            }
        }
        if let Some(ip) = &self.status.cluster_ip {
            if ip.parse::<std::net::Ipv4Addr>().is_err() {
                e.push("status.clusterIp", Reason::InvalidAddress(ip.clone()));
            }
        }
        e.cap_len(
            "status.endpoints",
            self.status.endpoints.len(),
            MAX_ENDPOINTS,
        );
        let mut pods = BTreeSet::new();
        for (i, ep) in self.status.endpoints.iter().enumerate() {
            let ep_path = format!("status.endpoints[{i}]");
            e.name(format!("{ep_path}.pod"), &ep.pod);
            if !pods.insert(&ep.pod) {
                e.push(format!("{ep_path}.pod"), Reason::Duplicate(ep.pod.clone()));
            }
            if ep.ip.parse::<std::net::Ipv4Addr>().is_err() {
                e.push(
                    format!("{ep_path}.ip"),
                    Reason::InvalidAddress(ep.ip.clone()),
                );
            }
            if let Some(n) = &ep.node {
                e.name(format!("{ep_path}.node"), n);
            }
        }
        e.finish()
    }
}

impl Ingress {
    /// Check this object on its own (cross-object references: [`validate_dependencies`]).
    /// Whether the backend Service exists is not checked here: a rule may be
    /// applied before its Service, and the controller answers 503 until the
    /// backend has ready local endpoints.
    pub fn validate(&self) -> Result<(), Vec<ValidationError>> {
        let mut e = Errors(Vec::new());
        validate_meta(&mut e, Kind::Ingress, &self.metadata);
        let s = &self.spec;
        if s.rules.is_empty() {
            e.push("spec.rules", Reason::Empty);
        }
        e.cap_len("spec.rules", s.rules.len(), MAX_INGRESS_RULES);
        let mut seen = BTreeSet::new();
        for (i, r) in s.rules.iter().enumerate() {
            let rp = format!("spec.rules[{i}]");
            if !r.host.is_empty() && !is_hostname(&r.host) {
                e.push(format!("{rp}.host"), Reason::InvalidHost(r.host.clone()));
            }
            if !r.path.starts_with('/')
                || r.path.bytes().any(|b| b <= b' ' || b == b'?' || b == b'#')
            {
                e.push(format!("{rp}.path"), Reason::InvalidPath(r.path.clone()));
            }
            e.cap_str(format!("{rp}.path"), &r.path);
            e.name(format!("{rp}.backendService"), &r.backend_service);
            if r.backend_port == 0 {
                e.push(format!("{rp}.backendPort"), Reason::InvalidPort);
            }
            // One route per (host, path): a second rule for the same pair
            // could never win deterministically, so it is a manifest error,
            // not a tie the controller breaks.
            if !seen.insert((r.host.to_ascii_lowercase(), r.path.clone())) {
                e.push(rp, Reason::Duplicate(format!("{}/{}", r.host, r.path)));
            }
        }
        e.finish()
    }
}

/// Check `dependsOn` across a set of objects (e.g. one applied manifest
/// plus what is already stored): every reference must name an object in
/// the set, and the graph must be acyclic.
///
/// Errors are reported per object as `<Kind>/<name>.metadata.dependsOn[i]`;
/// each cycle is reported once, at the object where it was first closed.
///
/// An identity (kind and name) must appear only once: every extra occurrence
/// is reported as `<Kind>/<name>` with [`Reason::Duplicate`], and the rest of
/// the graph is checked using the first occurrence only.
pub fn validate_dependencies<'a>(
    objects: impl IntoIterator<Item = (Kind, &'a ObjectMeta)>,
) -> Result<(), Vec<ValidationError>> {
    let mut e = Errors(Vec::new());
    let mut graph: BTreeMap<(Kind, &str), &ObjectMeta> = BTreeMap::new();
    for (k, m) in objects {
        match graph.entry((k, m.name.as_str())) {
            std::collections::btree_map::Entry::Vacant(v) => {
                v.insert(m);
            }
            std::collections::btree_map::Entry::Occupied(_) => {
                e.push(
                    format!("{k:?}/{}", m.name),
                    Reason::Duplicate(m.name.clone()),
                );
            }
        }
    }

    for (&(kind, name), m) in &graph {
        for (i, d) in m.depends_on.iter().enumerate() {
            if !graph.contains_key(&(d.kind, d.name.as_str())) {
                e.push(
                    format!("{kind:?}/{name}.metadata.dependsOn[{i}]"),
                    Reason::UnknownReference {
                        kind: d.kind,
                        name: d.name.clone(),
                    },
                );
            }
        }
    }

    // Iterative DFS with three colours; a back edge to a node on the stack is a cycle.
    #[derive(Clone, Copy, PartialEq)]
    enum Colour {
        White,
        Grey,
        Black,
    }
    let mut colour: BTreeMap<(Kind, &str), Colour> =
        graph.keys().map(|&k| (k, Colour::White)).collect();
    for &root in graph.keys() {
        if colour[&root] != Colour::White {
            continue;
        }
        // Stack of (node, index of the next dependsOn edge to follow).
        let mut stack: Vec<((Kind, &str), usize)> = vec![(root, 0)];
        colour.insert(root, Colour::Grey);
        while let Some(&mut (node, ref mut next)) = stack.last_mut() {
            let deps = &graph[&node].depends_on;
            if *next == deps.len() {
                colour.insert(node, Colour::Black);
                stack.pop();
                continue;
            }
            let i = *next;
            *next += 1;
            let target = (deps[i].kind, deps[i].name.as_str());
            // Self-dependency is reported by the per-object validate().
            if target == node {
                continue;
            }
            match colour.get(&target) {
                Some(Colour::White) => {
                    colour.insert(target, Colour::Grey);
                    stack.push((target, 0));
                }
                Some(Colour::Grey) => {
                    let start = stack.iter().position(|&(n, _)| n == target).unwrap();
                    let mut cycle: Vec<String> = stack[start..]
                        .iter()
                        .map(|&((k, n), _)| format!("{k:?}/{n}"))
                        .collect();
                    cycle.push(format!("{:?}/{}", target.0, target.1));
                    e.push(
                        format!("{:?}/{}.metadata.dependsOn[{i}]", node.0, node.1),
                        Reason::Cycle(cycle),
                    );
                }
                // Black: already fully explored. None: unknown, reported above.
                _ => {}
            }
        }
    }
    e.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_spec_differs_at_most_in_capacity() {
        let stored = NodeSpec {
            capacity: Resources {
                cpu_millis: 1000,
                memory_bytes: 1024,
            },
            unschedulable: false,
        };
        // Unchanged and capacity-only differences pass (fleetr-api#135).
        assert!(stored.differs_at_most_in_capacity(&stored));
        let mut capacity_only = stored.clone();
        capacity_only.capacity.cpu_millis = 2000;
        assert!(capacity_only.differs_at_most_in_capacity(&stored));
        // Any other field change fails, with or without a capacity change.
        let mut unschedulable = stored.clone();
        unschedulable.unschedulable = true;
        assert!(!unschedulable.differs_at_most_in_capacity(&stored));
        let mut both = capacity_only;
        both.unschedulable = true;
        assert!(!both.differs_at_most_in_capacity(&stored));
    }

    #[test]
    fn empty_exec_probe_is_rejected() {
        let mut e = Errors(Vec::new());
        validate_probe(
            &mut e,
            "p".into(),
            &Probe::Exec {
                command: vec![],
                period_ms: None,
                timeout_ms: None,
                success_threshold: None,
                failure_threshold: None,
            },
        );
        assert_eq!(
            e.0,
            vec![ValidationError {
                path: "p".into(),
                reason: Reason::Empty,
            }]
        );
    }

    #[test]
    fn probe_reports_all_problems() {
        let mut e = Errors(Vec::new());
        validate_probe(
            &mut e,
            "p".into(),
            &Probe::Http {
                path: "bad".into(),
                port: 0,
                period_ms: None,
                timeout_ms: None,
                success_threshold: None,
                failure_threshold: None,
            },
        );
        assert_eq!(
            e.0,
            vec![
                ValidationError {
                    path: "p".into(),
                    reason: Reason::InvalidPort
                },
                ValidationError {
                    path: "p".into(),
                    reason: Reason::InvalidPath("bad".into())
                },
            ]
        );
        let mut ok = Errors(Vec::new());
        validate_probe(
            &mut ok,
            "p".into(),
            &Probe::Http {
                path: "/healthz".into(),
                port: 80,
                period_ms: None,
                timeout_ms: None,
                success_threshold: None,
                failure_threshold: None,
            },
        );
        validate_probe(
            &mut ok,
            "p".into(),
            &Probe::Exec {
                command: vec!["true".into()],
                period_ms: None,
                timeout_ms: None,
                success_threshold: None,
                failure_threshold: None,
            },
        );
        assert!(ok.0.is_empty());
    }

    #[test]
    fn probe_timing_fields_round_trip_on_every_variant() {
        // All four fields set: parse, check the values, and re-serialize
        // byte-identically (camelCase names, no field dropped or renamed).
        let cases = [
            (
                r#"{"tcp":{"port":5432,"periodMs":5000,"timeoutMs":500,"successThreshold":2,"failureThreshold":3}}"#,
                Probe::Tcp {
                    port: 5432,
                    period_ms: Some(5000),
                    timeout_ms: Some(500),
                    success_threshold: Some(2),
                    failure_threshold: Some(3),
                },
            ),
            (
                r#"{"http":{"path":"/healthz","port":80,"periodMs":5000,"timeoutMs":500,"successThreshold":2,"failureThreshold":3}}"#,
                Probe::Http {
                    path: "/healthz".into(),
                    port: 80,
                    period_ms: Some(5000),
                    timeout_ms: Some(500),
                    success_threshold: Some(2),
                    failure_threshold: Some(3),
                },
            ),
            (
                r#"{"exec":{"command":["true"],"periodMs":5000,"timeoutMs":500,"successThreshold":2,"failureThreshold":3}}"#,
                Probe::Exec {
                    command: vec!["true".into()],
                    period_ms: Some(5000),
                    timeout_ms: Some(500),
                    success_threshold: Some(2),
                    failure_threshold: Some(3),
                },
            ),
        ];
        for (json, want) in cases {
            let p: Probe = from_json(json).unwrap();
            assert_eq!(p, want);
            assert_eq!(to_canonical_json(&p), json);
            let mut e = Errors(Vec::new());
            validate_probe(&mut e, "p".into(), &p);
            assert!(e.0.is_empty(), "{json}: {:?}", e.0);
        }
    }

    #[test]
    fn probe_without_timing_fields_is_byte_identical() {
        // Manifests/stored objects from before the fields existed: parse
        // with `None`s and serialize back to the exact same bytes.
        for json in [
            r#"{"tcp":{"port":5432}}"#,
            r#"{"http":{"path":"/healthz","port":80}}"#,
            r#"{"exec":{"command":["true"]}}"#,
        ] {
            let p: Probe = from_json(json).unwrap();
            assert_eq!(to_canonical_json(&p), json);
        }
        // A partial set stays partial: only the set field appears.
        let p: Probe = from_json(r#"{"tcp":{"port":1,"periodMs":1000}}"#).unwrap();
        assert_eq!(
            to_canonical_json(&p),
            r#"{"tcp":{"port":1,"periodMs":1000}}"#
        );
    }

    #[test]
    fn probe_timing_fields_are_range_checked() {
        // (field name, cap) for each timing field; zero and cap+1 are
        // rejected with the field named in the path, on two variants.
        let fields: [(&str, u64); 4] = [
            ("periodMs", MAX_PROBE_PERIOD_MS),
            ("timeoutMs", MAX_PROBE_TIMEOUT_MS),
            ("successThreshold", MAX_PROBE_THRESHOLD),
            ("failureThreshold", MAX_PROBE_THRESHOLD),
        ];
        let make = |variant: u8, idx: usize, value: u64| {
            let mut v = [None, None, None, None];
            v[idx] = Some(value);
            let (period_ms, timeout_ms) = (v[0], v[1]);
            let success_threshold = v[2].map(|n| n as u32);
            let failure_threshold = v[3].map(|n| n as u32);
            match variant {
                0 => Probe::Tcp {
                    port: 80,
                    period_ms,
                    timeout_ms,
                    success_threshold,
                    failure_threshold,
                },
                _ => Probe::Http {
                    path: "/healthz".into(),
                    port: 80,
                    period_ms,
                    timeout_ms,
                    success_threshold,
                    failure_threshold,
                },
            }
        };
        for variant in [0u8, 1] {
            for (idx, (field, cap)) in fields.iter().enumerate() {
                for bad in [0, cap + 1] {
                    let mut e = Errors(Vec::new());
                    validate_probe(&mut e, "p".into(), &make(variant, idx, bad));
                    assert_eq!(
                        e.0,
                        vec![ValidationError {
                            path: format!("p.{field}"),
                            reason: Reason::OutOfRange {
                                min: 1,
                                max: *cap,
                                actual: bad,
                            },
                        }],
                        "variant {variant} {field}={bad}"
                    );
                }
                // Both ends of the allowed range pass.
                for good in [1, *cap] {
                    let mut e = Errors(Vec::new());
                    validate_probe(&mut e, "p".into(), &make(variant, idx, good));
                    assert!(e.0.is_empty(), "variant {variant} {field}={good}");
                }
            }
        }
        // Exec is checked too, and every bad field is reported at once.
        let mut e = Errors(Vec::new());
        validate_probe(
            &mut e,
            "p".into(),
            &Probe::Exec {
                command: vec!["true".into()],
                period_ms: Some(0),
                timeout_ms: Some(MAX_PROBE_TIMEOUT_MS + 1),
                success_threshold: Some(0),
                failure_threshold: Some((MAX_PROBE_THRESHOLD + 1) as u32),
            },
        );
        let paths: Vec<&str> = e.0.iter().map(|err| err.path.as_str()).collect();
        assert_eq!(
            paths,
            vec![
                "p.periodMs",
                "p.timeoutMs",
                "p.successThreshold",
                "p.failureThreshold"
            ]
        );
    }

    fn labels(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn meta(name: &str) -> ObjectMeta {
        ObjectMeta {
            name: name.into(),
            ..Default::default()
        }
    }

    fn dep(kind: Kind, name: &str) -> DependsOn {
        DependsOn {
            kind,
            name: name.into(),
            condition: Condition::Ready,
        }
    }

    fn container(name: &str) -> Container {
        Container {
            name: name.into(),
            image: "oci:test-workload".into(),
            ..Default::default()
        }
    }

    fn deployment(name: &str) -> Deployment {
        Deployment {
            metadata: meta(name),
            spec: DeploymentSpec {
                replicas: 2,
                scale_to_zero: None,
                rollout: None,
                selector: labels(&[("app", name)]),
                template: PodTemplate {
                    labels: labels(&[("app", name), ("tier", "web")]),
                    spec: PodSpec {
                        containers: vec![Container {
                            readiness: Some(Probe::Http {
                                path: "/healthz".into(),
                                port: 8080,
                                period_ms: None,
                                timeout_ms: None,
                                success_threshold: None,
                                failure_threshold: None,
                            }),
                            liveness: Some(Probe::Tcp {
                                port: 8080,
                                period_ms: None,
                                timeout_ms: None,
                                success_threshold: None,
                                failure_threshold: None,
                            }),
                            env: labels(&[("DB_URL", "tcp://db:5432")]),
                            resources: Resources {
                                cpu_millis: 250,
                                memory_bytes: 256 << 20,
                            },
                            ..container("main")
                        }],
                        node_name: None,
                        node_selector: labels(&[("disk", "ssd")]),
                        volume_claims: vec!["data".into()],
                        host_network: false,
                        restart_policy: RestartPolicy::Always,
                    },
                },
            },
            status: Default::default(),
        }
    }

    fn volume(name: &str) -> Volume {
        Volume {
            metadata: meta(name),
            spec: VolumeSpec {
                size_bytes: 1 << 30,
                replicas: 3,
                access_mode: AccessMode::ReadWriteOnce,
                nodes: Some(vec!["n1".into(), "n2".into(), "n3".into()]),
            },
            status: VolumeStatus::default(),
        }
    }

    fn claim(name: &str) -> VolumeClaim {
        VolumeClaim {
            metadata: meta(name),
            spec: VolumeClaimSpec {
                size_bytes: 1 << 20,
                access_mode: AccessMode::ReadWriteMany,
                volume_name: Some("v1".into()),
            },
        }
    }

    #[test]
    fn volume_validation_reports_each_field() {
        assert_eq!(volume("v1").validate(), Ok(()));
        let mut v = volume("v1");
        v.spec.nodes = None;
        assert_eq!(v.validate(), Ok(()));

        let mut v = volume("v1");
        v.spec.size_bytes = 0;
        assert_eq!(
            reasons(v.validate()),
            vec![("spec.sizeBytes".into(), Reason::Empty)]
        );
        for bad in [0u64, 6] {
            let mut v = volume("v1");
            v.spec.replicas = bad;
            v.spec.nodes = None;
            assert_eq!(
                reasons(v.validate()),
                vec![(
                    "spec.replicas".into(),
                    Reason::OutOfRange {
                        min: 1,
                        max: 5,
                        actual: bad
                    }
                )]
            );
        }
        for ok in [1u64, 5] {
            let mut v = volume("v1");
            v.spec.replicas = ok;
            v.spec.nodes = None;
            assert_eq!(v.validate(), Ok(()));
        }
        let mut v = volume("v1");
        v.spec.nodes = Some(vec!["n1".into(), "n2".into()]);
        assert_eq!(
            reasons(v.validate()),
            vec![(
                "spec.nodes".into(),
                Reason::LengthMismatch {
                    expected: 3,
                    actual: 2
                }
            )]
        );
        let mut v = volume("v1");
        v.spec.nodes = Some(vec!["n1".into(), "n2".into(), "n1".into()]);
        assert_eq!(
            reasons(v.validate()),
            vec![("spec.nodes[2]".into(), Reason::Duplicate("n1".into()))]
        );
        let mut v = volume("v1");
        v.spec.nodes = Some(vec!["n1".into(), "Bad_Node".into(), "n3".into()]);
        assert_eq!(
            reasons(v.validate()),
            vec![(
                "spec.nodes[1]".into(),
                Reason::InvalidName("Bad_Node".into())
            )]
        );
    }

    #[test]
    fn volume_replicas_default_to_three_and_json_round_trips() {
        let v: Volume = from_json(
            r#"{"metadata":{"name":"v1"},"spec":{"sizeBytes":10,"accessMode":"ReadWriteMany"}}"#,
        )
        .unwrap();
        assert_eq!(v.spec.replicas, 3);
        assert_eq!(v.spec.nodes, None);
        // Every field is always emitted (no skip_serializing_if).
        let json = to_canonical_json(&v);
        assert!(json.contains(r#""nodes":null"#), "{json}");
        assert_eq!(from_json::<Volume>(&json).unwrap(), v);
        assert!(from_json::<Volume>(
            r#"{"metadata":{"name":"v1"},"spec":{"sizeBytes":10,"accessMode":"Other"}}"#
        )
        .is_err());
        assert_unknown_fields_rejected(&volume("v1"), &["", "/metadata", "/spec", "/status"]);
        assert_unknown_fields_rejected(&claim("c1"), &["", "/metadata", "/spec"]);
    }

    #[test]
    fn volume_status_defaults_and_validates() {
        // A Volume stored before fleetr-api#117 has no `status`: it parses
        // with the default (not ready, no replica entries), and the status
        // is always emitted so the KCL schema keeps it omittable.
        let v: Volume = from_json(
            r#"{"metadata":{"name":"v1"},"spec":{"sizeBytes":10,"accessMode":"ReadWriteOnce"}}"#,
        )
        .unwrap();
        assert_eq!(v.status, VolumeStatus::default());
        assert!(!v.status.ready);
        let json = to_canonical_json(&v);
        assert!(
            json.contains(r#""status":{"ready":false,"replicas":[]}"#),
            "{json}"
        );
        assert_eq!(from_json::<Volume>(&json).unwrap(), v);

        // A replica entry without a state never claims sync.
        let v: Volume = from_json(
            r#"{"metadata":{"name":"v1"},"spec":{"sizeBytes":10,"accessMode":"ReadWriteOnce"},
                "status":{"ready":true,"replicas":[{"node":"n1","generation":7}]}}"#,
        )
        .unwrap();
        assert_eq!(v.status.replicas[0].state, ReplicaSyncState::CatchingUp);
        assert_eq!(v.status.replicas[0].corrupt_extents, 0);
        assert_eq!(v.validate(), Ok(()));

        // Bad node names and duplicate entries are reported with field
        // paths, all at once.
        let mut v = volume("v1");
        v.status.replicas = vec![
            VolumeReplicaStatus {
                node: "Bad_Node".into(),
                ..Default::default()
            },
            VolumeReplicaStatus {
                node: "n1".into(),
                state: ReplicaSyncState::InSync,
                generation: 3,
                corrupt_extents: 0,
            },
            VolumeReplicaStatus {
                node: "n1".into(),
                state: ReplicaSyncState::Diverged,
                generation: 1,
                corrupt_extents: 2,
            },
        ];
        assert_eq!(
            reasons(v.validate()),
            vec![
                (
                    "status.replicas[0].node".into(),
                    Reason::InvalidName("Bad_Node".into())
                ),
                (
                    "status.replicas[2].node".into(),
                    Reason::Duplicate("n1".into())
                ),
            ]
        );

        // The entry count is capped.
        let mut v = volume("v1");
        v.status.replicas = (0..=MAX_VOLUME_STATUS_REPLICAS)
            .map(|i| VolumeReplicaStatus {
                node: format!("n{i}"),
                ..Default::default()
            })
            .collect();
        assert_eq!(
            reasons(v.validate()),
            vec![(
                "status.replicas".into(),
                Reason::OutOfRange {
                    min: 0,
                    max: MAX_VOLUME_STATUS_REPLICAS as u64,
                    actual: MAX_VOLUME_STATUS_REPLICAS as u64 + 1,
                }
            )]
        );
    }

    #[test]
    fn volume_claim_validation_reports_each_field() {
        assert_eq!(claim("c1").validate(), Ok(()));
        let mut c = claim("c1");
        c.spec.volume_name = None;
        assert_eq!(c.validate(), Ok(()));
        c.spec.size_bytes = 0;
        c.spec.volume_name = Some("Bad_Name".into());
        assert_eq!(
            reasons(c.validate()),
            vec![
                ("spec.sizeBytes".into(), Reason::Empty),
                (
                    "spec.volumeName".into(),
                    Reason::InvalidName("Bad_Name".into())
                )
            ]
        );
    }

    fn service(name: &str) -> Service {
        Service {
            metadata: meta(name),
            spec: ServiceSpec {
                selector: labels(&[("app", name)]),
                ports: vec![ServicePort {
                    name: "http".into(),
                    port: 80,
                    target_port: 8080,
                    protocol: Protocol::Tcp,
                }],
            },
            ..Default::default()
        }
    }

    #[test]
    fn service_validation_reports_each_field() {
        assert_eq!(service("web").validate(), Ok(()));

        let mut s = service("web");
        s.spec.selector.clear();
        s.spec.ports.clear();
        assert_eq!(
            reasons(s.validate()),
            vec![
                ("spec.selector".into(), Reason::Empty),
                ("spec.ports".into(), Reason::Empty),
            ]
        );

        let mut s = service("web");
        s.spec.ports = vec![
            ServicePort {
                name: "Bad_Name".into(),
                port: 0,
                target_port: 0,
                protocol: Protocol::Udp,
            },
            ServicePort {
                name: "http".into(),
                port: 80,
                target_port: 8080,
                protocol: Protocol::Tcp,
            },
            ServicePort {
                name: "http".into(),
                port: 80,
                target_port: 9090,
                protocol: Protocol::Tcp,
            },
        ];
        assert_eq!(
            reasons(s.validate()),
            vec![
                (
                    "spec.ports[0].name".into(),
                    Reason::InvalidName("Bad_Name".into())
                ),
                ("spec.ports[0].port".into(), Reason::InvalidPort),
                ("spec.ports[0].targetPort".into(), Reason::InvalidPort),
                ("spec.ports[0].protocol".into(), Reason::UnsupportedProtocol),
                (
                    "spec.ports[2].name".into(),
                    Reason::Duplicate("http".into())
                ),
                ("spec.ports[2].port".into(), Reason::Duplicate("80".into())),
            ]
        );

        let mut s = service("web");
        s.status.cluster_ip = Some("10.96.0.1/16".into());
        s.status.endpoints = vec![
            Endpoint {
                pod: "web-0".into(),
                ip: "not-an-ip".into(),
                node: Some("Bad_Node".into()),
            },
            Endpoint {
                pod: "web-0".into(),
                ip: "10.244.1.5".into(),
                node: None,
            },
        ];
        assert_eq!(
            reasons(s.validate()),
            vec![
                (
                    "status.clusterIp".into(),
                    Reason::InvalidAddress("10.96.0.1/16".into())
                ),
                (
                    "status.endpoints[0].ip".into(),
                    Reason::InvalidAddress("not-an-ip".into())
                ),
                (
                    "status.endpoints[0].node".into(),
                    Reason::InvalidName("Bad_Node".into())
                ),
                (
                    "status.endpoints[1].pod".into(),
                    Reason::Duplicate("web-0".into())
                ),
            ]
        );
    }

    #[test]
    fn service_json_round_trips_and_defaults_protocol_to_tcp() {
        let s: Service = from_json(
            r#"{"metadata":{"name":"web"},"spec":{"selector":{"app":"web"},"ports":[{"name":"http","port":80,"targetPort":8080}]}}"#,
        )
        .unwrap();
        assert_eq!(s.spec.ports[0].protocol, Protocol::Tcp);
        assert_eq!(s.status.cluster_ip, None);
        let json = to_canonical_json(&s);
        // Always serialized (null / [] when absent) so the KCL probe sees them.
        assert!(json.contains(r#""clusterIp":null"#), "{json}");
        assert!(json.contains(r#""endpoints":[]"#), "{json}");
        assert_eq!(from_json::<Service>(&json).unwrap(), s);
        assert_eq!(
            to_canonical_json(&from_json::<Service>(&json).unwrap()),
            json
        );
        assert_unknown_fields_rejected(&s, &["", "/metadata", "/spec", "/status"]);
        // UDP parses (so validation can name the field) but never validates.
        let udp: Service = from_json(
            r#"{"metadata":{"name":"dns"},"spec":{"selector":{"app":"dns"},"ports":[{"name":"dns","port":53,"targetPort":53,"protocol":"Udp"}]}}"#,
        )
        .unwrap();
        assert_eq!(
            reasons(udp.validate()),
            vec![("spec.ports[0].protocol".into(), Reason::UnsupportedProtocol)]
        );
    }

    fn ingress(name: &str) -> Ingress {
        Ingress {
            metadata: meta(name),
            spec: IngressSpec {
                rules: vec![
                    IngressRule {
                        host: "shop.example.com".into(),
                        path: "/".into(),
                        backend_service: "web".into(),
                        backend_port: 80,
                    },
                    IngressRule {
                        host: "shop.example.com".into(),
                        path: "/api".into(),
                        backend_service: "api".into(),
                        backend_port: 8080,
                    },
                ],
            },
        }
    }

    #[test]
    fn ingress_validation_reports_each_field() {
        assert_eq!(ingress("shop").validate(), Ok(()));
        // An empty host (any host) and the default path are valid.
        let mut ing = ingress("shop");
        ing.spec.rules = vec![IngressRule {
            backend_service: "web".into(),
            backend_port: 80,
            ..Default::default()
        }];
        assert_eq!(ing.validate(), Ok(()));

        let mut ing = ingress("shop");
        ing.spec.rules.clear();
        assert_eq!(
            reasons(ing.validate()),
            vec![("spec.rules".into(), Reason::Empty)]
        );

        let mut ing = ingress("shop");
        ing.spec.rules = vec![
            IngressRule {
                host: "*.example.com".into(),
                path: "api".into(),
                backend_service: "Bad_Name".into(),
                backend_port: 0,
            },
            IngressRule {
                host: "SHOP.example.com".into(),
                path: "/api".into(),
                backend_service: "api".into(),
                backend_port: 80,
            },
            // Same (host, path) as the previous rule once case is folded:
            // a duplicate route, never a tie to break.
            IngressRule {
                host: "shop.example.com".into(),
                path: "/api".into(),
                backend_service: "other".into(),
                backend_port: 80,
            },
        ];
        assert_eq!(
            reasons(ing.validate()),
            vec![
                (
                    "spec.rules[0].host".into(),
                    Reason::InvalidHost("*.example.com".into())
                ),
                (
                    "spec.rules[0].path".into(),
                    Reason::InvalidPath("api".into())
                ),
                (
                    "spec.rules[0].backendService".into(),
                    Reason::InvalidName("Bad_Name".into())
                ),
                ("spec.rules[0].backendPort".into(), Reason::InvalidPort),
                (
                    "spec.rules[2]".into(),
                    Reason::Duplicate("shop.example.com//api".into())
                ),
            ]
        );
        // A query or fragment in a rule path can never match a request path.
        let mut ing = ingress("shop");
        ing.spec.rules[0].path = "/api?x=1".into();
        assert_eq!(
            reasons(ing.validate()),
            vec![(
                "spec.rules[0].path".into(),
                Reason::InvalidPath("/api?x=1".into())
            )]
        );
    }

    #[test]
    fn ingress_json_round_trips_and_defaults_path() {
        let ing: Ingress = from_json(
            r#"{"metadata":{"name":"shop"},"spec":{"rules":[{"host":"shop.example.com","backendService":"web","backendPort":80}]}}"#,
        )
        .unwrap();
        assert_eq!(ing.spec.rules[0].path, "/");
        let json = to_canonical_json(&ing);
        assert_eq!(from_json::<Ingress>(&json).unwrap(), ing);
        assert_eq!(
            to_canonical_json(&from_json::<Ingress>(&json).unwrap()),
            json
        );
        assert_unknown_fields_rejected(&ing, &["", "/metadata", "/spec", "/spec/rules/0"]);
    }

    #[test]
    fn ingress_rule_matching_is_host_exact_and_path_elementwise() {
        let rule = |host: &str, path: &str| IngressRule {
            host: host.into(),
            path: path.into(),
            backend_service: "web".into(),
            backend_port: 80,
        };
        assert!(rule("shop.example.com", "/api").matches("SHOP.example.com", "/api"));
        assert!(rule("shop.example.com", "/api").matches("shop.example.com", "/api/users"));
        // Element boundary: a plain string-prefix match would wrongly
        // route /apix to the /api backend.
        assert!(!rule("shop.example.com", "/api").matches("shop.example.com", "/apix"));
        assert!(!rule("shop.example.com", "/api").matches("other.example.com", "/api"));
        assert!(rule("", "/").matches("anything.example.com", "/deep/path"));
        assert!(rule("", "/api/").matches("h", "/api/users"));
        assert!(!rule("", "/api/").matches("h", "/api"));
        assert!(is_hostname("a.b-c.example.com"));
        assert!(!is_hostname("-bad.example.com"));
        assert!(!is_hostname("bad..example.com"));
        assert!(!is_hostname(""));
    }

    fn endpoint_pod(name: &str, app: &str, ready: bool, ip: Option<&str>) -> Pod {
        Pod {
            metadata: ObjectMeta {
                name: name.into(),
                labels: labels(&[("app", app)]),
                ..Default::default()
            },
            spec: PodSpec {
                containers: vec![container("main")],
                node_name: Some("n1".into()),
                ..Default::default()
            },
            status: PodStatus {
                phase: PodPhase::Running,
                ready,
                container_statuses: vec![],
                pod_ip: ip.map(str::to_string),
            },
        }
    }

    #[test]
    fn service_endpoints_follow_ready_selector_and_pod_ip() {
        let s = service("web");
        let pods = vec![
            endpoint_pod("web-1", "web", true, Some("10.244.1.6")),
            endpoint_pod("web-0", "web", true, Some("10.244.1.5")),
            endpoint_pod("web-2", "web", false, Some("10.244.1.7")), // not ready
            endpoint_pod("db-0", "db", true, Some("10.244.1.8")),    // other app
            endpoint_pod("web-3", "web", true, None),                // no Pod IP
        ];
        let eps = s.endpoints_for(&pods);
        assert_eq!(
            eps.iter().map(|e| e.pod.as_str()).collect::<Vec<_>>(),
            vec!["web-0", "web-1"],
            "ready, selector-matching, dialable Pods only, by name"
        );
        assert_eq!(eps[0].ip, "10.244.1.5");
        assert_eq!(eps[0].node.as_deref(), Some("n1"));
        // Deleting a Pod (or it going unready) removes exactly its endpoint.
        let pods: Vec<Pod> = pods
            .into_iter()
            .filter(|p| p.metadata.name != "web-0")
            .collect();
        assert_eq!(
            s.endpoints_for(&pods)
                .iter()
                .map(|e| e.pod.as_str())
                .collect::<Vec<_>>(),
            vec!["web-1"]
        );
    }

    #[test]
    fn cluster_ip_allocation_is_lowest_free_and_stable_across_restart() {
        use std::net::Ipv4Addr;
        let used: BTreeSet<Ipv4Addr> = ["10.96.0.1", "10.96.0.2", "10.96.0.4"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        // .0 is never allocated; the lowest gap wins, deterministically, so a
        // controller restart that re-lists the same Services allocates the
        // same next address and never reissues a live one.
        assert_eq!(
            lowest_free_cluster_ip("10.96.0.0/16", &used),
            Some(Ipv4Addr::new(10, 96, 0, 3))
        );
        assert_eq!(
            lowest_free_cluster_ip("10.96.0.0/16", &BTreeSet::new()),
            Some(Ipv4Addr::new(10, 96, 0, 1))
        );
        // A /30 has exactly two allocatable addresses; the last is reserved.
        let both: BTreeSet<Ipv4Addr> = ["10.96.0.1", "10.96.0.2"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        assert_eq!(lowest_free_cluster_ip("10.96.0.0/30", &both), None);
        assert_eq!(
            lowest_free_cluster_ip("10.96.0.0/30", &BTreeSet::new()),
            Some(Ipv4Addr::new(10, 96, 0, 1))
        );
        for bad in ["10.96.0.0/31", "10.96.0.1/32", "10.96.0.1/16", "nope", ""] {
            assert_eq!(lowest_free_cluster_ip(bad, &BTreeSet::new()), None, "{bad}");
        }
    }

    #[test]
    fn cidrs_overlap_detects_shared_addresses() {
        assert_eq!(cidrs_overlap("10.244.0.0/16", "10.96.0.0/16"), Some(false));
        assert_eq!(cidrs_overlap("10.244.0.0/16", "10.244.1.0/24"), Some(true));
        assert_eq!(cidrs_overlap("10.0.0.0/8", "10.96.0.0/16"), Some(true));
        assert_eq!(cidrs_overlap("10.96.0.0/16", "10.96.0.0/16"), Some(true));
        assert_eq!(cidrs_overlap("0.0.0.0/0", "10.96.0.0/16"), Some(true));
        assert_eq!(cidrs_overlap("10.96.0.1/16", "10.96.0.0/16"), None);
        assert_eq!(cidrs_overlap("10.96.0.0/16", "junk"), None);
    }

    #[test]
    fn pod_volume_claims_reject_duplicates_and_bad_names() {
        let mut p = pod_with_claims(&["a", "b"]);
        assert_eq!(p.validate(), Ok(()));
        p = pod_with_claims(&["a", "b", "a"]);
        assert_eq!(
            reasons(p.validate()),
            vec![("spec.volumeClaims[2]".into(), Reason::Duplicate("a".into()))]
        );
        p = pod_with_claims(&["Bad_Name"]);
        assert_eq!(
            reasons(p.validate()),
            vec![(
                "spec.volumeClaims[0]".into(),
                Reason::InvalidName("Bad_Name".into())
            )]
        );
        // A Deployment's template is checked the same way.
        let mut d = deployment("web");
        d.spec.template.spec.volume_claims = vec!["a".into(), "a".into()];
        assert_eq!(
            reasons(d.validate()),
            vec![(
                "spec.template.spec.volumeClaims[1]".into(),
                Reason::Duplicate("a".into())
            )]
        );
    }

    #[test]
    fn pod_status_without_container_statuses_loads_with_empty_default() {
        let old = r#"{"metadata":{"name":"p"},"spec":{"containers":[{"name":"c","image":"i"}]},"status":{"phase":"Running","ready":true}}"#;
        let p: Pod = from_json(old).unwrap();
        assert!(p.status.container_statuses.is_empty());
        let none: Pod = from_json(
            r#"{"metadata":{"name":"p"},"spec":{"containers":[{"name":"c","image":"i"}]}}"#,
        )
        .unwrap();
        assert!(none.status.container_statuses.is_empty());
    }

    #[test]
    fn pod_status_restart_count_round_trips_and_is_always_serialized() {
        let mut p = pod_with_claims(&[]);
        p.status.container_statuses = vec![ContainerStatus {
            name: "main".into(),
            restart_count: 7,
        }];
        let json = to_canonical_json(&p);
        assert!(json.contains(r#""restartCount":7"#), "{json}");
        assert_eq!(from_json::<Pod>(&json).unwrap(), p);
        // Empty list is still written, so the KCL schema probe sees the field.
        let empty = to_canonical_json(&pod_with_claims(&[]));
        assert!(empty.contains(r#""containerStatuses":[]"#), "{empty}");
    }

    #[test]
    fn pod_status_container_names_must_be_unique_and_valid() {
        let st = |n: &str| ContainerStatus {
            name: n.into(),
            restart_count: 1,
        };
        let mut p = pod_with_claims(&[]);
        p.status.container_statuses = vec![st("main"), st("side")];
        assert_eq!(p.validate(), Ok(()));
        p.status.container_statuses = vec![st("main"), st("main")];
        assert_eq!(
            reasons(p.validate()),
            vec![(
                "status.containerStatuses[1].name".into(),
                Reason::Duplicate("main".into())
            )]
        );
        p.status.container_statuses = vec![st("Bad_Name")];
        assert_eq!(
            reasons(p.validate()),
            vec![(
                "status.containerStatuses[0].name".into(),
                Reason::InvalidName("Bad_Name".into())
            )]
        );
    }

    fn pod_with_claims(names: &[&str]) -> Pod {
        Pod {
            metadata: meta("p"),
            spec: PodSpec {
                containers: vec![container("main")],
                volume_claims: names.iter().map(|s| s.to_string()).collect(),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    fn reasons(r: Result<(), Vec<ValidationError>>) -> Vec<(String, Reason)> {
        r.err()
            .unwrap_or_default()
            .into_iter()
            .map(|e| (e.path, e.reason))
            .collect()
    }

    #[test]
    fn round_trip_is_stable_for_all_kinds() {
        let mut d = deployment("api");
        d.metadata.depends_on = vec![dep(Kind::Deployment, "db")];
        d.metadata.resource_version = 42;
        let pod = Pod {
            metadata: meta("api-1"),
            spec: PodSpec {
                containers: vec![Container {
                    readiness: Some(Probe::Exec {
                        command: vec!["/check".into()],
                        period_ms: None,
                        timeout_ms: None,
                        success_threshold: None,
                        failure_threshold: None,
                    }),
                    ..container("c")
                }],
                node_name: Some("n1".into()),
                ..Default::default()
            },
            status: PodStatus {
                phase: PodPhase::Running,
                ready: true,
                container_statuses: vec![ContainerStatus {
                    name: "a".into(),
                    restart_count: 3,
                }],
                pod_ip: Some("10.42.1.5".into()),
            },
        };
        let node = Node {
            metadata: meta("n1"),
            spec: NodeSpec {
                capacity: Resources {
                    cpu_millis: 4000,
                    memory_bytes: 8 << 30,
                },
                unschedulable: true,
            },
            status: NodeStatus {
                ready: true,
                log_address: None,
                pod_cidr: Some("10.42.1.0/24".into()),
                address: None,
                service_activity: Some(ServiceActivityReport {
                    reported_at_ms: 1_700_000_000_000,
                    services: [(
                        "web".to_string(),
                        ServiceActivity {
                            last_connection_ms: 1_699_999_999_000,
                            observed_since_ms: 1_699_999_000_000,
                        },
                    )]
                    .into(),
                }),
                conditions: Some(NodeConditionsReport {
                    reported_at_ms: 1_700_000_000_000,
                    disk_error_since_ms: Some(1_699_999_500_000),
                    memory_pressure_since_ms: None,
                }),
            },
        };
        fn check<T>(v: &T)
        where
            T: Serialize + for<'de> Deserialize<'de> + PartialEq + fmt::Debug,
        {
            let json = to_canonical_json(v);
            let back: T = from_json(&json).unwrap();
            assert_eq!(&back, v);
            assert_eq!(
                to_canonical_json(&back),
                json,
                "canonical form is a fixed point"
            );
        }
        check(&d);
        check(&pod);
        check(&node);
    }

    /// `logAddress` round-trips, is always serialized (null when absent, so the
    /// KCL probe sees it), and must be a socket address when present. Fails if the
    /// field is dropped, skip-serialized, or unvalidated.
    #[test]
    fn node_log_address_round_trips_and_must_be_a_socket_address() {
        let mut n = Node {
            metadata: meta("n1"),
            ..Default::default()
        };
        let json = to_canonical_json(&n);
        assert!(json.contains(r#""logAddress":null"#), "{json}");
        n.status.log_address = Some("127.0.0.1:7443".into());
        assert!(n.validate().is_ok());
        let json = to_canonical_json(&n);
        assert!(json.contains(r#""logAddress":"127.0.0.1:7443""#), "{json}");
        assert_eq!(from_json::<Node>(&json).unwrap(), n);
        for bad in ["", "agent-a", "127.0.0.1", "127.0.0.1:notaport"] {
            n.status.log_address = Some(bad.into());
            let err = n.validate().unwrap_err();
            assert_eq!(err.len(), 1, "{bad}: {err:?}");
            assert_eq!(err[0].path, "status.logAddress");
            assert_eq!(err[0].reason, Reason::InvalidAddress(bad.into()));
        }
    }

    /// `address` (fleetr#132) round-trips, is always serialized (null when
    /// absent, so the KCL probe sees it), loads as `None` from JSON written
    /// before the field existed, and must be a plain IPv4 address -- a
    /// socket address or CIDR as next hop would black-hole the slice.
    #[test]
    fn node_address_round_trips_and_must_be_an_ipv4_address() {
        let mut n = Node {
            metadata: meta("n1"),
            ..Default::default()
        };
        let json = to_canonical_json(&n);
        assert!(json.contains(r#""address":null"#), "{json}");
        n.status.address = Some("192.168.1.10".into());
        assert!(n.validate().is_ok());
        let json = to_canonical_json(&n);
        assert!(json.contains(r#""address":"192.168.1.10""#), "{json}");
        assert_eq!(from_json::<Node>(&json).unwrap(), n);
        for bad in [
            "",
            "node-1",
            "192.168.1.10:7000",
            "192.168.1.0/24",
            "fd00::1",
        ] {
            n.status.address = Some(bad.into());
            let err = n.validate().unwrap_err();
            assert_eq!(err.len(), 1, "{bad}: {err:?}");
            assert_eq!(err[0].path, "status.address");
            assert_eq!(err[0].reason, Reason::InvalidAddress(bad.into()));
        }
        let old: Node = from_json(
            r#"{"metadata":{"name":"n1"},"spec":{"capacity":{"cpuMillis":1,"memoryBytes":1}},"status":{"ready":true}}"#,
        )
        .unwrap();
        assert_eq!(old.status.address, None);
    }

    /// `serviceActivity` (fleetr#141) round-trips with its three
    /// distinct times, is always serialized (null when absent, so
    /// the KCL probe sees it), loads as `None` from JSON written
    /// before the field existed, and rejects non-name Service keys
    /// and an over-cap report. Fails if the field is dropped,
    /// skip-serialized, not defaulted, or unvalidated.
    #[test]
    fn node_service_activity_round_trips_and_is_validated() {
        let mut n = Node {
            metadata: meta("n1"),
            ..Default::default()
        };
        let json = to_canonical_json(&n);
        assert!(json.contains(r#""serviceActivity":null"#), "{json}");
        n.status.service_activity = Some(ServiceActivityReport {
            reported_at_ms: 10_000,
            services: [
                (
                    "web".to_string(),
                    ServiceActivity {
                        last_connection_ms: 0,
                        observed_since_ms: 1_000,
                    },
                ),
                (
                    "api".to_string(),
                    ServiceActivity {
                        last_connection_ms: 9_500,
                        observed_since_ms: 2_000,
                    },
                ),
            ]
            .into(),
        });
        assert!(n.validate().is_ok());
        let json = to_canonical_json(&n);
        assert!(
            json.contains(
                r#""serviceActivity":{"reportedAtMs":10000,"services":{"api":{"lastConnectionMs":9500,"observedSinceMs":2000},"web":{"lastConnectionMs":0,"observedSinceMs":1000}}}"#
            ),
            "{json}"
        );
        assert_eq!(from_json::<Node>(&json).unwrap(), n);
        let old: Node = from_json(
            r#"{"metadata":{"name":"n1"},"spec":{"capacity":{"cpuMillis":1,"memoryBytes":1}},"status":{"ready":true}}"#,
        )
        .unwrap();
        assert_eq!(old.status.service_activity, None);
        // A Service key that is not a name is refused, with its path.
        n.status
            .service_activity
            .as_mut()
            .unwrap()
            .services
            .insert("Not A Name".into(), ServiceActivity::default());
        let err = n.validate().unwrap_err();
        assert_eq!(err.len(), 1, "{err:?}");
        assert_eq!(err[0].path, "status.serviceActivity.services.Not A Name");
        // Over the cap is refused even when every key is a valid name.
        n.status.service_activity = Some(ServiceActivityReport {
            reported_at_ms: 1,
            services: (0..=MAX_ACTIVITY_SERVICES)
                .map(|i| (format!("svc-{i}"), ServiceActivity::default()))
                .collect(),
        });
        let err = n.validate().unwrap_err();
        assert_eq!(err.len(), 1, "{err:?}");
        assert_eq!(err[0].path, "status.serviceActivity.services");
    }

    /// `conditions` (fleetr-api#98) round-trips with its distinct
    /// freshness and latched-since times, is always serialized (null
    /// when absent, so the KCL probe sees it), and loads as `None`
    /// from JSON written before the field existed. Within a present
    /// report an omitted `*_since_ms` is `None` (not latched), which
    /// is distinct from no report at all. Fails if the field is
    /// dropped, skip-serialized, or not defaulted.
    #[test]
    fn node_conditions_round_trip_and_default_when_absent() {
        let mut n = Node {
            metadata: meta("n1"),
            ..Default::default()
        };
        let json = to_canonical_json(&n);
        assert!(json.contains(r#""conditions":null"#), "{json}");
        n.status.conditions = Some(NodeConditionsReport {
            reported_at_ms: 10_000,
            disk_error_since_ms: Some(9_000),
            memory_pressure_since_ms: None,
        });
        assert!(n.validate().is_ok());
        let json = to_canonical_json(&n);
        assert!(
            json.contains(
                r#""conditions":{"reportedAtMs":10000,"diskErrorSinceMs":9000,"memoryPressureSinceMs":null}"#
            ),
            "{json}"
        );
        assert_eq!(from_json::<Node>(&json).unwrap(), n);
        let old: Node = from_json(
            r#"{"metadata":{"name":"n1"},"spec":{"capacity":{"cpuMillis":1,"memoryBytes":1}},"status":{"ready":true}}"#,
        )
        .unwrap();
        assert_eq!(old.status.conditions, None);
        // A present report with no latched condition is not the same
        // as no report: it parses to `Some` with both fields `None`.
        let healthy: Node = from_json(
            r#"{"metadata":{"name":"n1"},"spec":{"capacity":{"cpuMillis":1,"memoryBytes":1}},"status":{"ready":true,"conditions":{"reportedAtMs":10000}}}"#,
        )
        .unwrap();
        assert_eq!(
            healthy.status.conditions,
            Some(NodeConditionsReport {
                reported_at_ms: 10_000,
                disk_error_since_ms: None,
                memory_pressure_since_ms: None,
            })
        );
    }

    /// `podCidr`/`podIp` round-trip, are always serialized (null when absent, so
    /// the KCL probe sees them), load as `None` from JSON written before the
    /// fields existed, and are validated as an IPv4 CIDR (host bits zero, prefix
    /// at most /30) and an IPv4 address. Fails if a field is dropped,
    /// skip-serialized, not defaulted, or unvalidated.
    #[test]
    fn pod_cidr_and_pod_ip_round_trip_and_are_validated() {
        let mut n = Node {
            metadata: meta("n1"),
            ..Default::default()
        };
        let json = to_canonical_json(&n);
        assert!(json.contains(r#""podCidr":null"#), "{json}");
        n.status.pod_cidr = Some("10.42.1.0/24".into());
        assert!(n.validate().is_ok());
        let json = to_canonical_json(&n);
        assert!(json.contains(r#""podCidr":"10.42.1.0/24""#), "{json}");
        assert_eq!(from_json::<Node>(&json).unwrap(), n);
        for ok in ["0.0.0.0/0", "10.42.0.0/16", "10.42.1.4/30"] {
            n.status.pod_cidr = Some(ok.into());
            assert!(n.validate().is_ok(), "{ok}");
        }
        for bad in [
            "",
            "10.42.1.0",
            "10.42.1.0/",
            "10.42.1.0/24/1",
            "10.42.1.0/33",
            "10.42.1.0/-1",
            "fd00::/64",
            "10.42.1.5/24", // host bits set
            "10.42.1.4/31", // too small for a slice
            "10.42.1.4/32",
        ] {
            n.status.pod_cidr = Some(bad.into());
            let err = n.validate().unwrap_err();
            assert_eq!(err.len(), 1, "{bad}: {err:?}");
            assert_eq!(err[0].path, "status.podCidr");
            assert_eq!(err[0].reason, Reason::InvalidAddress(bad.into()));
        }

        let mut p = pod_with_claims(&[]);
        let json = to_canonical_json(&p);
        assert!(json.contains(r#""podIp":null"#), "{json}");
        p.status.pod_ip = Some("10.42.1.5".into());
        assert!(p.validate().is_ok());
        let json = to_canonical_json(&p);
        assert!(json.contains(r#""podIp":"10.42.1.5""#), "{json}");
        assert_eq!(from_json::<Pod>(&json).unwrap(), p);
        for bad in ["", "10.42.1.5/24", "10.42.1.256", "fd00::1", "pod-1"] {
            p.status.pod_ip = Some(bad.into());
            let err = p.validate().unwrap_err();
            assert_eq!(err.len(), 1, "{bad}: {err:?}");
            assert_eq!(err[0].path, "status.podIp");
            assert_eq!(err[0].reason, Reason::InvalidAddress(bad.into()));
        }

        // JSON from before the fields existed loads with both unset.
        let old_node: Node = from_json(
            r#"{"metadata":{"name":"n1"},"spec":{"capacity":{"cpuMillis":1,"memoryBytes":1}},"status":{"ready":true,"logAddress":"127.0.0.1:7443"}}"#,
        )
        .unwrap();
        assert_eq!(old_node.status.pod_cidr, None);
        let old_pod: Pod = from_json(
            r#"{"metadata":{"name":"p"},"spec":{"containers":[{"name":"c","image":"i"}]},"status":{"phase":"Running","ready":true,"containerStatuses":[]}}"#,
        )
        .unwrap();
        assert_eq!(old_pod.status.pod_ip, None);
    }

    #[test]
    fn parse_ipv4_cidr_accepts_only_network_addresses() {
        use std::net::Ipv4Addr;
        assert_eq!(
            parse_ipv4_cidr("10.42.1.0/24"),
            Some((Ipv4Addr::new(10, 42, 1, 0), 24))
        );
        // /31 and /32 parse here; the caller decides the allowed range.
        assert_eq!(
            parse_ipv4_cidr("10.42.1.4/31"),
            Some((Ipv4Addr::new(10, 42, 1, 4), 31))
        );
        assert_eq!(
            parse_ipv4_cidr("10.42.1.5/32"),
            Some((Ipv4Addr::new(10, 42, 1, 5), 32))
        );
        assert_eq!(
            parse_ipv4_cidr("0.0.0.0/0"),
            Some((Ipv4Addr::UNSPECIFIED, 0))
        );
        for bad in [
            "10.42.1.5/24",
            "10.42.1.0/33",
            "10.42.1.0/+24",
            "10.42.1.0/ 24",
            "10.42.1.0/24 ",
            "/24",
            "10.42.1.0/",
            "10.42.1.0",
        ] {
            assert_eq!(parse_ipv4_cidr(bad), None, "{bad}");
        }
    }

    #[test]
    fn canonical_form_is_independent_of_input_order_and_defaults() {
        // Keys out of order, optional fields omitted.
        let a = r#"{"spec":{"capacity":{"memoryBytes":2,"cpuMillis":1}},
                    "metadata":{"labels":{"z":"1","a":"2"},"name":"n1"}}"#;
        let b = r#"{"metadata":{"name":"n1","labels":{"a":"2","z":"1"},"resourceVersion":0,
                    "dependsOn":[]},"spec":{"capacity":{"cpuMillis":1,"memoryBytes":2},
                    "unschedulable":false},"status":{"ready":false,"logAddress":null,"podCidr":null,"address":null}}"#;
        let a: Node = from_json(a).unwrap();
        let b: Node = from_json(b).unwrap();
        assert_eq!(to_canonical_json(&a), to_canonical_json(&b));
        assert_eq!(
            to_canonical_json(&a),
            r#"{"metadata":{"name":"n1","labels":{"a":"2","z":"1"},"resourceVersion":0,"createRevision":0,"uid":"","dependsOn":[],"owner":null},"spec":{"capacity":{"cpuMillis":1,"memoryBytes":2},"unschedulable":false},"status":{"ready":false,"logAddress":null,"podCidr":null,"address":null,"serviceActivity":null,"conditions":null}}"#
        );
    }

    #[test]
    fn unknown_fields_and_negative_unsigned_are_parse_errors() {
        assert!(from_json::<Node>(
            r#"{"metadata":{"name":"n"},"spec":{"capacity":{"cpuMillis":1,"memoryBytes":1}},"extra":1}"#
        )
        .is_err());
        assert!(from_json::<Resources>(r#"{"cpuMillis":-1,"memoryBytes":1}"#).is_err());
        let p: Probe = from_json(r#"{"tcp":{"port":5432}}"#).unwrap();
        assert_eq!(
            p,
            Probe::Tcp {
                port: 5432,
                period_ms: None,
                timeout_ms: None,
                success_threshold: None,
                failure_threshold: None
            }
        );
    }

    #[test]
    fn nested_unknown_fields_are_parse_errors() {
        let mut d = deployment("a");
        d.metadata.depends_on = vec![dep(Kind::Pod, "b")];
        let base: serde_json::Value = serde_json::from_str(&to_canonical_json(&d)).unwrap();
        // The untouched document parses, so each failure below is caused by
        // the one injected field.
        assert_eq!(from_json::<Deployment>(&base.to_string()).unwrap(), d);
        for ptr in [
            "/metadata",
            "/spec/template/spec/containers/0",
            "/metadata/dependsOn/0",
        ] {
            let mut v = base.clone();
            v.pointer_mut(ptr)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .insert("bogus".into(), 1.into());
            assert!(
                from_json::<Deployment>(&v.to_string()).is_err(),
                "unknown field under {ptr} must be rejected"
            );
        }
    }

    /// Assert that `doc` parses back to `expected`, and that inserting an unknown
    /// field into the object at each pointer makes parsing fail.
    fn assert_unknown_fields_rejected<T>(expected: &T, ptrs: &[&str])
    where
        T: Serialize + for<'de> Deserialize<'de> + PartialEq + fmt::Debug,
    {
        let base: serde_json::Value = serde_json::from_str(&to_canonical_json(expected)).unwrap();
        // The untouched document parses, so each failure below is caused by
        // the one injected field.
        assert_eq!(&from_json::<T>(&base.to_string()).unwrap(), expected);
        for ptr in ptrs {
            let mut v = base.clone();
            v.pointer_mut(ptr)
                .unwrap_or_else(|| panic!("pointer {ptr} does not exist in {base}"))
                .as_object_mut()
                .unwrap_or_else(|| panic!("{ptr} is not an object"))
                .insert("bogus".into(), 1.into());
            assert!(
                from_json::<T>(&v.to_string()).is_err(),
                "unknown field under {ptr:?} must be rejected"
            );
        }
    }

    #[test]
    fn every_resource_type_rejects_unknown_fields() {
        // Pod: spec, status, resources, and all three Probe variants (externally tagged,
        // so each variant body is its own object).
        let mut pod = Pod {
            metadata: meta("p"),
            spec: PodSpec {
                containers: vec![
                    Container {
                        resources: Resources {
                            cpu_millis: 100,
                            memory_bytes: 1 << 20,
                        },
                        readiness: Some(Probe::Http {
                            path: "/healthz".into(),
                            port: 80,
                            period_ms: None,
                            timeout_ms: None,
                            success_threshold: None,
                            failure_threshold: None,
                        }),
                        liveness: Some(Probe::Tcp {
                            port: 81,
                            period_ms: None,
                            timeout_ms: None,
                            success_threshold: None,
                            failure_threshold: None,
                        }),
                        ..container("a")
                    },
                    Container {
                        liveness: Some(Probe::Exec {
                            command: vec!["true".into()],
                            period_ms: None,
                            timeout_ms: None,
                            success_threshold: None,
                            failure_threshold: None,
                        }),
                        ..container("b")
                    },
                ],
                node_name: Some("n".into()),
                node_selector: labels(&[("disk", "ssd")]),
                volume_claims: vec!["data".into()],
                host_network: false,
                restart_policy: RestartPolicy::Always,
            },
            status: PodStatus {
                phase: PodPhase::Running,
                ready: true,
                container_statuses: vec![ContainerStatus {
                    name: "a".into(),
                    restart_count: 3,
                }],
                pod_ip: Some("10.42.1.5".into()),
            },
        };
        pod.metadata.depends_on = vec![dep(Kind::Node, "n")];
        assert_unknown_fields_rejected(
            &pod,
            &[
                "",
                "/metadata",
                "/metadata/dependsOn/0",
                "/spec",
                "/status",
                "/status/containerStatuses/0",
                "/spec/containers/0",
                "/spec/containers/0/resources",
                "/spec/containers/0/readiness/http",
                "/spec/containers/0/liveness/tcp",
                "/spec/containers/1/liveness/exec",
            ],
        );

        let node = Node {
            metadata: meta("n"),
            spec: NodeSpec {
                capacity: Resources {
                    cpu_millis: 4000,
                    memory_bytes: 1 << 30,
                },
                unschedulable: true,
            },
            status: NodeStatus {
                ready: true,
                log_address: None,
                pod_cidr: Some("10.42.1.0/24".into()),
                address: None,
                service_activity: Some(ServiceActivityReport {
                    reported_at_ms: 1,
                    services: [("web".to_string(), ServiceActivity::default())].into(),
                }),
                conditions: Some(NodeConditionsReport {
                    reported_at_ms: 1,
                    disk_error_since_ms: Some(1),
                    memory_pressure_since_ms: None,
                }),
            },
        };
        assert_unknown_fields_rejected(
            &node,
            &[
                "",
                "/metadata",
                "/spec",
                "/spec/capacity",
                "/status",
                "/status/serviceActivity",
                "/status/serviceActivity/services/web",
                "/status/conditions",
            ],
        );

        let mut dep_obj = deployment("d");
        dep_obj.status = DeploymentStatus {
            replicas: 2,
            ready_replicas: 1,
            rollback: Some(DeploymentRollbackStatus {
                template: dep_obj.spec.template.clone(),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_unknown_fields_rejected(
            &dep_obj,
            &[
                "",
                "/metadata",
                "/spec",
                "/spec/template",
                "/spec/template/spec",
                "/spec/template/spec/containers/0",
                "/spec/template/spec/containers/0/readiness/http",
                "/status",
                "/status/rollback",
                "/status/rollback/template",
            ],
        );

        assert_unknown_fields_rejected(&lease_obj("n"), &["", "/metadata", "/spec"]);
    }

    #[test]
    fn self_dependency_requires_the_same_kind() {
        let mut d = deployment("a");
        d.metadata.depends_on = vec![dep(Kind::Pod, "a")];
        assert_eq!(d.validate(), Ok(()), "Pod/a is not Deployment/a");
        d.metadata.depends_on = vec![dep(Kind::Deployment, "a")];
        assert_eq!(
            reasons(d.validate()),
            vec![("metadata.dependsOn[0]".into(), Reason::SelfDependency)]
        );
    }

    #[test]
    fn valid_objects_pass() {
        assert_eq!(deployment("api").validate(), Ok(()));
        let mut d = deployment("api");
        d.spec.replicas = 0;
        assert_eq!(
            d.validate(),
            Ok(()),
            "replicas = 0 is allowed (scale to zero)"
        );
    }

    #[test]
    fn dns_label_rules() {
        for ok in ["a", "a-b", "a1", "0", &"x".repeat(63)] {
            assert!(is_dns_label(ok), "{ok}");
        }
        for bad in ["", "-a", "a-", "A", "a_b", "a.b", "é", &"x".repeat(64)] {
            assert!(!is_dns_label(bad), "{bad}");
        }
    }

    #[test]
    fn deployment_errors_are_structured_and_all_reported() {
        let mut d = deployment("Bad_Name");
        d.spec.replicas = -1;
        d.spec.selector = labels(&[("app", "other")]);
        d.spec.template.spec.containers.push(container("main"));
        d.spec.template.spec.containers[1].image.clear();
        d.spec.template.spec.containers[0].readiness = Some(Probe::Http {
            path: "healthz".into(),
            port: 80,
            period_ms: None,
            timeout_ms: None,
            success_threshold: None,
            failure_threshold: None,
        });
        d.spec.template.spec.containers[0].liveness = Some(Probe::Tcp {
            port: 0,
            period_ms: None,
            timeout_ms: None,
            success_threshold: None,
            failure_threshold: None,
        });
        d.metadata.depends_on = vec![dep(Kind::Deployment, "Bad_Name")];
        let c = "spec.template.spec.containers";
        assert_eq!(
            reasons(d.validate()),
            vec![
                (
                    "metadata.name".into(),
                    Reason::InvalidName("Bad_Name".into())
                ),
                (
                    "metadata.dependsOn[0].name".into(),
                    Reason::InvalidName("Bad_Name".into())
                ),
                ("metadata.dependsOn[0]".into(), Reason::SelfDependency),
                ("spec.replicas".into(), Reason::Negative(-1)),
                (
                    "spec.selector".into(),
                    Reason::SelectorMismatch("app".into())
                ),
                (
                    format!("{c}[0].readiness"),
                    Reason::InvalidPath("healthz".into())
                ),
                (format!("{c}[0].liveness"), Reason::InvalidPort),
                (format!("{c}[1].name"), Reason::Duplicate("main".into())),
                (format!("{c}[1].image"), Reason::Empty),
            ]
        );
        assert!(d.validate().unwrap_err()[0]
            .to_string()
            .starts_with("metadata.name: "));
    }

    /// fleetr-api#81: objects stored before `scaleToZero` parse unchanged
    /// (absent = disabled), the block round-trips, and `wakeReplicas`
    /// defaults to 1.
    #[test]
    fn scale_to_zero_defaults_absent_and_round_trips() {
        let old = r#"{"replicas":2,"selector":{"app":"web"},"template":{"labels":{"app":"web"},"spec":{"containers":[]}}}"#;
        let spec: DeploymentSpec = serde_json::from_str(old).unwrap();
        assert_eq!(spec.scale_to_zero, None);
        assert!(serde_json::to_string(&spec)
            .unwrap()
            .contains(r#""scaleToZero":null"#));

        let opted: DeploymentSpec = serde_json::from_str(
            r#"{"replicas":3,"selector":{"app":"web"},"template":{"labels":{"app":"web"},"spec":{"containers":[]}},"scaleToZero":{"idleAfterSeconds":300}}"#,
        )
        .unwrap();
        assert_eq!(
            opted.scale_to_zero,
            Some(ScaleToZero {
                idle_after_seconds: 300,
                wake_replicas: 1,
            })
        );
        let json = serde_json::to_string(&opted).unwrap();
        assert!(json.contains(r#""scaleToZero":{"idleAfterSeconds":300,"wakeReplicas":1}"#));
        assert_eq!(
            serde_json::from_str::<DeploymentSpec>(&json).unwrap(),
            opted
        );
    }

    /// fleetr-ctrl#28: the scale-to-zero status fields default to
    /// `false`/`0`/`0`/`0` for objects stored before they existed, and
    /// round-trip under their camelCase names.
    #[test]
    fn scale_to_zero_status_defaults_and_round_trips() {
        let old: DeploymentStatus =
            serde_json::from_str(r#"{"replicas":0,"readyReplicas":0}"#).unwrap();
        assert_eq!(old, DeploymentStatus::default());
        let asleep = DeploymentStatus {
            scaled_to_zero: true,
            scaled_to_zero_since_ms: 1_000,
            ..Default::default()
        };
        let json = serde_json::to_string(&asleep).unwrap();
        assert!(
            json.contains(
                r#""scaledToZero":true,"scaledToZeroSinceMs":1000,"awakeSinceMs":0,"wakeReadySinceMs":0"#
            ),
            "{json}"
        );
        assert_eq!(
            serde_json::from_str::<DeploymentStatus>(&json).unwrap(),
            asleep
        );
    }

    /// fleetr-api#149: objects stored before `status.rollback` parse
    /// unchanged (absent = no tracked rollout), the block round-trips
    /// with every field under its camelCase name, and a partial block
    /// defaults the rest.
    #[test]
    fn rollback_status_defaults_absent_and_round_trips() {
        let old: DeploymentStatus =
            serde_json::from_str(r#"{"replicas":2,"readyReplicas":1}"#).unwrap();
        assert_eq!(old.rollback, None);
        assert!(serde_json::to_string(&old)
            .unwrap()
            .contains(r#""rollback":null"#));

        let mut d = deployment("web");
        let rollback = DeploymentRollbackStatus {
            create_revision: 10,
            template: d.spec.template.clone(),
            revision: 42,
            previous_revision: Some(7),
            previous_template: Some(PodTemplate {
                labels: labels(&[("app", "web")]),
                spec: PodSpec {
                    containers: vec![container("main")],
                    ..Default::default()
                },
            }),
            rolled_back: false,
            state_revision: Some(42),
            breach_times_ms: vec![1_000, 2_000],
            decided: true,
            action_emitted: false,
        };
        d.status.rollback = Some(rollback.clone());
        let json = serde_json::to_string(&d.status).unwrap();
        for field in [
            r#""createRevision":10"#,
            r#""revision":42"#,
            r#""previousRevision":7"#,
            r#""rolledBack":false"#,
            r#""stateRevision":42"#,
            r#""breachTimesMs":[1000,2000]"#,
            r#""decided":true"#,
            r#""actionEmitted":false"#,
        ] {
            assert!(json.contains(field), "{field} missing from {json}");
        }
        assert_eq!(
            serde_json::from_str::<DeploymentStatus>(&json).unwrap(),
            d.status
        );
        assert_eq!(d.validate(), Ok(()));

        let partial: DeploymentRollbackStatus =
            serde_json::from_str(r#"{"revision":42,"breachTimesMs":[1000]}"#).unwrap();
        assert_eq!(partial.revision, 42);
        assert_eq!(partial.breach_times_ms, vec![1_000]);
        assert_eq!(partial.previous_template, None);
        assert!(!partial.decided);
    }

    /// fleetr-api#149: nonsense rollback state is rejected with its
    /// `status.rollback.*` path -- an unbounded or out-of-order
    /// breach list, analysis state for another revision, and a
    /// recorded template that could not be restored as-is.
    #[test]
    fn rollback_status_validation_rejects_nonsense() {
        let mut d = deployment("web");
        let valid = DeploymentRollbackStatus {
            template: d.spec.template.clone(),
            revision: 42,
            state_revision: Some(42),
            breach_times_ms: vec![1_000; MAX_ROLLBACK_BREACH_TIMES],
            ..Default::default()
        };
        d.status.rollback = Some(valid.clone());
        assert_eq!(d.validate(), Ok(()), "the cap itself is allowed");

        let mut rb = valid.clone();
        rb.breach_times_ms.push(1_000);
        d.status.rollback = Some(rb);
        assert_eq!(
            reasons(d.validate()),
            vec![(
                "status.rollback.breachTimesMs".into(),
                Reason::OutOfRange {
                    min: 0,
                    max: MAX_ROLLBACK_BREACH_TIMES as u64,
                    actual: (MAX_ROLLBACK_BREACH_TIMES + 1) as u64,
                },
            )]
        );

        let mut rb = valid.clone();
        rb.breach_times_ms = vec![2_000, 1_000];
        d.status.rollback = Some(rb);
        assert_eq!(
            reasons(d.validate()),
            vec![(
                "status.rollback.breachTimesMs[1]".into(),
                Reason::OutOfRange {
                    min: 2_000,
                    max: u64::MAX,
                    actual: 1_000,
                },
            )]
        );

        let mut rb = valid.clone();
        rb.state_revision = Some(41);
        d.status.rollback = Some(rb);
        assert_eq!(
            reasons(d.validate()),
            vec![(
                "status.rollback.stateRevision".into(),
                Reason::OutOfRange {
                    min: 42,
                    max: 42,
                    actual: 41,
                },
            )]
        );

        // A previous template with no containers cannot be restored.
        let mut rb = valid;
        rb.previous_template = Some(PodTemplate::default());
        d.status.rollback = Some(rb);
        assert_eq!(
            reasons(d.validate()),
            vec![(
                "status.rollback.previousTemplate.spec.containers".into(),
                Reason::Empty,
            )]
        );
    }

    /// fleetr-api#81: bounds from docs/scale-to-zero.md section 1, each
    /// rejected with its `spec.scaleToZero.*` path; boundary values pass.
    #[test]
    fn scale_to_zero_validation_bounds() {
        let mut d = deployment("web"); // replicas: 2
        let check = |d: &Deployment| reasons(d.validate());
        d.spec.scale_to_zero = Some(ScaleToZero {
            idle_after_seconds: 5,
            wake_replicas: 2,
        });
        assert_eq!(check(&d), vec![]);
        d.spec.scale_to_zero.as_mut().unwrap().idle_after_seconds = 86_400;
        assert_eq!(check(&d), vec![]);

        for (idle, reason) in [
            (
                4,
                Reason::OutOfRange {
                    min: 5,
                    max: 86_400,
                    actual: 4,
                },
            ),
            (
                86_401,
                Reason::OutOfRange {
                    min: 5,
                    max: 86_400,
                    actual: 86_401,
                },
            ),
            (-1, Reason::Negative(-1)),
        ] {
            d.spec.scale_to_zero.as_mut().unwrap().idle_after_seconds = idle;
            assert_eq!(
                check(&d),
                vec![("spec.scaleToZero.idleAfterSeconds".into(), reason)],
                "idle={idle}"
            );
        }
        d.spec.scale_to_zero.as_mut().unwrap().idle_after_seconds = 300;
        for (wake, reason) in [
            (
                0,
                Reason::OutOfRange {
                    min: 1,
                    max: 2,
                    actual: 0,
                },
            ),
            (
                3,
                Reason::OutOfRange {
                    min: 1,
                    max: 2,
                    actual: 3,
                },
            ),
            (-1, Reason::Negative(-1)),
        ] {
            d.spec.scale_to_zero.as_mut().unwrap().wake_replicas = wake;
            assert_eq!(
                check(&d),
                vec![("spec.scaleToZero.wakeReplicas".into(), reason)],
                "wake={wake}"
            );
        }
        // No awake target: the block with replicas 0 is rejected, a plain
        // replicas 0 without the block is not.
        d.spec.scale_to_zero.as_mut().unwrap().wake_replicas = 1;
        d.spec.replicas = 0;
        assert_eq!(
            check(&d),
            vec![(
                "spec.scaleToZero".into(),
                Reason::OutOfRange {
                    min: 1,
                    max: MAX_REPLICAS,
                    actual: 0
                }
            )]
        );
        d.spec.scale_to_zero = None;
        assert_eq!(check(&d), vec![]);
    }

    /// fleetr-api#108: objects stored before `rollout` parse unchanged
    /// (absent = no analysis), and `rollout.analysis` round-trips.
    #[test]
    fn rollout_analysis_defaults_absent_and_round_trips() {
        let old = r#"{"replicas":2,"selector":{"app":"web"},"template":{"labels":{"app":"web"},"spec":{"containers":[]}}}"#;
        let spec: DeploymentSpec = serde_json::from_str(old).unwrap();
        assert_eq!(spec.rollout, None);
        assert!(serde_json::to_string(&spec)
            .unwrap()
            .contains(r#""rollout":null"#));

        let opted: DeploymentSpec = serde_json::from_str(
            r#"{"replicas":3,"selector":{"app":"web"},"template":{"labels":{"app":"web"},"spec":{"containers":[]}},"rollout":{"analysis":{"indicator":"errorRatio","threshold":0.05,"windowMs":60000,"minSamples":100}}}"#,
        )
        .unwrap();
        assert_eq!(
            opted.rollout,
            Some(RolloutSpec {
                analysis: Some(AnalysisSpec {
                    indicator: "errorRatio".into(),
                    threshold: 0.05,
                    window_ms: 60_000,
                    min_samples: 100,
                }),
            })
        );
        let json = serde_json::to_string(&opted).unwrap();
        assert!(json.contains(
            r#""rollout":{"analysis":{"indicator":"errorRatio","threshold":0.05,"windowMs":60000,"minSamples":100}}"#
        ));
        assert_eq!(
            serde_json::from_str::<DeploymentSpec>(&json).unwrap(),
            opted
        );
        // A rollout block without analysis is allowed and means no rule.
        let bare: DeploymentSpec = serde_json::from_str(
            r#"{"replicas":1,"selector":{"app":"web"},"template":{"labels":{"app":"web"},"spec":{"containers":[]}},"rollout":{}}"#,
        )
        .unwrap();
        assert_eq!(bare.rollout, Some(RolloutSpec { analysis: None }));
    }

    /// fleetr-api#108: each invalid analysis rule is rejected with its
    /// `spec.rollout.analysis.*` path; boundary values pass. Removing the
    /// validation block makes every rejection case fail.
    #[test]
    fn rollout_analysis_validation() {
        let mut d = deployment("web");
        let rule = AnalysisSpec {
            indicator: "errorRatio".into(),
            threshold: 0.05,
            window_ms: 1,
            min_samples: 1,
        };
        d.spec.rollout = Some(RolloutSpec {
            analysis: Some(rule.clone()),
        });
        assert_eq!(reasons(d.validate()), vec![]);
        // No rollout block at all also validates.
        d.spec.rollout = None;
        assert_eq!(reasons(d.validate()), vec![]);

        let cases: Vec<(AnalysisSpec, &str, Reason)> = vec![
            (
                AnalysisSpec {
                    indicator: String::new(),
                    ..rule.clone()
                },
                "spec.rollout.analysis.indicator",
                Reason::Empty,
            ),
            (
                AnalysisSpec {
                    threshold: f64::NAN,
                    ..rule.clone()
                },
                "spec.rollout.analysis.threshold",
                Reason::NotFinite,
            ),
            (
                AnalysisSpec {
                    threshold: f64::INFINITY,
                    ..rule.clone()
                },
                "spec.rollout.analysis.threshold",
                Reason::NotFinite,
            ),
            (
                AnalysisSpec {
                    threshold: f64::NEG_INFINITY,
                    ..rule.clone()
                },
                "spec.rollout.analysis.threshold",
                Reason::NotFinite,
            ),
            (
                AnalysisSpec {
                    window_ms: 0,
                    ..rule.clone()
                },
                "spec.rollout.analysis.windowMs",
                Reason::OutOfRange {
                    min: 1,
                    max: u64::MAX,
                    actual: 0,
                },
            ),
            (
                AnalysisSpec {
                    window_ms: -5,
                    ..rule.clone()
                },
                "spec.rollout.analysis.windowMs",
                Reason::Negative(-5),
            ),
            (
                AnalysisSpec {
                    min_samples: 0,
                    ..rule.clone()
                },
                "spec.rollout.analysis.minSamples",
                Reason::OutOfRange {
                    min: 1,
                    max: u64::MAX,
                    actual: 0,
                },
            ),
            (
                AnalysisSpec {
                    min_samples: -1,
                    ..rule.clone()
                },
                "spec.rollout.analysis.minSamples",
                Reason::Negative(-1),
            ),
        ];
        for (bad, path, reason) in cases {
            d.spec.rollout = Some(RolloutSpec {
                analysis: Some(bad),
            });
            assert_eq!(
                reasons(d.validate()),
                vec![(path.into(), reason)],
                "path={path}"
            );
        }
    }

    #[test]
    fn node_selector_json_round_trip() {
        let json = r#"{"containers":[],"nodeName":null,"nodeSelector":{"disk":"ssd","zone":"a"},"volumeClaims":[],"hostNetwork":false,"restartPolicy":"Always"}"#;
        let spec: PodSpec = serde_json::from_str(json).unwrap();
        assert_eq!(
            spec.node_selector,
            labels(&[("disk", "ssd"), ("zone", "a")])
        );
        assert_eq!(serde_json::to_string(&spec).unwrap(), json);
        // serde `default`: an absent field parses as empty. An empty selector is
        // serialized (fleetr-schema probes `Default` JSON to decide what is omittable).
        let bare: PodSpec = serde_json::from_str(r#"{"containers":[]}"#).unwrap();
        assert!(bare.node_selector.is_empty());
        assert!(serde_json::to_string(&bare)
            .unwrap()
            .contains(r#""nodeSelector":{}"#));
    }

    /// fleetr-runtime#28 companion: `hostNetwork` defaults to `false`
    /// (per-Pod netns) and round-trips when opted in.
    #[test]
    fn host_network_defaults_false_and_round_trips() {
        let bare: PodSpec = serde_json::from_str(r#"{"containers":[]}"#).unwrap();
        assert!(!bare.host_network);
        // Serialized even when false, like the other defaulted fields, so
        // the generated KCL schema keeps it omittable.
        assert!(serde_json::to_string(&bare)
            .unwrap()
            .contains(r#""hostNetwork":false"#));
        let opted: PodSpec =
            serde_json::from_str(r#"{"containers":[],"hostNetwork":true}"#).unwrap();
        assert!(opted.host_network);
        assert!(serde_json::to_string(&opted)
            .unwrap()
            .contains(r#""hostNetwork":true"#));
    }

    /// fleetr-agent#43: `restartPolicy` defaults to `Always`, each
    /// declared value round-trips and validates, and an unknown value
    /// is rejected at parse time (the enum is the validation).
    #[test]
    fn restart_policy_defaults_always_and_round_trips() {
        let bare: PodSpec = serde_json::from_str(r#"{"containers":[]}"#).unwrap();
        assert_eq!(bare.restart_policy, RestartPolicy::Always);
        assert!(serde_json::to_string(&bare)
            .unwrap()
            .contains(r#""restartPolicy":"Always""#));
        for (json, policy) in [
            ("Always", RestartPolicy::Always),
            ("OnFailure", RestartPolicy::OnFailure),
            ("Never", RestartPolicy::Never),
        ] {
            let spec: PodSpec =
                serde_json::from_str(&format!(r#"{{"containers":[],"restartPolicy":"{json}"}}"#))
                    .unwrap();
            assert_eq!(spec.restart_policy, policy);
            assert!(serde_json::to_string(&spec)
                .unwrap()
                .contains(&format!(r#""restartPolicy":"{json}""#)));
        }
        assert!(
            serde_json::from_str::<PodSpec>(r#"{"containers":[],"restartPolicy":"Sometimes"}"#)
                .is_err(),
            "unknown restartPolicy must not parse"
        );
        // The restart decision itself, per policy and exit code.
        assert!(RestartPolicy::Always.restarts_on_exit(0));
        assert!(RestartPolicy::Always.restarts_on_exit(1));
        assert!(!RestartPolicy::OnFailure.restarts_on_exit(0));
        assert!(RestartPolicy::OnFailure.restarts_on_exit(1));
        assert!(!RestartPolicy::Never.restarts_on_exit(0));
        assert!(!RestartPolicy::Never.restarts_on_exit(1));
    }

    #[test]
    fn node_selector_rejects_bad_key() {
        let mut pod = Pod {
            metadata: meta("p"),
            spec: PodSpec {
                containers: vec![container("c")],
                node_selector: labels(&[("Bad", "x"), ("ok", "y")]),
                ..Default::default()
            },
            status: Default::default(),
        };
        assert_eq!(
            reasons(pod.validate()),
            vec![(
                "spec.nodeSelector[Bad]".into(),
                Reason::InvalidName("Bad".into())
            )]
        );
        pod.spec.node_selector = labels(&[("ok", "y")]);
        assert!(pod.validate().is_ok());
        // The Deployment template path is validated too.
        let mut d = deployment("d");
        d.spec.template.spec.node_selector = labels(&[("Bad", "x")]);
        assert_eq!(
            reasons(d.validate()),
            vec![(
                "spec.template.spec.nodeSelector[Bad]".into(),
                Reason::InvalidName("Bad".into())
            )]
        );
    }

    #[test]
    fn pod_and_node_errors() {
        let pod = Pod {
            metadata: ObjectMeta {
                labels: labels(&[("Bad", "x")]),
                ..meta("p")
            },
            spec: PodSpec {
                containers: vec![],
                node_name: Some("".into()),
                ..Default::default()
            },
            status: Default::default(),
        };
        assert_eq!(
            reasons(pod.validate()),
            vec![
                (
                    "metadata.labels[Bad]".into(),
                    Reason::InvalidName("Bad".into())
                ),
                ("spec.containers".into(), Reason::Empty),
                ("spec.nodeName".into(), Reason::InvalidName("".into())),
            ]
        );
        let node = Node {
            metadata: meta("-n"),
            ..Default::default()
        };
        assert_eq!(
            reasons(node.validate()),
            vec![("metadata.name".into(), Reason::InvalidName("-n".into()))]
        );
        let mut d = deployment("d");
        d.spec.selector.clear();
        assert_eq!(
            reasons(d.validate()),
            vec![("spec.selector".into(), Reason::Empty)]
        );
    }

    fn with_deps(name: &str, deps: &[(Kind, &str)]) -> ObjectMeta {
        ObjectMeta {
            depends_on: deps.iter().map(|&(k, n)| dep(k, n)).collect(),
            ..meta(name)
        }
    }

    #[test]
    fn dependencies_dag_passes_including_diamond() {
        use Kind::*;
        let a = with_deps("a", &[(Deployment, "b"), (Deployment, "c")]);
        let b = with_deps("b", &[(Deployment, "d")]);
        let c = with_deps("c", &[(Deployment, "d"), (Pod, "d")]);
        let d = meta("d");
        let pd = meta("d");
        let objs = [
            (Deployment, &a),
            (Deployment, &b),
            (Deployment, &c),
            (Deployment, &d),
            (Pod, &pd),
        ];
        assert_eq!(validate_dependencies(objs), Ok(()));
    }

    #[test]
    fn dependencies_duplicate_identity_is_reported() {
        use Kind::*;
        let first = with_deps("a", &[(Pod, "zz")]);
        let second = meta("a");
        let errs = reasons(validate_dependencies([(Pod, &first), (Pod, &second)]));
        assert_eq!(
            errs,
            vec![
                ("Pod/a".into(), Reason::Duplicate("a".into())),
                (
                    "Pod/a.metadata.dependsOn[0]".into(),
                    Reason::UnknownReference {
                        kind: Pod,
                        name: "zz".into()
                    }
                ),
            ]
        );
        // Same name under a different kind is not a duplicate.
        let other = meta("a");
        assert_eq!(
            validate_dependencies([(Pod, &second), (Deployment, &other)]),
            Ok(())
        );
        // Order decides which copy wins: the dropped one is the later one.
        let errs = reasons(validate_dependencies([(Pod, &second), (Pod, &first)]));
        assert_eq!(errs, vec![("Pod/a".into(), Reason::Duplicate("a".into()))]);
    }

    #[test]
    fn dependencies_unknown_reference_includes_kind() {
        use Kind::*;
        let a = with_deps("a", &[(Pod, "b")]);
        let b = meta("b"); // a Deployment named b, not a Pod
        assert_eq!(
            reasons(validate_dependencies([(Deployment, &a), (Deployment, &b)])),
            vec![(
                "Deployment/a.metadata.dependsOn[0]".into(),
                Reason::UnknownReference {
                    kind: Pod,
                    name: "b".into()
                }
            )]
        );
    }

    #[test]
    fn dependencies_cycles_are_detected_with_path() {
        use Kind::*;
        // a -> b -> c -> a, plus an independent 2-cycle x <-> y, plus self-loop s.
        let a = with_deps("a", &[(Deployment, "b")]);
        let b = with_deps("b", &[(Deployment, "c")]);
        let c = with_deps("c", &[(Deployment, "a")]);
        let x = with_deps("x", &[(Pod, "y")]);
        let y = with_deps("y", &[(Deployment, "x")]);
        let s = with_deps("s", &[(Deployment, "s")]);
        let errs = reasons(validate_dependencies([
            (Deployment, &c),
            (Deployment, &b),
            (Deployment, &a),
            (Deployment, &x),
            (Pod, &y),
            (Deployment, &s),
        ]));
        let cyc = |v: &[&str]| Reason::Cycle(v.iter().map(|s| s.to_string()).collect());
        assert_eq!(
            errs,
            vec![
                // Kind order (Pod < Deployment) makes the DFS start at Pod/y.
                (
                    "Deployment/x.metadata.dependsOn[0]".into(),
                    cyc(&["Pod/y", "Deployment/x", "Pod/y"])
                ),
                (
                    "Deployment/c.metadata.dependsOn[0]".into(),
                    cyc(&[
                        "Deployment/a",
                        "Deployment/b",
                        "Deployment/c",
                        "Deployment/a"
                    ])
                ),
            ],
            "self-loops are left to validate()"
        );
    }

    #[test]
    fn dependencies_random_graphs_match_reachability_oracle() {
        // Deterministic xorshift; no external RNG dependency.
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut rnd = |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        for _ in 0..500 {
            let n = 1 + rnd(7) as usize;
            let names: Vec<String> = (0..n).map(|i| format!("n{i}")).collect();
            let mut adj = vec![vec![false; n]; n];
            let metas: Vec<ObjectMeta> = (0..n)
                .map(|i| {
                    let mut m = meta(&names[i]);
                    for j in 0..n {
                        if i != j && rnd(4) == 0 {
                            adj[i][j] = true;
                            m.depends_on.push(dep(Kind::Deployment, &names[j]));
                        }
                    }
                    m
                })
                .collect();
            // Oracle: transitive closure (Floyd-Warshall); cyclic iff some i reaches itself.
            let mut reach = adj.clone();
            for k in 0..n {
                for i in 0..n {
                    for j in 0..n {
                        reach[i][j] |= reach[i][k] && reach[k][j];
                    }
                }
            }
            let cyclic = (0..n).any(|i| reach[i][i]);
            let r = validate_dependencies(metas.iter().map(|m| (Kind::Deployment, m)));
            assert_eq!(r.is_err(), cyclic, "adj = {adj:?}");
            for e in r.err().unwrap_or_default() {
                let Reason::Cycle(path) = e.reason else {
                    panic!("unexpected {e}")
                };
                // Every reported cycle is a real closed walk along edges.
                assert_eq!(path.first(), path.last());
                for w in path.windows(2) {
                    let idx = |s: &str| {
                        names
                            .iter()
                            .position(|n| s == format!("Deployment/{n}"))
                            .unwrap()
                    };
                    assert!(adj[idx(&w[0])][idx(&w[1])], "{path:?}");
                }
            }
        }
    }

    fn lease_obj(name: &str) -> Lease {
        Lease {
            metadata: ObjectMeta {
                name: name.into(),
                ..Default::default()
            },
            spec: LeaseSpec { renew_time_ms: 1 },
        }
    }

    #[test]
    fn nothing_may_depend_on_a_lease_and_a_lease_depends_on_nothing() {
        let mut d = Deployment::default();
        d.metadata.name = "web".into();
        d.spec.selector.insert("a".into(), "b".into());
        d.spec.template.labels.insert("a".into(), "b".into());
        d.spec.template.spec.containers = vec![container("c")];
        d.metadata.depends_on = vec![dep(Kind::Lease, "n1")];
        assert_eq!(
            d.validate().unwrap_err(),
            vec![ValidationError {
                path: "metadata.dependsOn[0]".into(),
                reason: Reason::UnsupportedDependency
            }]
        );
        let mut p = Pod::default();
        p.metadata.name = "p".into();
        p.metadata.depends_on = vec![dep(Kind::Lease, "n1")];
        assert!(p
            .validate()
            .unwrap_err()
            .iter()
            .any(|v| v.reason == Reason::UnsupportedDependency));

        let mut l = lease_obj("n1");
        assert_eq!(l.validate(), Ok(()));
        l.metadata.depends_on = vec![dep(Kind::Node, "n1")];
        assert_eq!(
            l.validate().unwrap_err(),
            vec![ValidationError {
                path: "metadata.dependsOn[0]".into(),
                reason: Reason::UnsupportedDependency
            }]
        );
        // Self dependency is still reported with the Lease's own kind.
        l.metadata.depends_on = vec![dep(Kind::Lease, "n1")];
        let errs = l.validate().unwrap_err();
        assert!(errs.iter().any(|v| v.reason == Reason::SelfDependency));
        assert!(errs
            .iter()
            .any(|v| v.reason == Reason::UnsupportedDependency));
    }

    fn out_of_range(max: u64, actual: u64) -> Reason {
        Reason::OutOfRange {
            min: 0,
            max,
            actual,
        }
    }

    /// Each case builds a Deployment with one field at its cap (must validate) and one past it
    /// (must fail at exactly that path with the cap in the reason).
    #[test]
    fn deployment_caps_accept_the_cap_and_reject_one_past() {
        type Set = fn(&mut Deployment, usize);
        let cases: Vec<(&str, usize, Set)> = vec![
            ("spec.replicas", MAX_REPLICAS as usize, |d, n| {
                d.spec.replicas = n as i64
            }),
            ("spec.template.spec.containers", MAX_CONTAINERS, |d, n| {
                d.spec.template.spec.containers =
                    (0..n).map(|i| container(&format!("c{i}"))).collect()
            }),
            ("metadata.labels", MAX_MAP_ENTRIES, |d, n| {
                d.metadata.labels = (0..n).map(|i| (format!("k{i}"), "v".into())).collect()
            }),
            (
                "spec.template.spec.nodeSelector",
                MAX_MAP_ENTRIES,
                |d, n| {
                    d.spec.template.spec.node_selector =
                        (0..n).map(|i| (format!("k{i}"), "v".into())).collect()
                },
            ),
            ("metadata.dependsOn", MAX_DEPENDS_ON, |d, n| {
                d.metadata.depends_on = (0..n).map(|i| dep(Kind::Pod, &format!("p{i}"))).collect()
            }),
            (
                "spec.template.spec.volumeClaims",
                MAX_VOLUME_CLAIMS,
                |d, n| {
                    d.spec.template.spec.volume_claims = (0..n).map(|i| format!("c{i}")).collect()
                },
            ),
            (
                "spec.template.spec.containers[0].image",
                MAX_STRING_LEN,
                |d, n| d.spec.template.spec.containers[0].image = "x".repeat(n),
            ),
            (
                "spec.template.spec.containers[0].command",
                MAX_COMMAND_ARGS,
                |d, n| d.spec.template.spec.containers[0].command = vec!["a".into(); n],
            ),
            (
                "spec.template.spec.containers[0].command[0]",
                MAX_STRING_LEN,
                |d, n| d.spec.template.spec.containers[0].command = vec!["x".repeat(n)],
            ),
            (
                "spec.template.spec.containers[0].env",
                MAX_MAP_ENTRIES,
                |d, n| {
                    d.spec.template.spec.containers[0].env =
                        (0..n).map(|i| (format!("K{i}"), "v".into())).collect()
                },
            ),
            (
                "spec.template.spec.containers[0].env[K]",
                MAX_STRING_LEN,
                |d, n| {
                    d.spec.template.spec.containers[0].env =
                        BTreeMap::from([("K".to_string(), "x".repeat(n))])
                },
            ),
            (
                "spec.template.spec.containers[0].readiness",
                MAX_COMMAND_ARGS,
                |d, n| {
                    d.spec.template.spec.containers[0].readiness = Some(Probe::Exec {
                        command: vec!["a".into(); n],
                        period_ms: None,
                        timeout_ms: None,
                        success_threshold: None,
                        failure_threshold: None,
                    })
                },
            ),
            (
                "spec.template.spec.containers[0].liveness",
                MAX_STRING_LEN,
                |d, n| {
                    d.spec.template.spec.containers[0].liveness = Some(Probe::Http {
                        path: format!("/{}", "x".repeat(n - 1)),
                        port: 80,
                        period_ms: None,
                        timeout_ms: None,
                        success_threshold: None,
                        failure_threshold: None,
                    })
                },
            ),
            (
                "spec.template.spec.containers[0].resources.cpuMillis",
                MAX_CPU_MILLIS as usize,
                |d, n| d.spec.template.spec.containers[0].resources.cpu_millis = n as u64,
            ),
            (
                "spec.template.spec.containers[0].resources.memoryBytes",
                MAX_BYTES as usize,
                |d, n| d.spec.template.spec.containers[0].resources.memory_bytes = n as u64,
            ),
            ("spec.selector[app]", MAX_STRING_LEN, |d, n| {
                d.spec.selector = BTreeMap::from([("app".to_string(), "x".repeat(n))]);
                d.spec.template.labels = d.spec.selector.clone();
            }),
        ];
        for (path, cap, set) in cases {
            let mut ok = deployment("api");
            set(&mut ok, cap);
            let got = reasons(ok.validate());
            assert!(
                !got.iter()
                    .any(|(p, r)| p == path && matches!(r, Reason::OutOfRange { .. })),
                "{path}: the cap itself must be accepted, got {got:?}"
            );
            let mut over = deployment("api");
            set(&mut over, cap + 1);
            let got = reasons(over.validate());
            assert!(
                got.contains(&(path.to_string(), out_of_range(cap as u64, cap as u64 + 1))),
                "{path}: cap+1 must be rejected with the cap, got {got:?}"
            );
        }
    }

    #[test]
    fn replicas_a_trillion_is_rejected_and_a_normal_deployment_still_validates() {
        let mut d = deployment("api");
        d.spec.replicas = 1_000_000_000_000;
        assert_eq!(
            reasons(d.validate()),
            vec![(
                "spec.replicas".into(),
                out_of_range(MAX_REPLICAS, 1_000_000_000_000)
            )]
        );
        assert_eq!(deployment("api").validate(), Ok(()));
        let mut d = deployment("api");
        d.spec.replicas = MAX_REPLICAS as i64;
        assert_eq!(d.validate(), Ok(()));
    }

    #[test]
    fn node_volume_and_claim_size_caps() {
        let mut n = Node {
            metadata: meta("n1"),
            ..Default::default()
        };
        n.spec.capacity = Resources {
            cpu_millis: MAX_CPU_MILLIS,
            memory_bytes: MAX_BYTES,
        };
        assert_eq!(n.validate(), Ok(()));
        n.spec.capacity.cpu_millis += 1;
        n.spec.capacity.memory_bytes += 1;
        assert_eq!(
            reasons(n.validate()),
            vec![
                (
                    "spec.capacity.cpuMillis".into(),
                    out_of_range(MAX_CPU_MILLIS, MAX_CPU_MILLIS + 1)
                ),
                (
                    "spec.capacity.memoryBytes".into(),
                    out_of_range(MAX_BYTES, MAX_BYTES + 1)
                ),
            ]
        );

        let mut v = volume("v1");
        v.spec.size_bytes = MAX_BYTES;
        assert_eq!(v.validate(), Ok(()));
        v.spec.size_bytes = MAX_BYTES + 1;
        assert_eq!(
            reasons(v.validate()),
            vec![(
                "spec.sizeBytes".into(),
                out_of_range(MAX_BYTES, MAX_BYTES + 1)
            )]
        );

        let mut c = claim("c1");
        c.spec.size_bytes = MAX_BYTES;
        assert_eq!(c.validate(), Ok(()));
        c.spec.size_bytes = u64::MAX;
        assert_eq!(
            reasons(c.validate()),
            vec![("spec.sizeBytes".into(), out_of_range(MAX_BYTES, u64::MAX))]
        );
    }
}
