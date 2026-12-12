//! Transport-independent API layer over the MVCC store.
//!
//! Sans-IO: every method is a pure call on in-memory state; transports (HTTP, Raft
//! forwarding) wrap it later. Objects are stored as canonical JSON under `Kind/name`.
//! An object's `resourceVersion` is the store revision of its last write, and every
//! write is a store CAS on that revision (optimistic concurrency).
//!
//! Every write appends one [`Event`] carrying the audit metadata, so the event log
//! revisions equal the store write revisions one to one. A watch is a cursor into
//! that log: it replays history after its start revision, then follows new writes
//! on each [`Api::poll`]. Compaction trims the log with the store; a cursor that
//! falls behind the compacted revision gets [`Error::TooOld`] and must re-list.

use crate::types::{
    from_json, to_canonical_json, Deployment, Kind, Node, ObjectMeta, Pod, ValidationError,
};
use fleetr_store::{AuditQuery, AuditRecord, Command, Error as StoreError, Revision, Store};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::VecDeque;

/// A stored resource type.
pub trait Resource: Serialize + DeserializeOwned {
    const KIND: Kind;
    fn meta(&self) -> &ObjectMeta;
    fn meta_mut(&mut self) -> &mut ObjectMeta;
    fn check(&self) -> Result<(), Vec<ValidationError>>;
}

macro_rules! resource {
    ($t:ty, $k:expr) => {
        impl Resource for $t {
            const KIND: Kind = $k;
            fn meta(&self) -> &ObjectMeta {
                &self.metadata
            }
            fn meta_mut(&mut self) -> &mut ObjectMeta {
                &mut self.metadata
            }
            fn check(&self) -> Result<(), Vec<ValidationError>> {
                self.validate()
            }
        }
    };
}
resource!(Node, Kind::Node);
resource!(Pod, Kind::Pod);
resource!(Deployment, Kind::Deployment);

/// Who made a write and why. Stored with the write's event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Audit {
    pub actor: String,
    pub reason: Option<String>,
}

impl Audit {
    pub fn new(actor: &str, reason: Option<&str>) -> Self {
        Self {
            actor: actor.to_string(),
            reason: reason.map(str::to_string),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EventType {
    Put,
    Delete,
}

/// One write, as seen by watchers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub rev: Revision,
    pub kind: Kind,
    pub name: String,
    pub event_type: EventType,
    /// Canonical JSON with `resourceVersion == rev`; `None` for deletes.
    pub object: Option<String>,
    pub audit: Audit,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Error {
    NotFound,
    AlreadyExists,
    /// resourceVersion mismatch; `actual` is the stored object's current version.
    Conflict {
        actual: Revision,
    },
    Invalid(Vec<ValidationError>),
    /// Audit metadata must name an actor.
    MissingActor,
    /// The revision was compacted away; re-list at or after `compacted`.
    TooOld {
        compacted: Revision,
    },
    FutureRevision {
        current: Revision,
    },
    /// A stored value failed to parse (a bug, never expected).
    Corrupt(String),
}

impl From<StoreError> for Error {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::Compacted { compacted } => Error::TooOld { compacted },
            StoreError::FutureRevision { current } => Error::FutureRevision { current },
            StoreError::CasConflict { actual } => Error::Conflict { actual },
        }
    }
}

/// A watch cursor: events after `last` are still to be delivered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Watch {
    pub kind: Option<Kind>,
    /// Last revision delivered (or the start revision).
    pub last: Revision,
}

#[derive(Debug, Default, Clone)]
pub struct Api {
    store: Store,
    // shortcut: event log duplicates the store's history in memory; replace with a
    // store-level "changes since rev" read if memory matters.
    events: VecDeque<Event>,
    /// Wall-clock ms stamped on the next writes (see [`Api::set_time`]).
    now_ms: u64,
}

pub(crate) fn key(kind: Kind, name: &str) -> Vec<u8> {
    format!("{kind:?}/{name}").into_bytes()
}

fn decode<T: Resource>(value: &[u8], rev: Revision) -> Result<T, Error> {
    let s = std::str::from_utf8(value).map_err(|e| Error::Corrupt(e.to_string()))?;
    let mut obj: T = from_json(s).map_err(|e| Error::Corrupt(e.to_string()))?;
    obj.meta_mut().resource_version = rev;
    Ok(obj)
}

impl Api {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn current_revision(&self) -> Revision {
        self.store.current_revision()
    }

    pub fn compacted_revision(&self) -> Revision {
        self.store.compacted_revision()
    }

    /// Set the wall-clock time (ms since the Unix epoch) stamped on following writes; the
    /// host reads its clock, so the Api stays sans-IO. Enables [`Api::revision_at_time`].
    pub fn set_time(&mut self, now_ms: u64) {
        self.now_ms = now_ms;
    }

    /// The revision that was current at wall-clock time `at_ms` (0 before the first write).
    pub fn revision_at_time(&self, at_ms: u64) -> Result<Revision, Error> {
        Ok(self.store.revision_at_time(at_ms)?)
    }

    /// Audit records of the writes matching `q`, in revision order.
    // shortcut: no audit segment, so records of compacted revisions are lost; fleetr-api#9
    // moves the Api onto the store's replicated history.
    pub fn audit(&self, q: &AuditQuery) -> Vec<AuditRecord> {
        self.store.audit(&[], q)
    }

    /// Create a new object; fails with `AlreadyExists` if the name is taken.
    pub fn create<T: Resource>(&mut self, obj: T, audit: Audit) -> Result<T, Error> {
        self.write(obj, 0, audit).map_err(|e| match e {
            Error::Conflict { .. } => Error::AlreadyExists,
            e => e,
        })
    }

    /// Replace an object; `obj.metadata.resourceVersion` must equal the stored version.
    pub fn update<T: Resource>(&mut self, obj: T, audit: Audit) -> Result<T, Error> {
        let expected = obj.meta().resource_version;
        if expected == 0 {
            // 0 would mean "must not exist" to the store; an update needs an existing object.
            let actual = self.mod_rev(T::KIND, &obj.meta().name)?;
            return Err(Error::Conflict { actual });
        }
        self.write(obj, expected, audit).map_err(|e| match e {
            Error::Conflict { actual: 0 } => Error::NotFound,
            e => e,
        })
    }

    /// Delete an object, optionally only if it is still at `expected` version.
    pub fn delete<T: Resource>(
        &mut self,
        name: &str,
        expected: Option<Revision>,
        audit: Audit,
    ) -> Result<Revision, Error> {
        check_audit(&audit)?;
        let actual = self.mod_rev(T::KIND, name)?;
        let expected = expected.unwrap_or(actual);
        if expected != actual {
            return Err(Error::Conflict { actual });
        }
        let rev = self.apply_write(
            Command::Cas {
                key: key(T::KIND, name),
                expected_mod_rev: expected,
                value: None,
            },
            &audit,
        )?;
        self.record(T::KIND, name, EventType::Delete, None, audit);
        Ok(rev)
    }

    /// Read one object at `at` (latest when `None`).
    pub fn get<T: Resource>(&self, name: &str, at: Option<Revision>) -> Result<T, Error> {
        let kv = self
            .store
            .get(&key(T::KIND, name), at)?
            .ok_or(Error::NotFound)?;
        decode(&kv.value, kv.mod_rev)
    }

    /// All objects of `T`'s kind at `at` (latest when `None`), in name order, plus the
    /// revision they were read at (start a watch from it to follow changes).
    pub fn list<T: Resource>(&self, at: Option<Revision>) -> Result<(Vec<T>, Revision), Error> {
        let rev = at.unwrap_or(self.current_revision());
        let start = key(T::KIND, "");
        let mut end = start.clone();
        // `Kind/` -> `Kind0`: the first key after every `Kind/...` key.
        *end.last_mut().expect("prefix is non-empty") += 1;
        let objs = self
            .store
            .range(&start, &end, Some(rev))?
            .iter()
            .map(|kv| decode(&kv.value, kv.mod_rev))
            .collect::<Result<_, _>>()?;
        Ok((objs, rev))
    }

    /// Drop history before `rev`: reads and watches from older revisions get `TooOld`.
    pub fn compact(&mut self, rev: Revision) -> Result<(), Error> {
        self.store.apply(Command::Compact { rev })?;
        // A watch from `rev` needs only events after it.
        while self.events.front().is_some_and(|e| e.rev <= rev) {
            self.events.pop_front();
        }
        Ok(())
    }

    /// Start a watch that delivers every write after `from_rev` (of `kind`, or all kinds).
    pub fn watch(&self, kind: Option<Kind>, from_rev: Revision) -> Result<Watch, Error> {
        self.check_watch_rev(from_rev)?;
        Ok(Watch {
            kind,
            last: from_rev,
        })
    }

    /// Deliver events after the cursor and advance it to the current revision.
    pub fn poll(&self, w: &mut Watch) -> Result<Vec<Event>, Error> {
        self.check_watch_rev(w.last)?;
        let start = self.events.partition_point(|e| e.rev <= w.last);
        let out = self
            .events
            .range(start..)
            .filter(|e| w.kind.is_none_or(|k| k == e.kind))
            .cloned()
            .collect();
        w.last = self.current_revision();
        Ok(out)
    }

    fn check_watch_rev(&self, rev: Revision) -> Result<(), Error> {
        if rev < self.compacted_revision() {
            return Err(Error::TooOld {
                compacted: self.compacted_revision(),
            });
        }
        if rev > self.current_revision() {
            return Err(Error::FutureRevision {
                current: self.current_revision(),
            });
        }
        Ok(())
    }

    /// Current version of an object; `NotFound` if absent.
    fn mod_rev(&self, kind: Kind, name: &str) -> Result<Revision, Error> {
        Ok(self
            .store
            .get(&key(kind, name), None)?
            .ok_or(Error::NotFound)?
            .mod_rev)
    }

    fn write<T: Resource>(
        &mut self,
        mut obj: T,
        expected: Revision,
        audit: Audit,
    ) -> Result<T, Error> {
        check_audit(&audit)?;
        obj.check().map_err(Error::Invalid)?;
        // Stored with version 0 so the bytes do not depend on the revision they land at.
        obj.meta_mut().resource_version = 0;
        let name = obj.meta().name.clone();
        let rev = self.apply_write(
            Command::Cas {
                key: key(T::KIND, &name),
                expected_mod_rev: expected,
                value: Some(to_canonical_json(&obj).into_bytes()),
            },
            &audit,
        )?;
        obj.meta_mut().resource_version = rev;
        let json = to_canonical_json(&obj);
        self.record(T::KIND, &name, EventType::Put, Some(json), audit);
        Ok(obj)
    }

    /// Apply a write stamped with the host time and the audit metadata.
    fn apply_write(&mut self, cmd: Command, audit: &Audit) -> Result<Revision, Error> {
        Ok(self.store.apply(Command::Audited {
            actor: audit.actor.clone(),
            reason: audit.reason.clone(),
            cmd: Box::new(Command::Stamped {
                at_ms: self.now_ms,
                cmd: Box::new(cmd),
            }),
        })?)
    }

    fn record(
        &mut self,
        kind: Kind,
        name: &str,
        event_type: EventType,
        object: Option<String>,
        audit: Audit,
    ) {
        self.events.push_back(Event {
            rev: self.current_revision(),
            kind,
            name: name.to_string(),
            event_type,
            object,
            audit,
        });
    }
}

pub(crate) fn check_audit(a: &Audit) -> Result<(), Error> {
    if a.actor.trim().is_empty() {
        return Err(Error::MissingActor);
    }
    Ok(())
}
