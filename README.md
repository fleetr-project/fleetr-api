# fleetr-api

API server: revision-based watch, optimistic concurrency, follower-to-leader write forwarding, audit metadata.

Part of [fleetr](https://github.com/fleetr-project/fleetr). Goals, rules and the task queue live in the integration repo:
[GOAL.md](https://github.com/fleetr-project/fleetr/blob/main/GOAL.md), [RULES.md](https://github.com/fleetr-project/fleetr/blob/main/RULES.md), [Issues](https://github.com/fleetr-project/fleetr/issues).

Run the quality gate with `bash scripts/check.sh`.

## Status
- `cluster::Member`: sans-IO API member over a fleetr-store `Replica`. Followers forward writes to the leader and re-send them to whoever leads after `RETRY_TICKS` without a reply. Every write is a CAS on the version it replaces, so `(key, expected version)` is its idempotency key: a re-proposed copy cannot apply twice, and its conflict is resolved against the store history to the original revision. `Member::read` returns a revision confirmed by Raft ReadIndex, so a deposed leader cannot serve a stale linearizable read.
- Tests: `tests/cluster.rs` kills the leader at random points of follower-submitted writes (100 seeds; every write acknowledged and applied exactly once), checks that a partitioned old leader serves no linearizable read until healed, and runs random partitions, drops and crashes with concurrent writers and readers (60 seeds; reads never go back, every write answer matches the history).
