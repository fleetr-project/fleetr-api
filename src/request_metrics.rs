//! Bounded control-plane request counters (fleetr-api#147).
//!
//! The HTTP server records every request it answers here, keyed by route
//! *template* (for example `GET /v1/{kind}/{name}`), never by the concrete
//! path, so label cardinality is bounded by the route table: at most one
//! entry per template in `http::route_template`, plus the single
//! `unmatched` entry. Object names, kinds, query strings and unknown paths
//! therefore cannot grow the map.
//!
//! This module is the sans-IO counting core: it takes
//! route/status/duration triples and does no clock, socket or file access,
//! so it is unit-testable without a server. The monotonic clock is read at
//! the server boundary in `http`.
//!
//! There is deliberately no route serving these counters and no dependency
//! on fleetr-metrics: the integration binary polls
//! [`Server::request_metrics`](crate::http::Server::request_metrics) and
//! ingests the snapshot into the metrics store (follow-up in the
//! integration repo), the same host-installed pattern as the log/metrics
//! fetchers. Counters only increase for the life of the process and
//! survive connection churn; a restart resets them, so an ingester must
//! treat a decrease as a reset, as with any process counter.

use std::collections::BTreeMap;
use std::time::Duration;

/// Route key for every request that matches no route template.
pub const UNMATCHED_ROUTE: &str = "unmatched";

/// Upper bounds of the fixed latency histogram buckets, ascending. A
/// duration lands in the first bucket whose bound it does not exceed, so
/// a duration exactly on a bound lands in that bound's bucket; anything
/// above the last bound lands in the final, unbounded bucket. Bucket
/// counts are per-bucket (not cumulative) and sum to the route's request
/// count.
pub const LATENCY_BUCKET_BOUNDS: &[Duration] = &[
    Duration::from_millis(1),
    Duration::from_millis(5),
    Duration::from_millis(10),
    Duration::from_millis(25),
    Duration::from_millis(50),
    Duration::from_millis(100),
    Duration::from_millis(250),
    Duration::from_millis(500),
    Duration::from_secs(1),
    Duration::from_secs(5),
];

/// One latency histogram bucket of a [`RouteMetrics`] snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LatencyBucket {
    /// Inclusive upper bound of the bucket; `None` is the final
    /// unbounded (`+inf`) bucket.
    pub upper_bound: Option<Duration>,
    /// Requests whose latency fell in this bucket (not cumulative).
    pub count: u64,
}

/// Counters for one route template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteMetrics {
    /// Route template, e.g. `GET /v1/{kind}/{name}`, or
    /// [`UNMATCHED_ROUTE`].
    pub route: String,
    /// Every answered request on this route, all status classes.
    pub total: u64,
    /// Answers with a 2xx status.
    pub status_2xx: u64,
    /// Answers with a 4xx status (auth/RBAC denials, bad requests,
    /// conflicts, not-found, ...).
    pub status_4xx: u64,
    /// Answers with a 5xx status.
    pub status_5xx: u64,
    /// Answers with any other status class (1xx/3xx); the server does
    /// not emit these today, but the core counts rather than drops them
    /// so `total` always equals the sum of the classes.
    pub status_other: u64,
    /// Requests in the latency summary; always equals `total`.
    pub latency_count: u64,
    /// Sum of observed latencies, for a mean of
    /// `latency_sum / latency_count`.
    pub latency_sum: Duration,
    /// Fixed-bucket histogram: one bucket per
    /// [`LATENCY_BUCKET_BOUNDS`] entry plus the unbounded bucket, in
    /// bound order. Counts sum to `latency_count`.
    pub latency_buckets: Vec<LatencyBucket>,
}

impl RouteMetrics {
    /// Error answers: 4xx plus 5xx.
    pub fn errors(&self) -> u64 {
        self.status_4xx.saturating_add(self.status_5xx)
    }
}

/// An owned snapshot of every route's counters, sorted by route
/// template. Stable across calls while no traffic arrives.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequestMetrics {
    pub routes: Vec<RouteMetrics>,
}

impl RequestMetrics {
    /// The counters for one route template, if any request hit it.
    pub fn route(&self, route: &str) -> Option<&RouteMetrics> {
        self.routes.iter().find(|r| r.route == route)
    }

    /// Every answered request across all routes.
    pub fn total(&self) -> u64 {
        self.routes
            .iter()
            .fold(0u64, |acc, r| acc.saturating_add(r.total))
    }
}

#[derive(Default)]
struct RouteState {
    total: u64,
    status_2xx: u64,
    status_4xx: u64,
    status_5xx: u64,
    status_other: u64,
    latency_sum: Duration,
    buckets: Vec<u64>,
}

/// The counting core. The server holds one behind a mutex and feeds it
/// one triple per answered request.
#[derive(Default)]
pub(crate) struct RequestRecorder {
    routes: BTreeMap<String, RouteState>,
}

impl RequestRecorder {
    /// Count one answered request. `route` must be a route template (or
    /// [`UNMATCHED_ROUTE`]), never a concrete path; the caller in `http`
    /// owns that mapping, which is what bounds the map's size.
    pub(crate) fn record(&mut self, route: &str, status: u16, latency: Duration) {
        let state = self
            .routes
            .entry(route.to_string())
            .or_insert_with(|| RouteState {
                buckets: vec![0; LATENCY_BUCKET_BOUNDS.len() + 1],
                ..RouteState::default()
            });
        state.total = state.total.saturating_add(1);
        let class = match status {
            200..=299 => &mut state.status_2xx,
            400..=499 => &mut state.status_4xx,
            500..=599 => &mut state.status_5xx,
            _ => &mut state.status_other,
        };
        *class = class.saturating_add(1);
        state.latency_sum = state.latency_sum.saturating_add(latency);
        let bucket = LATENCY_BUCKET_BOUNDS
            .iter()
            .position(|bound| latency <= *bound)
            .unwrap_or(LATENCY_BUCKET_BOUNDS.len());
        state.buckets[bucket] = state.buckets[bucket].saturating_add(1);
    }

    /// Owned, sorted snapshot; the `BTreeMap` key order is the sort.
    pub(crate) fn snapshot(&self) -> RequestMetrics {
        RequestMetrics {
            routes: self
                .routes
                .iter()
                .map(|(route, s)| RouteMetrics {
                    route: route.clone(),
                    total: s.total,
                    status_2xx: s.status_2xx,
                    status_4xx: s.status_4xx,
                    status_5xx: s.status_5xx,
                    status_other: s.status_other,
                    latency_count: s.total,
                    latency_sum: s.latency_sum,
                    latency_buckets: LATENCY_BUCKET_BOUNDS
                        .iter()
                        .map(|bound| Some(*bound))
                        .chain([None])
                        .zip(&s.buckets)
                        .map(|(upper_bound, count)| LatencyBucket {
                            upper_bound,
                            count: *count,
                        })
                        .collect(),
                })
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn counts_by_route_and_status_class() {
        let mut rec = RequestRecorder::default();
        rec.record("GET /v1/{kind}/{name}", 200, ms(2));
        rec.record("GET /v1/{kind}/{name}", 404, ms(1));
        rec.record("GET /v1/{kind}/{name}", 403, ms(1));
        rec.record("POST /v1/{kind}", 201, ms(3));
        rec.record("POST /v1/{kind}", 500, ms(3));
        rec.record(UNMATCHED_ROUTE, 400, ms(1));
        let snap = rec.snapshot();
        assert_eq!(snap.total(), 6);
        let get = snap.route("GET /v1/{kind}/{name}").unwrap();
        assert_eq!(
            (get.total, get.status_2xx, get.status_4xx, get.status_5xx),
            (3, 1, 2, 0)
        );
        assert_eq!(get.errors(), 2);
        let post = snap.route("POST /v1/{kind}").unwrap();
        assert_eq!((post.total, post.status_2xx, post.status_5xx), (2, 1, 1));
        assert_eq!(snap.route(UNMATCHED_ROUTE).unwrap().status_4xx, 1);
        // Every route's classes sum to its total.
        for r in &snap.routes {
            assert_eq!(
                r.total,
                r.status_2xx + r.status_4xx + r.status_5xx + r.status_other,
                "{}",
                r.route
            );
        }
    }

    #[test]
    fn histogram_buckets_sum_to_count_and_bound_is_inclusive() {
        let mut rec = RequestRecorder::default();
        // Exactly on the 10ms bound: documented to land in the 10ms bucket.
        rec.record("GET /healthz", 200, ms(10));
        rec.record("GET /healthz", 200, ms(11));
        rec.record("GET /healthz", 200, Duration::from_secs(60));
        rec.record("GET /healthz", 200, Duration::ZERO);
        let snap = rec.snapshot();
        let r = snap.route("GET /healthz").unwrap();
        assert_eq!(r.latency_count, 4);
        assert_eq!(r.latency_sum, ms(10) + ms(11) + Duration::from_secs(60));
        assert_eq!(
            r.latency_buckets.iter().map(|b| b.count).sum::<u64>(),
            r.latency_count
        );
        let bucket = |bound: Option<Duration>| {
            r.latency_buckets
                .iter()
                .find(|b| b.upper_bound == bound)
                .unwrap()
                .count
        };
        assert_eq!(bucket(Some(ms(1))), 1, "zero latency");
        assert_eq!(bucket(Some(ms(10))), 1, "exactly on the bound");
        assert_eq!(bucket(Some(ms(25))), 1, "11ms falls past 10ms");
        assert_eq!(bucket(None), 1, "above the last bound");
        assert_eq!(r.latency_buckets.len(), LATENCY_BUCKET_BOUNDS.len() + 1);
    }

    #[test]
    fn snapshot_is_sorted_and_stable_without_traffic() {
        let mut rec = RequestRecorder::default();
        assert_eq!(rec.snapshot(), RequestMetrics::default());
        rec.record("POST /v1/{kind}", 201, ms(1));
        rec.record("GET /healthz", 200, ms(1));
        rec.record(UNMATCHED_ROUTE, 400, ms(1));
        let first = rec.snapshot();
        let names: Vec<&str> = first.routes.iter().map(|r| r.route.as_str()).collect();
        assert_eq!(names, ["GET /healthz", "POST /v1/{kind}", "unmatched"]);
        assert_eq!(first, rec.snapshot(), "no traffic, same snapshot");
    }
}
