//! `--metrics.otlp <url>`: the `/metrics` page exported over OTLP/HTTP JSON to `/v1/metrics`.
//!
//! A thread renders the same snapshot as `/metrics` (so `--metrics.categories` applies) every
//! `--metrics.otlp.interval` seconds, converts the text to OTLP and posts it. Counters become
//! monotonic cumulative sums; every other series becomes a gauge (histogram `_bucket`, `_sum`
//! and `_count` series are exported as plain gauges). One request at a time; a failure is
//! logged at debug level and never blocks the node.

use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicBool, Ordering::SeqCst},
        Arc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use serde_json::{json, Value};

use super::{
    metrics::{encode, MetricsSource},
    otlp::{now_unix_nano, post},
    wire,
};
use crate::lifecycle::{Service, ServiceError};

/// `http://` or `https://`, no userinfo. An empty path becomes `/v1/metrics`.
pub fn parse_url(url: &str) -> Result<wire::Target, String> {
    wire::parse_target(url, ["https", "http"], "/v1/metrics")
        .map_err(|e| format!("metrics.otlp: {e}"))
}

type Sample<'a> = (&'a str, Vec<(String, String)>, f64);

/// `name{a="b",c="d"} 1.5` -> (name, labels, value). Comment and malformed lines give `None`.
fn sample(line: &str) -> Option<Sample<'_>> {
    let (head, val) = line.rsplit_once(' ')?;
    let val: f64 = val.parse().ok()?;
    let Some((name, rest)) = head.split_once('{') else {
        return Some((head, Vec::new(), val));
    };
    let mut labels = Vec::new();
    let mut s = rest.strip_suffix('}')?;
    while !s.is_empty() {
        let (k, r) = s.split_once("=\"")?;
        let mut v = String::new();
        let mut chars = r.char_indices();
        let end = loop {
            match chars.next()? {
                (i, '"') => break i,
                (_, '\\') => match chars.next()?.1 {
                    'n' => v.push('\n'),
                    c => v.push(c),
                },
                (_, c) => v.push(c),
            }
        };
        labels.push((k.trim_start_matches(',').to_owned(), v));
        s = r[end + 1..].trim_start_matches(',');
    }
    Some((name, labels, val))
}

/// The OTLP JSON body for one Prometheus text page.
pub fn body(text: &str, now: u128) -> String {
    let mut counters = std::collections::BTreeSet::new();
    let mut points: BTreeMap<&str, Vec<Value>> = BTreeMap::new();
    for line in text.lines() {
        if let Some(t) = line.strip_prefix("# TYPE ") {
            if let Some((n, "counter")) = t.split_once(' ') {
                counters.insert(n);
            }
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        if let Some((name, labels, v)) = sample(line) {
            let attrs: Vec<Value> = labels
                .iter()
                .map(|(k, v)| json!({"key": k, "value": {"stringValue": v}}))
                .collect();
            points
                .entry(name)
                .or_default()
                .push(json!({"attributes": attrs, "timeUnixNano": now.to_string(), "asDouble": v}));
        }
    }
    let metrics: Vec<Value> = points
        .into_iter()
        .map(|(n, dp)| {
            if counters.contains(n) {
                json!({"name": n, "sum": {"aggregationTemporality": 2, "isMonotonic": true, "dataPoints": dp}})
            } else {
                json!({"name": n, "gauge": {"dataPoints": dp}})
            }
        })
        .collect();
    json!({"resourceMetrics": [{
        "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "xone"}}]},
        "scopeMetrics": [{"scope": {"name": "xone"}, "metrics": metrics}]
    }]})
    .to_string()
}

pub struct OtlpMetrics {
    target: wire::Target,
    interval: Duration,
    src: Arc<dyn MetricsSource>,
    stop: Arc<AtomicBool>,
    th: Option<JoinHandle<()>>,
}

impl OtlpMetrics {
    pub fn new(url: &str, interval: Duration, src: Arc<dyn MetricsSource>) -> Result<Self, String> {
        Ok(Self {
            target: parse_url(url)?,
            interval: interval.max(Duration::from_secs(1)),
            src,
            stop: Arc::default(),
            th: None,
        })
    }
}

impl Service for OtlpMetrics {
    fn name(&self) -> &str {
        "metrics-otlp"
    }

    fn start(&mut self) -> Result<(), ServiceError> {
        let (t, every, src, stop) = (
            self.target.clone(),
            self.interval,
            self.src.clone(),
            self.stop.clone(),
        );
        let th = thread::Builder::new()
            .name("metrics-otlp".into())
            .spawn(move || {
                let mut next = Instant::now();
                while !stop.load(SeqCst) {
                    if Instant::now() >= next {
                        next = Instant::now() + every;
                        let b = body(&encode(&src.snapshot()), now_unix_nano());
                        if let Err(e) = post(&t, &b) {
                            tracing::debug!(target: "metrics", "otlp export to {}: {e}", t.host);
                        }
                    }
                    thread::sleep(Duration::from_millis(50));
                }
            })
            .map_err(|e| ServiceError(e.to_string()))?;
        self.th = Some(th);
        Ok(())
    }

    fn stop(&mut self) {
        self.stop.store(true, SeqCst);
        if let Some(t) = self.th.take() {
            let _ = t.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_are_sums_and_the_rest_gauges_with_labels() {
        let text = "# HELP a_total x\n# TYPE a_total counter\na_total 3\n# TYPE g gauge\ng{peer=\"a\\\"b\",k=\"v\"} 1.5\ng{peer=\"c\"} 2\n";
        let v: Value = serde_json::from_str(&body(text, 7)).unwrap();
        let m = &v["resourceMetrics"][0]["scopeMetrics"][0]["metrics"];
        assert_eq!(m[0]["name"], "a_total");
        assert_eq!(m[0]["sum"]["isMonotonic"], true);
        assert_eq!(m[0]["sum"]["dataPoints"][0]["asDouble"], 3.0);
        assert_eq!(m[1]["name"], "g");
        let dp = &m[1]["gauge"]["dataPoints"];
        assert_eq!(dp.as_array().unwrap().len(), 2);
        assert_eq!(dp[0]["attributes"][0]["value"]["stringValue"], "a\"b");
        assert_eq!(dp[0]["attributes"][1]["key"], "k");
        assert_eq!(dp[0]["timeUnixNano"], "7");
    }

    #[test]
    fn url_gets_the_default_path_and_refuses_userinfo() {
        assert_eq!(
            parse_url("http://127.0.0.1:4318").unwrap().path,
            "/v1/metrics"
        );
        assert!(parse_url("http://u:p@h").is_err());
    }
}
