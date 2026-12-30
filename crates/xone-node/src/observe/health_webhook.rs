//! `--health.webhook-url`: one HTTP `POST` of JSON when the node's health changes.
//!
//! The thread samples the same readiness reasons as `/readyz` every interval. A new state counts
//! after two samples in a row (a flap is not sent). It posts once on each change, and again every
//! cooldown while the node stays unhealthy. 5 s socket timeouts, one retry, and a failure is only
//! logged: import never waits for the endpoint.

use std::{
    io::{Read, Write},
    sync::{
        atomic::{AtomicBool, Ordering::SeqCst},
        Arc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use super::metrics::MetricsSource;
use crate::lifecycle::{Service, ServiceError};

const TIMEOUT: Duration = Duration::from_secs(5);
/// Samples in a row a new state needs before it is reported.
const CONFIRM: u32 = 2;

#[derive(Clone, Debug)]
pub struct WebhookCfg {
    /// `http(s)://host[:port][/path]`.
    pub url: String,
    pub interval: Duration,
    pub cooldown: Duration,
    pub chain_id: u64,
    pub max_head_age_secs: u64,
}

pub type Target = super::wire::Target;

/// Parses the URL (http or https, no userinfo, no spaces).
pub fn target(url: &str) -> Result<Target, String> {
    if !url.contains("://") {
        return Err("health.webhook-url: use http:// or https://".into());
    }
    super::wire::parse_target(url, ["https", "http"], "/")
        .map_err(|e| format!("health.webhook-url: {e}"))
}

/// What a sample asks the caller to send.
#[derive(Debug, PartialEq, Eq)]
pub struct Event {
    pub healthy: bool,
    /// The state before; `None` for a reminder of an unchanged state.
    pub previous: Option<bool>,
}

/// The debounce state: confirmed state, the candidate and its count, the last send.
pub struct Tracker {
    cooldown: Duration,
    state: Option<bool>,
    candidate: Option<(bool, u32)>,
    last_sent: Option<Instant>,
}

impl Tracker {
    pub fn new(cooldown: Duration) -> Self {
        Self {
            cooldown,
            state: None,
            candidate: None,
            last_sent: None,
        }
    }

    /// Feeds one sample. The first confirmed state is a baseline and sends nothing.
    pub fn step(&mut self, healthy: bool, now: Instant) -> Option<Event> {
        if self.state == Some(healthy) {
            self.candidate = None;
            let due = !healthy && self.last_sent.is_some_and(|t| now - t >= self.cooldown);
            if due {
                self.last_sent = Some(now);
                return Some(Event {
                    healthy,
                    previous: None,
                });
            }
            return None;
        }
        let n = match self.candidate {
            Some((c, n)) if c == healthy => n + 1,
            _ => 1,
        };
        self.candidate = Some((healthy, n));
        if n < CONFIRM {
            return None;
        }
        self.candidate = None;
        let previous = self.state.replace(healthy);
        previous?;
        self.last_sent = Some(now);
        Some(Event { healthy, previous })
    }
}

/// The JSON body of one post.
pub fn body(
    cfg: &WebhookCfg,
    ev: &Event,
    reasons: &[&str],
    head: Option<u64>,
    peers: u64,
) -> String {
    serde_json::json!({
        "timestamp": std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs()),
        "chainId": cfg.chain_id,
        "healthy": ev.healthy,
        "previousHealthy": ev.previous,
        "reasons": reasons,
        "head": head,
        "peers": peers,
    })
    .to_string()
}

/// One `POST`; Ok on a 2xx status.
pub fn post_once(t: &Target, body: &str) -> std::io::Result<()> {
    let (mut s, ctl) = super::wire::connect(t, true, TIMEOUT)?;
    ctl.set_read_timeout(Some(TIMEOUT))?;
    ctl.set_write_timeout(Some(TIMEOUT))?;
    let req = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        t.path,
        t.authority(),
        body.len()
    );
    s.write_all(&[req.as_bytes(), body.as_bytes()].concat())?;
    let mut head = [0u8; 12];
    s.read_exact(&mut head)?;
    if head.starts_with(b"HTTP/1.") && head.get(9) == Some(&b'2') {
        Ok(())
    } else {
        Err(std::io::Error::other("webhook refused the post"))
    }
}

pub struct Webhook {
    cfg: WebhookCfg,
    target: Target,
    src: Arc<dyn MetricsSource>,
    stop: Arc<AtomicBool>,
    th: Option<JoinHandle<()>>,
}

impl Webhook {
    pub fn new(cfg: WebhookCfg, src: Arc<dyn MetricsSource>) -> Result<Self, String> {
        Ok(Self {
            target: target(&cfg.url)?,
            cfg,
            src,
            stop: Arc::default(),
            th: None,
        })
    }
}

impl Service for Webhook {
    fn name(&self) -> &str {
        "health-webhook"
    }

    fn start(&mut self) -> Result<(), ServiceError> {
        let (cfg, t, src, stop) = (
            self.cfg.clone(),
            self.target.clone(),
            self.src.clone(),
            self.stop.clone(),
        );
        let th = thread::Builder::new()
            .name("health-webhook".into())
            .spawn(move || {
                let mut tracker = Tracker::new(cfg.cooldown);
                let mut next = Instant::now();
                while !stop.load(SeqCst) {
                    if Instant::now() >= next {
                        next = Instant::now() + cfg.interval;
                        let snap = src.snapshot();
                        let reasons = snap.not_ready_reasons(cfg.max_head_age_secs);
                        if let Some(ev) = tracker.step(reasons.is_empty(), Instant::now()) {
                            let b = body(&cfg, &ev, &reasons, snap.head_number, snap.peers);
                            if post_once(&t, &b).or_else(|_| post_once(&t, &b)).is_err() {
                                tracing::warn!(target: "health", "webhook post to {} failed", t.host);
                            }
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
    fn a_change_is_sent_once_after_two_samples_and_a_flap_is_not() {
        let t0 = Instant::now();
        let s = |i: u64| t0 + Duration::from_secs(i);
        let mut t = Tracker::new(Duration::from_secs(100));
        assert_eq!(t.step(true, s(0)), None); // baseline
        assert_eq!(t.step(true, s(1)), None);
        assert_eq!(t.step(false, s(2)), None); // first bad sample
        assert_eq!(t.step(true, s(3)), None); // flap: nothing sent
        assert_eq!(t.step(false, s(4)), None);
        assert_eq!(
            t.step(false, s(5)),
            Some(Event {
                healthy: false,
                previous: Some(true)
            })
        );
        assert_eq!(t.step(false, s(6)), None); // inside the cooldown
        assert_eq!(
            t.step(false, s(106)),
            Some(Event {
                healthy: false,
                previous: None
            })
        );
        assert_eq!(t.step(true, s(107)), None);
        assert_eq!(
            t.step(true, s(108)),
            Some(Event {
                healthy: true,
                previous: Some(false)
            })
        );
        assert_eq!(t.step(true, s(300)), None); // a healthy node is never reminded
    }

    #[test]
    fn the_url_needs_a_scheme_and_the_post_reaches_a_mock_server() {
        assert!(target("hooks.example/x").is_err());
        assert!(target("ftp://hooks.example/x").is_err());
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let h = thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let mut buf = [0u8; 2048];
            let n = c.read(&mut buf).unwrap();
            c.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap();
            String::from_utf8_lossy(&buf[..n]).into_owned()
        });
        let t = target(&format!("http://127.0.0.1:{port}/hook")).unwrap();
        post_once(&t, r#"{"healthy":false}"#).unwrap();
        let got = h.join().unwrap();
        assert!(got.starts_with("POST /hook HTTP/1.1"), "{got}");
        assert!(got.ends_with(r#"{"healthy":false}"#), "{got}");
        // a dead endpoint is an error, not a hang
        assert!(post_once(&target("http://127.0.0.1:1/x").unwrap(), "{}").is_err());
    }
}
