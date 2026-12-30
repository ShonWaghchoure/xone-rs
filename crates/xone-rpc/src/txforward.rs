//! `--rpc.txforward <url>`: a transaction sent with `eth_sendRawTransaction` or
//! `eth_sendRawTransactionSync` is also sent to a trusted upstream endpoint, as op-geth
//! `--rollup.sequencerhttp` and Nitro `--execution.forwarding-target`. The local pool checks it
//! first, without adding it: a transaction the node refuses is never forwarded. The upstream is
//! asked next, and only a transaction the upstream accepts is then added to the local pool (and
//! gossiped), so a caller never gets an upstream error for a transaction this node already
//! broadcast. The upstream answer (its hash or its error) goes to the client; for
//! `eth_sendRawTransactionSync` the receipt wait follows and the receipt is returned. A
//! transport failure is retried only when the request was never sent (a connect failure), then
//! returned as an error; a failure after the body was written is returned at once, so a
//! transaction the upstream already took is not sent twice. Concurrent identical submissions
//! share one upstream request.

use crate::historical::{Forward, TxError};
use crate::types::RpcError;
use alloy_primitives::{keccak256, B256};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Condvar, Mutex, MutexGuard, PoisonError,
};
use std::time::Instant;

/// Attempts per transaction when the upstream cannot be reached (request never sent).
pub const ATTEMPTS: u32 = 3;

/// Upstream accepted, for `xone_rpc_tx_forward_total{result="ok"}`.
pub static OK: AtomicU64 = AtomicU64::new(0);
/// Upstream answered with an error (`result="rejected"`).
pub static REJECTED: AtomicU64 = AtomicU64::new(0);
/// Upstream not reached after [`ATTEMPTS`] (`result="failed"`).
pub static FAILED: AtomicU64 = AtomicU64::new(0);

/// The methods that forward: the raw transaction is their first parameter.
pub const METHODS: &[&str] = &["eth_sendRawTransaction", "eth_sendRawTransactionSync"];

/// The upstream is always asked with `eth_sendRawTransaction`: the trusted endpoint may not
/// serve `eth_sendRawTransactionSync`, and the receipt wait is this node's own.
const UPSTREAM_METHOD: &str = "eth_sendRawTransaction";

/// Most forwarded transactions remembered; at the cap the oldest go first.
const DUP_CAP: usize = 4096;
/// How long an accepted transaction counts as known. A retry after this runs in full, so a
/// transaction the upstream dropped or a reorg removed can be sent again.
const DUP_TTL: std::time::Duration = std::time::Duration::from_secs(30);

type Answer = Result<Value, RpcError>;

/// One upstream request in progress; identical submissions that arrive meanwhile wait here.
#[derive(Default)]
struct Flight {
    answer: Mutex<Option<Answer>>,
    done: Condvar,
}

enum Entry {
    InFlight(Arc<Flight>),
    Done(Instant, Value),
}

/// Forwarded transactions by keccak of the raw bytes: in flight, or accepted with the upstream
/// answer.
#[derive(Default)]
pub struct Dups(Mutex<HashMap<B256, Entry>>);

/// The forwarder the server holds; `None` when `--rpc.txforward` is unset.
#[derive(Clone, Default)]
pub struct TxForward(pub Option<Arc<dyn Forward>>, pub Arc<Dups>);

fn key(first: Option<&Value>) -> Option<B256> {
    let s = first?.as_str()?;
    let raw = alloy_primitives::hex::decode(s).ok()?;
    Some(keccak256(raw))
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What a submission does after the in-flight map is consulted.
enum Turn {
    /// The upstream accepted it lately: its answer, no second forward.
    Known(Value),
    /// Another submission of the same transaction is forwarding it: wait for that answer.
    Wait(Arc<Flight>),
    /// This submission forwards it; the others wait on the flight.
    Lead(Arc<Flight>),
    /// The raw bytes do not decode: forward without coalescing.
    Alone,
}

impl std::fmt::Debug for TxForward {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_some() {
            "TxForward(on)"
        } else {
            "TxForward(off)"
        })
    }
}

impl TxForward {
    /// Whether `--rpc.txforward` is set.
    pub fn enabled(&self) -> bool {
        self.0.is_some()
    }

    /// The upstream answer for a transaction it accepted in the last [`DUP_TTL`]: no second
    /// forward. Only a success is kept, so a refusal can be retried.
    pub fn known(&self, first: Option<&Value>) -> Option<Value> {
        let k = key(first)?;
        let m = lock(&self.1 .0);
        match m.get(&k) {
            Some(Entry::Done(t, v)) if t.elapsed() < DUP_TTL => Some(v.clone()),
            _ => None,
        }
    }

    fn turn(&self, k: Option<B256>) -> Turn {
        let Some(k) = k else {
            return Turn::Alone;
        };
        let mut m = lock(&self.1 .0);
        match m.get(&k) {
            Some(Entry::Done(t, v)) if t.elapsed() < DUP_TTL => Turn::Known(v.clone()),
            Some(Entry::InFlight(f)) => Turn::Wait(f.clone()),
            _ => {
                let f = Arc::new(Flight::default());
                m.insert(k, Entry::InFlight(f.clone()));
                Turn::Lead(f)
            }
        }
    }

    /// Records the leader's answer: a success is remembered for [`DUP_TTL`]; any other answer
    /// frees the key, so a later submission forwards again.
    fn finish(&self, k: Option<B256>, flight: &Flight, answer: &Answer) {
        *lock(&flight.answer) = Some(answer.clone());
        flight.done.notify_all();
        let (Some(k), Ok(mut m)) = (k, self.1 .0.lock()) else {
            return;
        };
        match answer {
            Ok(v) => {
                if m.len() >= DUP_CAP {
                    m.retain(|_, e| !matches!(e, Entry::Done(t, _) if t.elapsed() >= DUP_TTL));
                    while m.len() >= DUP_CAP {
                        let old = m
                            .iter()
                            .filter_map(|(k, e)| match e {
                                Entry::Done(t, _) => Some((*k, *t)),
                                Entry::InFlight(_) => None,
                            })
                            .min_by_key(|(_, t)| *t)
                            .map(|(k, _)| k);
                        let Some(old) = old else { break };
                        m.remove(&old);
                    }
                }
                m.insert(k, Entry::Done(Instant::now(), v.clone()));
            }
            Err(_) => {
                m.remove(&k);
            }
        }
    }

    /// Sends `params` upstream with the retries of the module docs and counts the result.
    fn send(&self, f: &dyn Forward, params: &Value) -> Answer {
        let mut last = String::new();
        for _ in 0..ATTEMPTS {
            match f.forward_tx(UPSTREAM_METHOD, params) {
                Ok(resp) => match (resp.get("error"), resp.get("result")) {
                    (Some(e), _) => {
                        REJECTED.fetch_add(1, Ordering::Relaxed);
                        return Err(RpcError {
                            code: e.get("code").and_then(Value::as_i64).unwrap_or(-32000),
                            message: e
                                .get("message")
                                .and_then(Value::as_str)
                                .unwrap_or("upstream rejected the transaction")
                                .to_owned(),
                            data: e.get("data").cloned(),
                        });
                    }
                    (None, Some(r)) => {
                        OK.fetch_add(1, Ordering::Relaxed);
                        return Ok(r.clone());
                    }
                    (None, None) => {
                        last = "upstream answer has no result".into();
                        break;
                    }
                },
                Err(TxError::NotSent(e)) => last = e,
                Err(TxError::Unknown(e)) => {
                    last = e;
                    break;
                }
            }
        }
        FAILED.fetch_add(1, Ordering::Relaxed);
        tracing::warn!(target: "xone_rpc", "transaction forward failed: {last}");
        Err(RpcError::new(
            -32000,
            format!("transaction forward failed: {last}"),
        ))
    }

    /// Forwards the raw transaction in `params[0]` once for all identical submissions in
    /// flight: the first one asks the upstream, the others wait for its answer and share it.
    /// `None` when `--rpc.txforward` is unset.
    pub fn forward(&self, params: Option<&Value>) -> Option<Answer> {
        let f = self.0.as_ref()?;
        let params = params.cloned().unwrap_or(Value::Array(Vec::new()));
        let k = key(params.get(0));
        loop {
            match self.turn(k) {
                Turn::Known(v) => return Some(Ok(v)),
                Turn::Alone => return Some(self.send(f.as_ref(), &params)),
                Turn::Wait(flight) => {
                    let mut a = lock(&flight.answer);
                    while a.is_none() {
                        a = flight.done.wait(a).unwrap_or_else(PoisonError::into_inner);
                    }
                    let answer = a.clone();
                    drop(a);
                    // the leader's failure is not kept: look again, the key is free or taken
                    // by a newer submission
                    if let Some(Ok(v)) = answer {
                        return Some(Ok(v));
                    }
                    if let Some(Err(e)) = answer {
                        return Some(Err(e));
                    }
                }
                Turn::Lead(flight) => {
                    let answer = self.send(f.as_ref(), &params);
                    self.finish(k, &flight, &answer);
                    return Some(answer);
                }
            }
        }
    }

    /// The answer for `method` after the local pool gave `local`. Off, another method or a local
    /// refusal: `local` unchanged. `eth_sendRawTransaction` and GraphQL
    /// `sendRawTransaction` forward here, after the local checks and before the local pool
    /// admits the transaction. `eth_sendRawTransactionSync` forwards inside its handler, before
    /// the receipt wait, so here its answer (the receipt) is left unchanged.
    pub fn after_local(
        &self,
        method: &str,
        params: Option<&Value>,
        local: Result<Value, RpcError>,
    ) -> Result<Value, RpcError> {
        if self.0.is_none()
            || local.is_err()
            || !METHODS.contains(&method)
            || method == "eth_sendRawTransactionSync"
        {
            return local;
        }
        self.forward(params).unwrap_or(local)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    struct Stub(Mutex<u32>, Vec<Result<Value, TxError>>);
    impl Forward for Stub {
        fn forward(&self, _: &str, _: &Value) -> Result<Value, String> {
            unreachable!("a write goes through forward_tx")
        }
        fn forward_tx(&self, method: &str, params: &Value) -> Result<Value, TxError> {
            assert_eq!(method, "eth_sendRawTransaction");
            assert_eq!(params, &json!(["0xf86b"]));
            let mut n = self.0.lock().unwrap();
            let i = usize::try_from(*n).unwrap().min(self.1.len() - 1);
            *n += 1;
            self.1[i].clone()
        }
    }

    fn fwd(answers: Vec<Result<Value, TxError>>) -> (TxForward, Arc<Stub>) {
        let s = Arc::new(Stub(Mutex::new(0), answers));
        (TxForward(Some(s.clone()), Arc::default()), s)
    }

    #[test]
    fn an_accepted_transaction_is_forwarded_and_the_upstream_hash_returned() {
        let (t, s) = fwd(vec![Ok(json!({"result": "0xup"}))]);
        let p = json!(["0xf86b"]);
        let r = t.after_local("eth_sendRawTransaction", Some(&p), Ok(json!("0xlocal")));
        assert_eq!(r.unwrap(), json!("0xup"));
        assert_eq!(*s.0.lock().unwrap(), 1);
    }

    #[test]
    fn a_local_refusal_or_another_method_is_not_forwarded() {
        let (t, s) = fwd(vec![Ok(json!({"result": "0xup"}))]);
        let p = json!(["0xf86b"]);
        let bad = t.after_local(
            "eth_sendRawTransaction",
            Some(&p),
            Err(RpcError::new(-32000, "nonce too low")),
        );
        assert_eq!(bad.unwrap_err().message, "nonce too low");
        assert_eq!(
            t.after_local("eth_chainId", Some(&p), Ok(json!("0x32")))
                .unwrap(),
            json!("0x32")
        );
        assert_eq!(*s.0.lock().unwrap(), 0);
        assert_eq!(
            TxForward::default()
                .after_local("eth_sendRawTransaction", Some(&p), Ok(json!("0xlocal")))
                .unwrap(),
            json!("0xlocal")
        );
    }

    #[test]
    fn an_exact_duplicate_is_answered_once_and_a_failure_is_retried() {
        let (t, s) = fwd(vec![Err(TxError::NotSent("down".into())); 3]);
        let p = json!(["0xf86b"]);
        t.after_local("eth_sendRawTransaction", Some(&p), Ok(json!("0xl")))
            .unwrap_err();
        assert!(t.known(p.get(0)).is_none(), "a failure is not remembered");
        assert_eq!(*s.0.lock().unwrap(), 3);
        let (t, s) = fwd(vec![Ok(json!({"result": "0xup"}))]);
        for _ in 0..2 {
            let r = t.after_local("eth_sendRawTransaction", Some(&p), Ok(json!("0xl")));
            assert_eq!(r.unwrap(), json!("0xup"));
        }
        assert_eq!(
            *s.0.lock().unwrap(),
            1,
            "the duplicate is not forwarded again"
        );
        assert_eq!(t.known(Some(&json!("0xf86c"))), None, "another hash is new");
    }

    #[test]
    fn the_duplicate_cache_is_bounded() {
        let t = TxForward::default();
        for i in 0..DUP_CAP + 10 {
            let f = Arc::new(Flight::default());
            t.finish(
                key(Some(&json!(format!("0x{i:08x}")))),
                &f,
                &Ok(json!("0x1")),
            );
        }
        assert_eq!(t.1 .0.lock().unwrap().len(), DUP_CAP);
        assert!(t
            .known(Some(&json!(format!("0x{:08x}", DUP_CAP + 9))))
            .is_some());
    }

    #[test]
    fn an_upstream_error_passes_through_and_a_transport_failure_is_retried_then_returned() {
        let p = json!(["0xf86b"]);
        let (t, _) = fwd(vec![Ok(
            json!({"error": {"code": -32000, "message": "already known"}}),
        )]);
        let e = t
            .after_local("eth_sendRawTransaction", Some(&p), Ok(json!("0xl")))
            .unwrap_err();
        assert_eq!((e.code, e.message.as_str()), (-32000, "already known"));
        // two transport failures, then an answer
        let (t, s) = fwd(vec![
            Err(TxError::NotSent("refused".into())),
            Err(TxError::NotSent("refused".into())),
            Ok(json!({"result": "0xup"})),
        ]);
        assert_eq!(
            t.after_local("eth_sendRawTransaction", Some(&p), Ok(json!("0xl")))
                .unwrap(),
            json!("0xup")
        );
        assert_eq!(*s.0.lock().unwrap(), 3);
        let (t, s) = fwd(vec![Err(TxError::NotSent("refused".into()))]);
        let e = t
            .after_local("eth_sendRawTransaction", Some(&p), Ok(json!("0xl")))
            .unwrap_err();
        assert!(e.message.contains("refused"));
        assert_eq!(*s.0.lock().unwrap(), ATTEMPTS);
    }

    /// A failure after the body was written is returned at once: a retry could send the
    /// transaction twice and the client would see the upstream's "already known".
    #[test]
    fn a_failure_after_the_write_is_not_retried() {
        let p = json!(["0xf86b"]);
        let (t, s) = fwd(vec![Err(TxError::Unknown("timed out".into()))]);
        let e = t
            .after_local("eth_sendRawTransaction", Some(&p), Ok(json!("0xl")))
            .unwrap_err();
        assert!(e.message.contains("timed out"));
        assert_eq!(*s.0.lock().unwrap(), 1);
        // a not-sent failure then an unknown one stops at the unknown one
        let (t, s) = fwd(vec![
            Err(TxError::NotSent("refused".into())),
            Err(TxError::Unknown("timed out".into())),
            Ok(json!({"result": "0xup"})),
        ]);
        t.after_local("eth_sendRawTransaction", Some(&p), Ok(json!("0xl")))
            .unwrap_err();
        assert_eq!(*s.0.lock().unwrap(), 2);
        // an answer with neither result nor error was still sent: no second post
        let (t, s) = fwd(vec![Ok(json!({})), Ok(json!({"result": "0xup"}))]);
        t.after_local("eth_sendRawTransaction", Some(&p), Ok(json!("0xl")))
            .unwrap_err();
        assert_eq!(*s.0.lock().unwrap(), 1);
    }

    /// `eth_sendRawTransactionSync` is a forwarding method, but its answer is the receipt:
    /// `after_local` leaves it alone because the handler forwards before the receipt wait.
    #[test]
    fn send_raw_transaction_sync_is_a_forwarding_method_and_keeps_its_receipt() {
        assert!(METHODS.contains(&"eth_sendRawTransactionSync"));
        let (t, s) = fwd(vec![Ok(json!({"result": "0xup"}))]);
        let p = json!(["0xf86b", "0x3e8"]);
        let receipt = json!({"transactionHash": "0xlocal", "status": "0x1"});
        let r = t.after_local("eth_sendRawTransactionSync", Some(&p), Ok(receipt.clone()));
        assert_eq!(r.unwrap(), receipt);
        assert_eq!(
            *s.0.lock().unwrap(),
            0,
            "the handler forwards, not after_local"
        );
        // the handler's own forward sends only the raw transaction upstream
        let (t, s) = fwd(vec![Ok(json!({"result": "0xup"}))]);
        assert_eq!(
            t.forward(Some(&json!(["0xf86b"]))).unwrap().unwrap(),
            json!("0xup")
        );
        assert_eq!(*s.0.lock().unwrap(), 1);
    }

    /// An upstream that holds its answer until the test releases it.
    struct Held {
        calls: AtomicU64,
        entered: Mutex<bool>,
        entered_cv: Condvar,
        release: Mutex<bool>,
        release_cv: Condvar,
        answer: Value,
    }
    impl Forward for Held {
        fn forward(&self, _: &str, _: &Value) -> Result<Value, String> {
            unreachable!("a write goes through forward_tx")
        }
        fn forward_tx(&self, method: &str, _: &Value) -> Result<Value, TxError> {
            assert_eq!(method, "eth_sendRawTransaction");
            self.calls.fetch_add(1, Ordering::SeqCst);
            *lock(&self.entered) = true;
            self.entered_cv.notify_all();
            let mut r = lock(&self.release);
            while !*r {
                r = self.release_cv.wait(r).unwrap();
            }
            Ok(self.answer.clone())
        }
    }

    fn held(answer: Value) -> Arc<Held> {
        Arc::new(Held {
            calls: AtomicU64::new(0),
            entered: Mutex::new(false),
            entered_cv: Condvar::new(),
            release: Mutex::new(false),
            release_cv: Condvar::new(),
            answer,
        })
    }

    /// Two concurrent identical submissions while the first upstream request is held: the
    /// second joins the first instead of sending its own request.
    fn concurrent_identical(answer: Value) -> (Vec<Answer>, u64) {
        let h = held(answer);
        let t = TxForward(Some(h.clone()), Arc::default());
        let p = json!(["0xf86b"]);
        let start = std::sync::Barrier::new(2);
        let out = std::thread::scope(|s| {
            let run = || {
                start.wait();
                t.after_local("eth_sendRawTransaction", Some(&p), Ok(json!("0xl")))
            };
            let a = s.spawn(run);
            let b = s.spawn(run);
            // the first request reached the upstream: give the other thread time to arrive
            let mut e = lock(&h.entered);
            while !*e {
                e = h.entered_cv.wait(e).unwrap();
            }
            drop(e);
            std::thread::sleep(std::time::Duration::from_millis(200));
            *lock(&h.release) = true;
            h.release_cv.notify_all();
            vec![a.join().unwrap(), b.join().unwrap()]
        });
        (out, h.calls.load(Ordering::SeqCst))
    }

    #[test]
    fn concurrent_identical_submissions_share_one_upstream_request() {
        let (out, calls) = concurrent_identical(json!({"result": "0xup"}));
        assert_eq!(calls, 1, "forward_calls");
        for r in out {
            assert_eq!(r.unwrap(), json!("0xup"));
        }
    }

    #[test]
    fn concurrent_identical_submissions_share_one_upstream_rejection() {
        let (out, calls) =
            concurrent_identical(json!({"error": {"code": -32000, "message": "nope"}}));
        assert_eq!(calls, 1, "forward_calls");
        for r in out {
            assert_eq!(r.unwrap_err().message, "nope");
        }
        // a rejection is not remembered: the next submission asks again
    }
}
