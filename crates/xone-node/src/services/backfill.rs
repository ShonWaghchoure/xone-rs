//! History backfill after snap sync.
//!
//! Downloads verified headers, bodies and receipts below the current manifest floors,
//! down to `--history.bodies-from` / `--history.receipts-from`. Uses [`Peers::subscribe`]
//! so the live follower keeps its own inflight and event queue.

use std::{collections::HashMap, time::Duration};

use tokio::{
    runtime::Handle,
    sync::{mpsc, watch},
    time::{timeout, Instant},
};
use xone_consensus::v2::epoch_switch;
use xone_consensus::verify::Body;
use xone_db::mdbx::T;
use xone_net::{
    eth::{GetHeaders, Message, Origin},
    peers::{Event, Peers},
    rlpx::PeerId,
};
use xone_primitives::Header;
use xone_sync::stages::backfill::{
    next_range, require_contiguous, verify_bodies, verify_header_chain, verify_receipts, BATCH,
};
use xone_sync::store::Store;

use super::{
    chain::to_body,
    core::Core,
    hist::{switch_of_row, switch_row, Switch},
    snapsync::receipts_of,
};
use crate::lifecycle::{Service, ServiceError};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const IDLE: Duration = Duration::from_secs(5);
/// Request ids are in a high band so an eth/101 follower cannot match them.
const ID_BASE: u64 = 1 << 40;

pub struct BackfillService {
    core: std::sync::Arc<Core>,
    peers: Peers,
    rt: Handle,
    bodies_from: Option<u64>,
    receipts_from: Option<u64>,
    stop: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl BackfillService {
    pub fn new(
        core: std::sync::Arc<Core>,
        peers: Peers,
        rt: Handle,
        bodies_from: Option<u64>,
        receipts_from: Option<u64>,
    ) -> Self {
        let (stop, _) = watch::channel(false);
        // under `--history.pre-merge=drop` peers are never asked for the blocks the node
        // prunes (and advertises as not served): the barrier is at least the merge block
        let floor = core.pre_merge_floor;
        Self {
            bodies_from: above_floor(bodies_from, floor),
            receipts_from: above_floor(receipts_from, floor),
            core,
            peers,
            rt,
            stop,
            task: None,
        }
    }
}

impl Service for BackfillService {
    fn name(&self) -> &str {
        "backfill"
    }

    fn start(&mut self) -> Result<(), ServiceError> {
        if self.bodies_from.is_none() && self.receipts_from.is_none() {
            return Ok(());
        }
        let events = self.peers.subscribe();
        let mut stop = self.stop.subscribe();
        let core = self.core.clone();
        let peers = self.peers.clone();
        let bodies_from = self.bodies_from;
        let receipts_from = self.receipts_from;
        self.task = Some(self.rt.spawn(async move {
            run(core, peers, events, bodies_from, receipts_from, &mut stop).await;
        }));
        eprintln!(
            "backfill: bodies-from {:?} receipts-from {:?}",
            self.bodies_from, self.receipts_from
        );
        Ok(())
    }

    fn stop(&mut self) {
        self.stop.send_replace(true);
        if let Some(t) = self.task.take() {
            let _ = self
                .rt
                .block_on(async { timeout(Duration::from_millis(1500), t).await });
        }
    }
}

struct Peer {
    version: u64,
    /// set aside until then after a timeout or a short answer.
    aside: Option<Instant>,
}

/// how long a peer that timed out or answered short is not picked.
const ASIDE: Duration = Duration::from_secs(60);

async fn run(
    core: std::sync::Arc<Core>,
    peers: Peers,
    mut events: mpsc::Receiver<Event>,
    bodies_from: Option<u64>,
    receipts_from: Option<u64>,
    stop: &mut watch::Receiver<bool>,
) {
    // peers connected before `start` subscribed sent their `Connected` event to no one
    let mut known = connected(&peers);
    let mut next_id = ID_BASE;
    let mut last_err = Instant::now() - Duration::from_secs(60);
    loop {
        if *stop.borrow() {
            return;
        }
        // drain events so a stalled loop still drops disconnected peers
        while let Ok(ev) = events.try_recv() {
            note(&mut known, ev);
        }
        match step(
            &core,
            &peers,
            &mut events,
            &mut known,
            &mut next_id,
            bodies_from,
            receipts_from,
            stop,
        )
        .await
        {
            Step::Done => {
                tokio::select! {
                    _ = stop.changed() => return,
                    ev = events.recv() => {
                        if let Some(ev) = ev { note(&mut known, ev); } else { return; }
                    }
                }
            }
            Step::Wait => {
                tokio::select! {
                    _ = stop.changed() => return,
                    _ = tokio::time::sleep(IDLE) => {}
                    ev = events.recv() => {
                        if let Some(ev) = ev { note(&mut known, ev); } else { return; }
                    }
                }
            }
            Step::Err(e) => {
                if last_err.elapsed() > Duration::from_secs(10) {
                    eprintln!("backfill: {e}");
                    last_err = Instant::now();
                }
                tokio::select! {
                    _ = stop.changed() => return,
                    _ = tokio::time::sleep(IDLE) => {}
                    ev = events.recv() => {
                        if let Some(ev) = ev { note(&mut known, ev); } else { return; }
                    }
                }
            }
        }
    }
}

enum Step {
    Done,
    Wait,
    Err(String),
}

/// The peers connected now, none set aside.
fn connected(peers: &Peers) -> HashMap<PeerId, Peer> {
    peers
        .snapshot()
        .into_iter()
        .map(|p| {
            (
                p.id,
                Peer {
                    version: p.eth_version,
                    aside: None,
                },
            )
        })
        .collect()
}

fn note(known: &mut HashMap<PeerId, Peer>, ev: Event) {
    match ev {
        Event::Connected { peer, version, .. } => {
            known.insert(
                peer,
                Peer {
                    version,
                    aside: None,
                },
            );
        }
        Event::Disconnected { peer, .. } => {
            known.remove(&peer);
        }
        Event::Message { .. } => {}
        #[cfg(feature = "pq-devnet")]
        Event::RetainedSidecarRequest { .. } => {}
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "the step borrows the loop's own state piecewise; a struct would only rename the fields"
)]
async fn step(
    core: &Core,
    peers: &Peers,
    events: &mut mpsc::Receiver<Event>,
    known: &mut HashMap<PeerId, Peer>,
    next_id: &mut u64,
    bodies_from: Option<u64>,
    receipts_from: Option<u64>,
    stop: &mut watch::Receiver<bool>,
) -> Step {
    let Some((h0, b0, r0)) = floors(core) else {
        return Step::Wait;
    };
    let body_barrier = bodies_from.unwrap_or(b0);
    let rec_barrier = receipts_from.unwrap_or(r0);
    // headers must accompany any class we lower
    let barrier = body_barrier.min(rec_barrier).min(h0);
    let first = h0.min(b0).min(r0);
    let Some((from, to)) = next_range(first, barrier, BATCH) else {
        return Step::Done;
    };
    let Some(held) = header_at(core, to + 1) else {
        return Step::Err(format!("no stored header for block {}", to + 1));
    };
    let Some(peer) = pick(known, Instant::now(), 101) else {
        return Step::Wait;
    };
    let id = *next_id;
    *next_id = next_id.saturating_add(1);
    let amount = to - from + 1;
    if peers
        .send(
            &peer,
            Message::GetBlockHeaders {
                id: Some(id),
                query: GetHeaders {
                    origin: Origin::Number(to),
                    amount,
                    skip: 0,
                    reverse: true,
                },
            },
        )
        .is_err()
    {
        return Step::Wait;
    }
    let headers = match wait_headers(events, known, &peer, id, amount, stop).await {
        Ok(h) => h,
        Err(e) => return set_aside(known, peer, e),
    };
    if let Err(e) = verify_header_chain(&held, &headers) {
        drop_peer(peers, known, peer, &e.to_string());
        return Step::Err(e.to_string());
    }
    if let Err(e) = require_contiguous(&headers, first) {
        drop_peer(peers, known, peer, &e.to_string());
        return Step::Err(e.to_string());
    }
    let hashes: Vec<_> = headers.iter().map(|h| h.hash()).collect();
    let id_b = *next_id;
    *next_id = next_id.saturating_add(1);
    if peers
        .send(
            &peer,
            Message::GetBlockBodies {
                id: Some(id_b),
                hashes: hashes.clone(),
            },
        )
        .is_err()
    {
        return Step::Wait;
    }
    let raw_bodies = match wait_bodies(events, known, &peer, id_b, hashes.len(), stop).await {
        Ok(b) => b,
        Err(e) => return set_aside(known, peer, e),
    };
    // A serving peer stops a bodies answer at its 2 MiB soft limit and returns a prefix of the
    // hashes asked, in the order asked. Keep that prefix and ask the same peer for the missing
    // tail until every body of the batch is held. Each answer adds at least one body, so the
    // loop ends; an empty answer still sets the peer aside.
    let raw_bodies = match fill_bodies(
        peers, events, known, &peer, next_id, &hashes, raw_bodies, stop,
    )
    .await
    {
        Ok(b) => b,
        Err(FillError::Refused) => return Step::Wait,
        Err(FillError::Aside(e)) => return set_aside(known, peer, e),
    };
    let bodies: Vec<Body> = raw_bodies.into_iter().map(|b| to_body(b).0).collect();
    if let Err(e) = verify_bodies(&core.spec, &headers, &bodies) {
        drop_peer(peers, known, peer, &e.to_string());
        return Step::Err(e.to_string());
    }
    let id_r = *next_id;
    *next_id = next_id.saturating_add(1);
    if peers
        .send(
            &peer,
            Message::GetReceipts {
                id: Some(id_r),
                first_index: 0,
                hashes: hashes.clone(),
            },
        )
        .is_err()
    {
        return Step::Wait;
    }
    let raw_recs = match wait_receipts(events, known, &peer, id_r, headers.len(), stop).await {
        Ok(r) => r,
        Err(e) => return set_aside(known, peer, e),
    };
    // Receipts answers are capped the same way: keep the prefix and ask for the missing tail.
    let raw_recs = match fill_receipts(
        peers, events, known, &peer, next_id, &hashes, raw_recs, stop,
    )
    .await
    {
        Ok(r) => r,
        Err(FillError::Refused) => return Step::Wait,
        Err(FillError::Aside(e)) => return set_aside(known, peer, e),
    };
    let mut receipts = Vec::with_capacity(raw_recs.len());
    for r in &raw_recs {
        match receipts_of(r) {
            Ok(v) => receipts.push(v),
            Err(e) => {
                drop_peer(peers, known, peer, &e.to_string());
                return Step::Err(format!("receipts decode: {e}"));
            }
        }
    }
    if let Err(e) = verify_receipts(&core.spec, &headers, &bodies, &receipts) {
        drop_peer(peers, known, peer, &e.to_string());
        return Step::Err(e.to_string());
    }
    let body_rows: Vec<(u64, Body)> = headers
        .iter()
        .zip(bodies)
        .map(|(h, b)| (h.number, b))
        .collect();
    let rec_rows: Vec<(u64, Vec<alloy_primitives::Bytes>)> = headers
        .iter()
        .zip(receipts)
        .map(|(h, r)| (h.number, r))
        .collect();
    // skip a class already at or below the barrier
    let body_rows = if b0 > body_barrier { body_rows } else { vec![] };
    let rec_rows = if r0 > rec_barrier { rec_rows } else { vec![] };
    let r = core
        .chain
        .with_store_mut(|s| s.backfill_history(&headers, &body_rows, &rec_rows));
    match r {
        Ok(()) => {
            eprintln!("backfill: stored {from}..={to}");
            Step::Wait
        }
        Err(e) => Step::Err(e.to_string()),
    }
}

/// Headers asked for in one reverse request (geth serves at most 1024).
const EPOCH_BATCH: u64 = 1024;
/// Pause between two batches: the index is a background job, never in the way of the live follower.
const EPOCH_PAUSE: Duration = Duration::from_millis(100);

/// Epoch-switch index below a snap pivot. A snap-synced node holds no header below its pivot, so
/// `XDPoS_getBlockInfoByEpochNum` of an older epoch has no row. This walks headers down from a trusted
/// one (the first stored header, or the lowest `ConsensusEpoch` row of an earlier run), checks the
/// parent-hash chain, and writes the row of every switch it finds. No block is executed and the headers
/// are not stored: only the 48-byte rows are.
pub struct EpochBackfillService {
    core: std::sync::Arc<Core>,
    peers: Peers,
    rt: Handle,
    stop: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl EpochBackfillService {
    pub fn new(core: std::sync::Arc<Core>, peers: Peers, rt: Handle) -> Self {
        let (stop, _) = watch::channel(false);
        Self {
            core,
            peers,
            rt,
            stop,
            task: None,
        }
    }
}

impl Service for EpochBackfillService {
    fn name(&self) -> &str {
        "epoch-backfill"
    }

    fn start(&mut self) -> Result<(), ServiceError> {
        let (events, mut stop) = (self.peers.subscribe(), self.stop.subscribe());
        let (core, peers) = (self.core.clone(), self.peers.clone());
        self.task = Some(self.rt.spawn(async move {
            epoch_run(core, peers, events, &mut stop).await;
        }));
        Ok(())
    }

    fn stop(&mut self) {
        self.stop.send_replace(true);
        if let Some(t) = self.task.take() {
            let _ = self
                .rt
                .block_on(async { timeout(Duration::from_millis(1500), t).await });
        }
    }
}

/// The `ConsensusEpoch` rows full import would write for `headers`: one per header that
/// [`epoch_switch::of_header`] calls a switch, built the way `History` builds the row.
pub(crate) fn switch_rows(
    spec: &xone_chainspec::ChainSpec,
    headers: &[Header],
) -> Vec<(u64, Vec<u8>)> {
    let Some(v2) = spec.xdpos.v2.as_ref() else {
        return Vec::new();
    };
    headers
        .iter()
        .filter(|h| h.number >= v2.switch_block)
        .filter_map(|h| {
            let (is_switch, epoch) = epoch_switch::of_header(v2, spec.xdpos.epoch, h).ok()?;
            is_switch.then(|| {
                let round = h.v2_or_v3_round().unwrap_or(0);
                let w = Switch {
                    number: h.number,
                    hash: h.hash(),
                    round,
                    epoch,
                };
                (h.number, switch_row(&w))
            })
        })
        .collect()
}

enum Out {
    Done,
    More(String),
    Wait(&'static str),
    Err(String),
}

async fn epoch_run(
    core: std::sync::Arc<Core>,
    peers: Peers,
    mut events: mpsc::Receiver<Event>,
    stop: &mut watch::Receiver<bool>,
) {
    // peers connected before `start` subscribed sent their `Connected` event to no one
    let mut known = connected(&peers);
    let mut next_id = ID_BASE + (1 << 30);
    let mut anchor = None;
    let mut last_err = Instant::now() - Duration::from_secs(60);
    loop {
        if *stop.borrow() {
            return;
        }
        while let Ok(ev) = events.try_recv() {
            note(&mut known, ev);
        }
        let pause = match epoch_step(
            &core,
            &peers,
            &mut events,
            &mut known,
            &mut next_id,
            &mut anchor,
            stop,
        )
        .await
        {
            Out::Done => {
                eprintln!("epoch-backfill: done");
                return;
            }
            Out::More(line) => {
                eprintln!("{line}");
                EPOCH_PAUSE
            }
            Out::Wait(why) => {
                if last_err.elapsed() > Duration::from_secs(30) {
                    eprintln!("epoch-backfill: waiting, {why}");
                    last_err = Instant::now();
                }
                IDLE
            }
            Out::Err(e) => {
                if last_err.elapsed() > Duration::from_secs(10) {
                    eprintln!("epoch-backfill: {e}");
                    last_err = Instant::now();
                }
                IDLE
            }
        };
        tokio::select! {
            _ = stop.changed() => return,
            _ = tokio::time::sleep(pause) => {}
            ev = events.recv() => {
                if let Some(ev) = ev { note(&mut known, ev); } else { return; }
            }
        }
    }
}

/// The trusted header to walk down from: the lowest `ConsensusEpoch` row below the first stored header
/// (written by an earlier run from a verified chain), else the first stored header.
fn epoch_anchor(core: &Core, h0: u64) -> Option<(u64, alloy_primitives::B256)> {
    let row = core
        .hist
        .read()
        .src
        .as_ref()
        .and_then(|s| s.rows(T::ConsensusEpoch).ok())
        .and_then(|r| r.into_iter().next())
        .filter(|(n, _)| *n < h0)
        .and_then(|(n, r)| switch_of_row(n, &r));
    match row {
        Some(w) => Some((w.number, w.hash)),
        None => header_at(core, h0).map(|h| (h0, h.hash())),
    }
}

async fn epoch_step(
    core: &Core,
    peers: &Peers,
    events: &mut mpsc::Receiver<Event>,
    known: &mut HashMap<PeerId, Peer>,
    next_id: &mut u64,
    anchor: &mut Option<(u64, alloy_primitives::B256)>,
    stop: &mut watch::Receiver<bool>,
) -> Out {
    let Some(v2) = core.spec.xdpos.v2.as_ref() else {
        return Out::Done;
    };
    if anchor.is_none() {
        let Some((h0, _, _)) = floors(core) else {
            return Out::Wait("no manifest yet");
        };
        let first = core
            .hist
            .read()
            .src
            .as_ref()
            .and_then(|s| s.rows(T::ConsensusEpoch).ok())
            .and_then(|r| r.first().map(|(n, _)| *n));
        if first.is_none_or(|n| n >= h0) {
            let rows = gap_rows(core, h0, first);
            let put = core.chain.with_store_mut(|s| {
                rows.iter()
                    .try_for_each(|(n, r)| s.put_consensus(T::ConsensusEpoch, *n, r))
            });
            if let Err(e) = put {
                return Out::Err(e.to_string());
            }
        }
        *anchor = epoch_anchor(core, h0);
    }
    let Some((num, hash)) = *anchor else {
        return Out::Wait("no anchor header");
    };
    if num <= v2.switch_block {
        return Out::Done;
    }
    let Some(peer) = pick(known, Instant::now(), 100) else {
        return Out::Wait("no eth/100 or eth/101 peer");
    };
    let legacy = known.get(&peer).is_some_and(|p| p.version == 100);
    let id = *next_id;
    *next_id = next_id.saturating_add(1);
    let query = GetHeaders {
        origin: Origin::Hash(hash),
        amount: EPOCH_BATCH,
        skip: 0,
        reverse: true,
    };
    if peers
        .send(
            &peer,
            Message::GetBlockHeaders {
                id: (known.get(&peer).is_none_or(|p| p.version >= 101)).then_some(id),
                query,
            },
        )
        .is_err()
    {
        return Out::Wait("peer refused the request");
    }
    let got = wait_msg(events, known, &peer, id, stop, |m| match m {
        Message::BlockHeaders { headers, .. }
            if !legacy
                || (u64::try_from(headers.len()).is_ok_and(|len| len <= EPOCH_BATCH)
                    && headers.first().is_none_or(|header| header.hash() == hash)) =>
        {
            Some(headers.clone())
        }
        _ => None,
    })
    .await;
    let headers = match got {
        Ok(h) => h,
        Err(e) => return into_out(set_aside(known, peer, e)),
    };
    if headers.is_empty() {
        return into_out(set_aside(known, peer, "no header at the anchor".into()));
    }
    // newest first from the anchor, linked by parent hash: nothing is trusted but the anchor
    if let Err(e) = super::engine_sync::accept_reverse_headers(hash, &headers) {
        if legacy {
            return into_out(set_aside(known, peer, e));
        }
        drop_peer(peers, known, peer, &e);
        return Out::Err(e);
    }
    if headers.len() < 2 {
        return into_out(set_aside(known, peer, "no header below the anchor".into()));
    }
    match apply_reply(core, hash, &headers) {
        Ok((a, line)) => {
            *anchor = Some(a);
            Out::More(line)
        }
        Err(Bad::Peer(e)) => {
            drop_peer(peers, known, peer, &e);
            Out::Err(e)
        }
        Err(Bad::Local(e)) => Out::Err(e),
    }
}

enum Bad {
    Peer(String),
    Local(String),
}

/// A reply to the reverse request from `anchor`: refused whole when it does not link to the anchor
/// by parent hash, else its switch rows are written and the oldest header is the next anchor.
fn apply_reply(
    core: &Core,
    anchor: alloy_primitives::B256,
    headers: &[Header],
) -> Result<((u64, alloy_primitives::B256), String), Bad> {
    super::engine_sync::accept_reverse_headers(anchor, headers).map_err(Bad::Peer)?;
    let rows = switch_rows(&core.spec, headers);
    core.chain
        .with_store_mut(|s| {
            rows.iter()
                .try_for_each(|(n, r)| s.put_consensus(T::ConsensusEpoch, *n, r))
        })
        .map_err(|e| Bad::Local(e.to_string()))?;
    let oldest = &headers[headers.len() - 1];
    let span = match (rows.last(), rows.first()) {
        (Some((lo, r)), Some((hi, _))) => format!(
            "rows {lo}..{hi}, epoch {}",
            switch_of_row(*lo, r).map_or(0, |w| w.epoch)
        ),
        _ => "no switch rows".into(),
    };
    Ok((
        (oldest.number, oldest.hash()),
        format!("epoch-backfill: {span}, anchor block {}", oldest.number),
    ))
}

/// The switches among the stored headers from `h0` up to the first `ConsensusEpoch` row: the window
/// the snap install kept, which the walk below `h0` never sees.
fn gap_rows(core: &Core, h0: u64, first_row: Option<u64>) -> Vec<(u64, Vec<u8>)> {
    let end = first_row.unwrap_or(u64::MAX);
    let headers: Vec<Header> = (h0..end).map_while(|n| header_at(core, n)).collect();
    switch_rows(&core.spec, &headers)
}

fn into_out(s: Step) -> Out {
    match s {
        Step::Err(e) => Out::Err(e),
        Step::Wait => Out::Wait("no eth/101 peer or no manifest"),
        Step::Done => Out::Done,
    }
}

fn floors(core: &Core) -> Option<(u64, u64, u64)> {
    core.chain.with_store(|s| match s.scan().manifest {
        xone_db::ManifestState::Ok(m) => Some((
            m.entries[0].first_block,
            m.entries[1].first_block,
            m.entries[2].first_block,
        )),
        _ => None,
    })
}

fn header_at(core: &Core, n: u64) -> Option<Header> {
    core.chain.with_store(|s| {
        let h = s.canonical_hash(n)?;
        s.header(h)
    })
}

/// a peer of at least `min_version` that is not set aside. eth/101 carries request ids the follower cannot
/// steal; for eth/100 the epoch walk also filters id-less replies by the requested origin and limit.
/// A peer that
/// timed out or answered short is set aside for [`ASIDE`], so the next request goes to another peer.
fn pick(known: &HashMap<PeerId, Peer>, now: Instant, min_version: u64) -> Option<PeerId> {
    known
        .iter()
        .filter(|(_, p)| p.version >= min_version && p.aside.is_none_or(|t| t <= now))
        .min_by_key(|(id, _)| *id)
        .map(|(id, _)| *id)
}

/// a timeout or a short answer sets the peer aside (the peer stays connected; the follower still uses it).
fn set_aside(known: &mut HashMap<PeerId, Peer>, peer: PeerId, why: String) -> Step {
    if why != "stopped" {
        if let Some(p) = known.get_mut(&peer) {
            p.aside = Some(Instant::now() + ASIDE);
        }
    }
    Step::Err(why)
}

fn drop_peer(peers: &Peers, known: &mut HashMap<PeerId, Peer>, peer: PeerId, why: &str) {
    eprintln!("backfill: dropping peer after {why}");
    let _ = peers.ban(peer);
    known.remove(&peer);
}

/// Why filling a capped prefix stopped: the peer is set aside, or it refused the request.
enum FillError {
    Aside(String),
    Refused,
}

/// Keep the bodies already delivered and ask the peer for the missing tail, again and again, until
/// one body per hash in the request is held. A serving peer answers with a prefix of the hashes
/// asked, in the order asked, so the tail starts at the first hash not yet delivered. Each answer
/// holds at least one body, so the loop ends after at most one request per hash.
#[allow(
    clippy::too_many_arguments,
    reason = "the fill borrows the step's own state piecewise, as the step does"
)]
async fn fill_bodies(
    peers: &Peers,
    events: &mut mpsc::Receiver<Event>,
    known: &mut HashMap<PeerId, Peer>,
    peer: &PeerId,
    next_id: &mut u64,
    hashes: &[alloy_primitives::B256],
    mut got: Vec<xone_net::eth::BlockBody>,
    stop: &mut watch::Receiver<bool>,
) -> Result<Vec<xone_net::eth::BlockBody>, FillError> {
    while got.len() < hashes.len() {
        let held = got.len();
        let id = *next_id;
        *next_id = next_id.saturating_add(1);
        if peers
            .send(
                peer,
                Message::GetBlockBodies {
                    id: Some(id),
                    hashes: hashes[held..].to_vec(),
                },
            )
            .is_err()
        {
            return Err(FillError::Refused);
        }
        match wait_bodies(events, known, peer, id, hashes.len() - held, stop).await {
            Ok(more) => got.extend(more),
            Err(e) => return Err(FillError::Aside(e)),
        }
    }
    Ok(got)
}

/// As the bodies fill, for the receipt lists of the same hashes.
#[allow(
    clippy::too_many_arguments,
    reason = "the fill borrows the step's own state piecewise, as the step does"
)]
async fn fill_receipts(
    peers: &Peers,
    events: &mut mpsc::Receiver<Event>,
    known: &mut HashMap<PeerId, Peer>,
    peer: &PeerId,
    next_id: &mut u64,
    hashes: &[alloy_primitives::B256],
    mut got: Vec<xone_net::eth::Raw>,
    stop: &mut watch::Receiver<bool>,
) -> Result<Vec<xone_net::eth::Raw>, FillError> {
    while got.len() < hashes.len() {
        let held = got.len();
        let id = *next_id;
        *next_id = next_id.saturating_add(1);
        if peers
            .send(
                peer,
                Message::GetReceipts {
                    id: Some(id),
                    first_index: 0,
                    hashes: hashes[held..].to_vec(),
                },
            )
            .is_err()
        {
            return Err(FillError::Refused);
        }
        match wait_receipts(events, known, peer, id, hashes.len() - held, stop).await {
            Ok(more) => got.extend(more),
            Err(e) => return Err(FillError::Aside(e)),
        }
    }
    Ok(got)
}

async fn wait_headers(
    events: &mut mpsc::Receiver<Event>,
    known: &mut HashMap<PeerId, Peer>,
    peer: &PeerId,
    id: u64,
    amount: u64,
    stop: &mut watch::Receiver<bool>,
) -> Result<Vec<Header>, String> {
    let ev = wait_msg(events, known, peer, id, stop, |m| match m {
        Message::BlockHeaders { headers, .. } => Some(headers.clone()),
        _ => None,
    })
    .await?;
    let mut headers = ev;
    // reverse request arrives newest-first
    if headers.len() >= 2 && headers[0].number > headers[headers.len() - 1].number {
        headers.reverse();
    }
    if headers.len() as u64 != amount {
        return Err(format!("got {} headers, wanted {amount}", headers.len()));
    }
    Ok(headers)
}

async fn wait_bodies(
    events: &mut mpsc::Receiver<Event>,
    known: &mut HashMap<PeerId, Peer>,
    peer: &PeerId,
    id: u64,
    n: usize,
    stop: &mut watch::Receiver<bool>,
) -> Result<Vec<xone_net::eth::BlockBody>, String> {
    let bodies = wait_msg(events, known, peer, id, stop, |m| match m {
        Message::BlockBodies { bodies, .. } => Some(bodies.clone()),
        _ => None,
    })
    .await?;
    // A short answer is a prefix of the hashes asked (the peer's soft limit), not a failure.
    // An empty answer means the peer does not hold the first hash; more than asked is not a prefix.
    if bodies.is_empty() || bodies.len() > n {
        return Err(format!("got {} bodies, wanted {n}", bodies.len()));
    }
    Ok(bodies)
}

async fn wait_receipts(
    events: &mut mpsc::Receiver<Event>,
    known: &mut HashMap<PeerId, Peer>,
    peer: &PeerId,
    id: u64,
    n: usize,
    stop: &mut watch::Receiver<bool>,
) -> Result<Vec<xone_net::eth::Raw>, String> {
    let recs = wait_msg(events, known, peer, id, stop, |m| match m {
        Message::Receipts {
            per_block,
            last_incomplete,
            ..
        } => {
            let mut per_block = per_block.clone();
            // The last list is cut by the peer's packet limit: drop it so the block is asked again.
            if *last_incomplete {
                per_block.pop();
            }
            Some(per_block)
        }
        _ => None,
    })
    .await?;
    // As for bodies: a short non-empty answer is a prefix, and the caller asks for the tail.
    if recs.is_empty() || recs.len() > n {
        return Err(format!("got {} receipt lists, wanted {n}", recs.len()));
    }
    Ok(recs)
}

async fn wait_msg<T>(
    events: &mut mpsc::Receiver<Event>,
    known: &mut HashMap<PeerId, Peer>,
    peer: &PeerId,
    id: u64,
    stop: &mut watch::Receiver<bool>,
    take: impl Fn(&Message) -> Option<T>,
) -> Result<T, String> {
    // an eth/100 peer answers without an id
    let id = known
        .get(peer)
        .is_none_or(|p| p.version >= 101)
        .then_some(id);
    let deadline = Instant::now() + REQUEST_TIMEOUT;
    loop {
        if *stop.borrow() {
            return Err("stopped".into());
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("request timed out".into());
        }
        tokio::select! {
            _ = stop.changed() => return Err("stopped".into()),
            _ = tokio::time::sleep(left) => return Err("request timed out".into()),
            ev = events.recv() => {
                let Some(ev) = ev else { return Err("peer event stream closed".into()); };
                match ev {
                    Event::Message { peer: p, msg, .. } if p == *peer => {
                        if msg_id(&msg) == id {
                            if let Some(v) = take(&msg) {
                                return Ok(v);
                            }
                        }
                    }
                    ev => note(known, ev),
                }
            }
        }
    }
}

fn msg_id(msg: &Message) -> Option<u64> {
    match msg {
        Message::BlockHeaders { id, .. }
        | Message::BlockBodies { id, .. }
        | Message::Receipts { id, .. } => *id,
        _ => None,
    }
}

#[cfg(test)]
mod peer_pick_tests {
    use super::*;

    fn peer(version: u64) -> Peer {
        Peer {
            version,
            aside: None,
        }
    }

    #[test]
    fn a_silent_peer_is_set_aside_and_the_next_request_goes_to_another() {
        // two eth/101 peers, the first (lowest id) never answers
        let (a, b) = (PeerId::from([1u8; 64]), PeerId::from([2u8; 64]));
        let mut known = HashMap::from([(a, peer(101)), (b, peer(101))]);
        let now = Instant::now();
        assert_eq!(pick(&known, now, 101), Some(a));
        assert!(matches!(
            set_aside(&mut known, a, "request timed out".into()),
            Step::Err(_)
        ));
        assert_eq!(pick(&known, Instant::now(), 101), Some(b));
        // after the aside period the first peer can be picked again
        assert_eq!(
            pick(&known, Instant::now() + ASIDE + Duration::from_secs(1), 101),
            Some(a)
        );
        // a stop is not the peer's fault
        let mut known = HashMap::from([(a, peer(101))]);
        let _ = set_aside(&mut known, a, "stopped".into());
        assert_eq!(pick(&known, Instant::now(), 101), Some(a));
    }

    #[test]
    fn an_eth100_peer_is_picked_for_the_epoch_walk_only() {
        let a = PeerId::from([1u8; 64]);
        let known = HashMap::from([(a, peer(100))]);
        assert_eq!(pick(&known, Instant::now(), 101), None);
        assert_eq!(pick(&known, Instant::now(), 100), Some(a));
    }

    /// An id-less eth/100 reply is taken from an eth/100 peer, an id'd one from an eth/101 peer, and
    /// the same chain gives the same rows either way.
    #[tokio::test]
    async fn an_eth100_reply_is_accepted_like_an_eth101_one() {
        let (a, b) = (PeerId::from([1u8; 64]), PeerId::from([2u8; 64]));
        let mut known = HashMap::from([(a, peer(100)), (b, peer(101))]);
        let hs = vec![Header::default()];
        let (tx, mut rx) = mpsc::channel(4);
        let (_stop_tx, mut stop) = watch::channel(false);
        let reply = |peer, id| Event::Message {
            peer,
            msg: Message::BlockHeaders {
                id,
                headers: hs.clone(),
            },
            held: Default::default(),
        };
        let take = |m: &Message| match m {
            Message::BlockHeaders { headers, .. } => Some(headers.clone()),
            _ => None,
        };
        tx.send(reply(a, None)).await.unwrap();
        let got100 = wait_msg(&mut rx, &mut known, &a, 7, &mut stop, take).await;
        tx.send(reply(b, Some(7))).await.unwrap();
        let got101 = wait_msg(&mut rx, &mut known, &b, 7, &mut stop, take).await;
        assert_eq!(got100, Ok(hs.clone()));
        assert_eq!(got101, Ok(hs));
    }
}

/// The backfill barrier `from`, raised to the first block the node keeps (`floor`, 0 for none).
fn above_floor(from: Option<u64>, floor: u64) -> Option<u64> {
    from.map(|f| f.max(floor))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::core::Opts;
    use xone_chainspec::{EthereumNetwork, Network};

    fn service(
        spec: xone_chainspec::ChainSpec,
        g: &xone_chainspec::Genesis,
        tag: &str,
    ) -> BackfillService {
        let dir = std::env::temp_dir().join(format!("xone-backfill-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let opts = Opts {
            pre_merge_drop: true,
            ..Opts::default()
        };
        let core =
            std::sync::Arc::new(Core::open_opts(spec, g, &dir.join("xone"), 0, opts).unwrap());
        let peers = Peers::new(
            xone_net::peers::Config::new("backfill", core.spec.chain_id, core.genesis),
            secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap(),
        )
        .0;
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        BackfillService::new(core, peers, rt.handle().clone(), Some(0), Some(7))
    }

    #[test]
    fn a_pre_merge_drop_never_asks_peers_for_the_pruned_blocks() {
        let net = EthereumNetwork::Mainnet;
        let s = service(net.spec().unwrap(), &net.genesis().unwrap(), "eth");
        let merge = xone_chainspec::merge_block(&s.core.spec);
        assert!(merge > 15_000_000, "{merge}");
        assert_eq!((s.bodies_from, s.receipts_from), (Some(merge), Some(merge)));
        // XDC ignores the flag: the barriers stay as given
        let x = Network::Apothem;
        let s = service(x.spec(), &x.genesis().unwrap(), "xdc");
        assert_eq!((s.bodies_from, s.receipts_from), (Some(0), Some(7)));
        assert_eq!(above_floor(None, merge), None);
        assert_eq!(above_floor(Some(merge + 5), merge), Some(merge + 5));
    }

    /// The rows of a synthetic header chain are the switches a full import records (round rule), and
    /// the stored row reads back as the same switch.
    #[test]
    fn switch_rows_are_the_switches_import_would_write() {
        use xone_primitives::{BlockInfo, ExtraFieldsV2, QuorumCert};
        let mut spec = Network::Apothem.spec();
        spec.xdpos.epoch = 10;
        let v2 = spec.xdpos.v2.as_mut().unwrap();
        v2.switch_block = 3;
        v2.switch_epoch = 0;
        let chain: Vec<Header> = (3..=45u64)
            .map(|n| Header {
                number: n,
                extra_data: ExtraFieldsV2 {
                    round: n,
                    quorum_cert: QuorumCert {
                        proposed_block_info: BlockInfo {
                            hash: alloy_primitives::B256::ZERO,
                            round: n - 1,
                            number: n - 1,
                        },
                        signatures: vec![],
                        gap_number: 0,
                    },
                }
                .encode_extra()
                .into(),
                ..Header::default()
            })
            .collect();
        let rows = switch_rows(&spec, &chain);
        // the V2 switch block, the first V2 block (its QC is that block), then each round multiple of 10
        assert_eq!(
            rows.iter().map(|(n, _)| *n).collect::<Vec<_>>(),
            [3, 4, 10, 20, 30, 40]
        );
        let w = switch_of_row(20, &rows[3].1).unwrap();
        assert_eq!((w.hash, w.round, w.epoch), (chain[17].hash(), 20, 2));
    }

    /// A reply whose parent link is broken is refused and nothing is written; a good one writes the
    /// switch rows and the oldest header becomes the anchor.
    #[test]
    fn a_reply_is_checked_before_its_rows_are_written() {
        use xone_primitives::{BlockInfo, ExtraFieldsV2, QuorumCert};
        let x = Network::Apothem;
        let s = service(x.spec(), &x.genesis().unwrap(), "reply");
        let sb = s.core.spec.xdpos.v2.as_ref().unwrap().switch_block;
        let mut parent = alloy_primitives::B256::ZERO;
        let mut chain: Vec<Header> = Vec::new();
        for n in sb..=sb + 1800 {
            let round = n - sb + 900;
            let h = Header {
                number: n,
                parent_hash: parent,
                extra_data: ExtraFieldsV2 {
                    round,
                    quorum_cert: QuorumCert {
                        proposed_block_info: BlockInfo {
                            hash: alloy_primitives::B256::ZERO,
                            round: round - 1,
                            number: n - 1,
                        },
                        signatures: vec![],
                        gap_number: 0,
                    },
                }
                .encode_extra()
                .into(),
                ..Header::default()
            };
            parent = h.hash();
            chain.push(h);
        }
        chain.reverse(); // newest first, as a reverse request answers
        let rows = |c: &Core| {
            c.chain
                .with_store(|st| st.reader().rows(T::ConsensusEpoch))
                .unwrap()
                .iter()
                .map(|(n, _)| *n)
                .collect::<Vec<_>>()
        };
        let anchor = chain[0].hash();
        let mut broken = chain.clone();
        broken[5].parent_hash = alloy_primitives::B256::repeat_byte(9);
        assert!(matches!(
            apply_reply(&s.core, anchor, &broken),
            Err(Bad::Peer(_))
        ));
        assert!(rows(&s.core).is_empty(), "nothing written");
        let ((n, h), line) = apply_reply(&s.core, anchor, &chain).ok().unwrap();
        assert!(line.contains("anchor block"), "{line}");
        assert_eq!((n, h), (sb, chain[1800].hash()));
        assert_eq!(rows(&s.core), [sb, sb + 1, sb + 900, sb + 1800]);
    }

    #[test]
    fn epoch_walk_sets_aside_peer_with_empty_reply_for_unknown_anchor() {
        epoch_walk_with_header_replies(EpochReply::Empty);
    }

    #[test]
    fn epoch_walk_ignores_an_unrelated_legacy_header_reply() {
        epoch_walk_with_header_replies(EpochReply::Unrelated);
    }

    #[test]
    fn epoch_walk_sets_aside_legacy_peer_with_a_broken_parent_link() {
        epoch_walk_with_header_replies(EpochReply::BrokenLink);
    }

    #[test]
    fn epoch_walk_ignores_a_legacy_header_reply_longer_than_the_batch() {
        epoch_walk_with_header_replies(EpochReply::TooLong);
    }

    #[derive(Clone, Copy)]
    enum EpochReply {
        Empty,
        Unrelated,
        TooLong,
        BrokenLink,
    }

    fn epoch_walk_with_header_replies(reply: EpochReply) {
        let legacy = !matches!(reply, EpochReply::Empty);
        let unrelated = matches!(reply, EpochReply::Unrelated);
        let net = Network::Apothem;
        let dir = tempfile::tempdir().unwrap();
        let core = std::sync::Arc::new(
            Core::open(
                net.spec(),
                &net.genesis().unwrap(),
                &dir.path().join("xone"),
                0,
            )
            .unwrap(),
        );
        let switch = core.spec.xdpos.v2.as_ref().unwrap().switch_block;
        let rt = tokio::runtime::Runtime::new().unwrap();
        let _in_rt = rt.enter();
        let cfg = || {
            let mut cfg =
                xone_net::peers::Config::new("backfill-test", core.spec.chain_id, core.genesis);
            if legacy {
                cfg.versions = vec![100];
            }
            cfg
        };
        let key = |b: u8| secp256k1::SecretKey::from_secret_bytes([b; 32]).unwrap();
        let (us, mut urx) = Peers::new(cfg(), key(0x21));
        let (honest, mut hrx) = Peers::new(cfg(), key(0x22));
        let (a, b) = tokio::io::duplex(1 << 20);
        let (to_us, to_honest) = rt.block_on(async {
            tokio::join!(honest.attach(a, None), us.attach(b, Some(honest.id())))
        });
        let (_to_us, to_honest) = (to_us.unwrap(), to_honest.unwrap());
        let mut known = connected(&us);
        if legacy {
            assert_eq!(known.get(&to_honest).map(|p| p.version), Some(100));
        }
        let anchor_header = Header {
            number: switch + 10_000,
            ..Header::default()
        };
        let expected_anchor = Some((anchor_header.number, anchor_header.hash()));
        let server = honest.clone();
        let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let asked2 = asked.clone();
        rt.spawn(async move {
            while let Some(ev) = hrx.recv().await {
                if let Event::Message {
                    peer,
                    msg: Message::GetBlockHeaders { id, query },
                    ..
                } = ev
                {
                    asked2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    if matches!(reply, EpochReply::TooLong) {
                        // starts at the anchor, one header more than a request asks for
                        let len = usize::try_from(EPOCH_BATCH).unwrap() + 1;
                        let headers = vec![anchor_header.clone(); len];
                        server
                            .send(&peer, Message::BlockHeaders { id, headers })
                            .expect("the long reply is sent");
                    }
                    let headers = match query.origin {
                        Origin::Number(number) => vec![Header {
                            number,
                            ..Header::default()
                        }],
                        Origin::Hash(_) if matches!(reply, EpochReply::BrokenLink) => vec![
                            anchor_header.clone(),
                            Header {
                                number: anchor_header.number - 1,
                                ..Header::default()
                            },
                        ],
                        Origin::Hash(_) => vec![],
                    };
                    let _ = server.send(&peer, Message::BlockHeaders { id, headers });
                }
            }
        });
        if unrelated {
            us.send(
                &to_honest,
                Message::GetBlockHeaders {
                    id: None,
                    query: GetHeaders {
                        origin: Origin::Number(1),
                        amount: 1,
                        skip: 0,
                        reverse: false,
                    },
                },
            )
            .unwrap();
        }
        let mut anchor = expected_anchor;
        let mut next_id = ID_BASE;
        let (_stop_tx, mut stop) = watch::channel(false);
        let out = rt.block_on(epoch_step(
            &core,
            &us,
            &mut urx,
            &mut known,
            &mut next_id,
            &mut anchor,
            &mut stop,
        ));
        match reply {
            EpochReply::BrokenLink => {
                assert!(matches!(&out, Out::Err(e) if e.contains("is not the parent of")))
            }
            _ => assert!(matches!(&out, Out::Err(e) if e == "no header at the anchor")),
        }
        let why = match out {
            Out::Err(e) => format!("Err({e})"),
            Out::Wait(w) => format!("Wait({w})"),
            Out::More(m) => format!("More({m})"),
            Out::Done => "Done".into(),
        };
        assert!(us.banned().is_empty(), "{why}; banned {:?}", us.banned());
        assert_eq!(
            asked.load(std::sync::atomic::Ordering::SeqCst),
            1 + usize::from(unrelated)
        );
        assert!(
            known.get(&to_honest).is_some_and(|p| p.aside.is_some()),
            "{why}"
        );
        assert_eq!(anchor, expected_anchor);
    }
}

#[cfg(test)]
mod prefix_answer_tests {
    use super::*;
    use xone_net::eth::{BlockBody, Raw};

    fn empty_body() -> BlockBody {
        BlockBody {
            transactions: vec![],
            uncles: vec![],
            withdrawals: None,
            epoch_proof: None,
        }
    }

    fn peer_state() -> (PeerId, HashMap<PeerId, Peer>) {
        let a = PeerId::from([1u8; 64]);
        (
            a,
            HashMap::from([(
                a,
                Peer {
                    version: 101,
                    aside: None,
                },
            )]),
        )
    }

    async fn feed_bodies(count: usize, asked: usize) -> Result<Vec<BlockBody>, String> {
        let (a, mut known) = peer_state();
        let (tx, mut rx) = mpsc::channel(4);
        let (_stop_tx, mut stop) = watch::channel(false);
        let bodies: Vec<BlockBody> = (0..count).map(|_| empty_body()).collect();
        tx.send(Event::Message {
            peer: a,
            msg: Message::BlockBodies {
                id: Some(7),
                bodies,
            },
            held: Default::default(),
        })
        .await
        .unwrap();
        wait_bodies(&mut rx, &mut known, &a, 7, asked, &mut stop).await
    }

    async fn feed_receipts(
        count: usize,
        last_incomplete: bool,
        asked: usize,
    ) -> Result<Vec<Raw>, String> {
        let (a, mut known) = peer_state();
        let (tx, mut rx) = mpsc::channel(4);
        let (_stop_tx, mut stop) = watch::channel(false);
        let per_block: Vec<Raw> = (0..count)
            .map(|_| Raw(alloy_primitives::Bytes::from_static(&[0xc0])))
            .collect();
        tx.send(Event::Message {
            peer: a,
            msg: Message::Receipts {
                id: Some(7),
                last_incomplete,
                per_block,
            },
            held: Default::default(),
        })
        .await
        .unwrap();
        wait_receipts(&mut rx, &mut known, &a, 7, asked, &mut stop).await
    }

    /// A peer that stops at its 2 MiB soft limit returns a prefix of the bodies asked. The prefix
    /// is kept, and the caller asks only for the missing tail.
    #[tokio::test]
    async fn capped_body_prefix_is_accepted_not_rejected() {
        let got = feed_bodies(90, 128).await;
        assert_eq!(got.as_ref().map(Vec::len), Ok(90), "{got:?}");
    }

    #[tokio::test]
    async fn control_full_body_answer_is_accepted() {
        let got = feed_bodies(128, 128).await;
        assert_eq!(got.as_ref().map(Vec::len), Ok(128), "{got:?}");
    }

    /// An empty answer means the peer does not hold the first hash, and a longer answer is not a
    /// prefix of the request: both stay failures.
    #[tokio::test]
    async fn empty_or_overlong_body_answer_is_still_refused() {
        assert!(feed_bodies(0, 128).await.is_err());
        assert!(feed_bodies(129, 128).await.is_err());
    }

    #[tokio::test]
    async fn capped_receipt_prefix_is_accepted_not_rejected() {
        let got = feed_receipts(40, false, 128).await;
        assert_eq!(got.as_ref().map(Vec::len), Ok(40), "{got:?}");
        let full = feed_receipts(128, false, 128).await;
        assert_eq!(full.as_ref().map(Vec::len), Ok(128), "{full:?}");
        assert!(feed_receipts(0, false, 128).await.is_err());
        assert!(feed_receipts(129, false, 128).await.is_err());
    }

    /// The last receipt list of an answer cut by the packet limit is dropped, so that block is
    /// asked for again instead of failing its receipts root.
    #[tokio::test]
    async fn incomplete_last_receipt_list_is_dropped() {
        let got = feed_receipts(40, true, 128).await;
        assert_eq!(got.as_ref().map(Vec::len), Ok(39), "{got:?}");
        assert!(feed_receipts(1, true, 128).await.is_err());
    }

    /// A peer that answers bodies and receipts with at most `cap` blocks per request, as a peer
    /// that stops at its soft limit does, and records the hashes of every request it got.
    struct CappedPeer {
        us: Peers,
        peer: PeerId,
        events: mpsc::Receiver<Event>,
        known: HashMap<PeerId, Peer>,
        asked: std::sync::Arc<std::sync::Mutex<Vec<Vec<alloy_primitives::B256>>>>,
        _server: Peers,
    }

    fn body_of(h: &alloy_primitives::B256) -> xone_net::eth::BlockBody {
        xone_net::eth::BlockBody {
            transactions: vec![xone_net::eth::Raw(
                alloy_rlp::encode(alloy_primitives::Bytes::copy_from_slice(&h[..4])).into(),
            )],
            uncles: vec![],
            withdrawals: None,
            epoch_proof: None,
        }
    }

    fn receipts_of_hash(h: &alloy_primitives::B256) -> xone_net::eth::Raw {
        let one = alloy_rlp::encode(alloy_primitives::Bytes::copy_from_slice(&h[..4]));
        xone_net::eth::Raw(alloy_rlp::encode(vec![alloy_primitives::Bytes::from(one)]).into())
    }

    async fn capped_peer(cap: usize, answer_empty: bool) -> CappedPeer {
        let cfg =
            || xone_net::peers::Config::new("backfill-prefix", 51, alloy_primitives::B256::ZERO);
        let key = |b: u8| secp256k1::SecretKey::from_secret_bytes([b; 32]).unwrap();
        let (us, events) = Peers::new(cfg(), key(0x31));
        let (server, mut srx) = Peers::new(cfg(), key(0x32));
        let (a, b) = tokio::io::duplex(1 << 20);
        let (peer, _) = tokio::join!(us.attach(a, None), server.attach(b, Some(us.id())));
        let peer = peer.unwrap();
        let known = connected(&us);
        let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let asked2 = asked.clone();
        let srv = server.clone();
        tokio::spawn(async move {
            while let Some(ev) = srx.recv().await {
                let Event::Message { peer, msg, .. } = ev else {
                    continue;
                };
                let reply = match msg {
                    Message::GetBlockBodies { id, hashes } => {
                        asked2.lock().unwrap().push(hashes.clone());
                        let take = if answer_empty {
                            0
                        } else {
                            cap.min(hashes.len())
                        };
                        Message::BlockBodies {
                            id,
                            bodies: hashes[..take].iter().map(body_of).collect(),
                        }
                    }
                    Message::GetReceipts { id, hashes, .. } => {
                        asked2.lock().unwrap().push(hashes.clone());
                        let take = if answer_empty {
                            0
                        } else {
                            cap.min(hashes.len())
                        };
                        Message::Receipts {
                            id,
                            last_incomplete: false,
                            per_block: hashes[..take].iter().map(receipts_of_hash).collect(),
                        }
                    }
                    _ => continue,
                };
                let _ = srv.send(&peer, reply);
            }
        });
        CappedPeer {
            us,
            peer,
            events,
            known,
            asked,
            _server: server,
        }
    }

    fn hash_list(n: u8) -> Vec<alloy_primitives::B256> {
        (1..=n).map(alloy_primitives::B256::repeat_byte).collect()
    }

    /// A 2-per-answer peer serves 7 bodies as 2 + 2 + 2 + 1: the first prefix is kept and each
    /// follow-up asks only for the hashes not yet delivered, so the batch completes in order.
    #[tokio::test]
    async fn capped_body_prefixes_are_completed_by_asking_only_for_the_missing_tail() {
        let mut c = capped_peer(2, false).await;
        let hashes = hash_list(7);
        let (_stop_tx, mut stop) = watch::channel(false);
        let first = vec![body_of(&hashes[0]), body_of(&hashes[1])];
        let got = fill_bodies(
            &c.us,
            &mut c.events,
            &mut c.known,
            &c.peer,
            &mut (1u64 << 40),
            &hashes,
            first,
            &mut stop,
        )
        .await;
        let got = got.unwrap_or_else(|_| panic!("fill failed"));
        assert_eq!(got, hashes.iter().map(body_of).collect::<Vec<_>>());
        let asked = c.asked.lock().unwrap().clone();
        assert_eq!(
            asked,
            vec![
                hashes[2..].to_vec(),
                hashes[4..].to_vec(),
                hashes[6..].to_vec()
            ]
        );
    }

    #[tokio::test]
    async fn capped_receipt_prefixes_are_completed_by_asking_only_for_the_missing_tail() {
        let mut c = capped_peer(3, false).await;
        let hashes = hash_list(7);
        let (_stop_tx, mut stop) = watch::channel(false);
        let first = vec![receipts_of_hash(&hashes[0])];
        let got = fill_receipts(
            &c.us,
            &mut c.events,
            &mut c.known,
            &c.peer,
            &mut (1u64 << 40),
            &hashes,
            first,
            &mut stop,
        )
        .await;
        let got = got.unwrap_or_else(|_| panic!("fill failed"));
        assert_eq!(got, hashes.iter().map(receipts_of_hash).collect::<Vec<_>>());
        let asked = c.asked.lock().unwrap().clone();
        assert_eq!(asked, vec![hashes[1..].to_vec(), hashes[4..].to_vec()]);
    }

    /// A full first answer asks nothing more, and a peer that answers the tail empty is set aside.
    #[tokio::test]
    async fn a_full_answer_asks_no_tail_and_an_empty_tail_sets_the_peer_aside() {
        let mut c = capped_peer(2, false).await;
        let hashes = hash_list(3);
        let (_stop_tx, mut stop) = watch::channel(false);
        let full: Vec<_> = hashes.iter().map(body_of).collect();
        let got = fill_bodies(
            &c.us,
            &mut c.events,
            &mut c.known,
            &c.peer,
            &mut (1u64 << 40),
            &hashes,
            full.clone(),
            &mut stop,
        )
        .await;
        assert!(matches!(got, Ok(g) if g == full));
        assert!(c.asked.lock().unwrap().is_empty());

        let mut e = capped_peer(2, true).await;
        let got = fill_bodies(
            &e.us,
            &mut e.events,
            &mut e.known,
            &e.peer,
            &mut (1u64 << 40),
            &hashes,
            vec![body_of(&hashes[0])],
            &mut stop,
        )
        .await;
        assert!(matches!(got, Err(FillError::Aside(_))));
    }
}
