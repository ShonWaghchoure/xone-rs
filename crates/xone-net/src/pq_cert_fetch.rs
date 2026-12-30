use std::collections::{BTreeMap, BTreeSet, VecDeque};

use alloy_primitives::{Bytes, B256};

use crate::pq_sidecar::{
    CertByHashMsg, CertChunkMsg, CertFetchError, CertKind, GetCertByHash, CERT_FETCH_TIMEOUT_TICKS,
    MAX_CERT_FETCH_BYTES, MAX_CERT_FETCH_TICKS, MAX_INFLIGHT_CERT_FETCHES,
};

pub const RESERVED_CERT_FETCHES: usize = 8;
pub const MAX_CERT_FETCHES_PER_PEER: usize = 4;
pub const MAX_NAMED_CERTS_PER_PEER: usize = 8;
pub const MAX_SYNC_REFS_PER_PEER_PER_TICK: u32 = 32;
pub const MAX_SILENT_CERT_FETCHES: u32 = 16;
pub const MAX_CERT_MISSES: u32 = 16;
pub const CERT_MISS_DECAY_TICKS: u64 = 64;
pub const FAILED_CERT_TICKS: u64 = 6;
pub const MAX_FAILED_CERTS: usize = 16 * 1024;
const MAX_LATE_CERT_REQUESTS: usize = 16;

pub type CertKey = (CertKind, B256);

#[derive(Clone, Debug)]
struct Inflight {
    peer: u64,
    request_id: u64,
    started: u64,
    progress: u64,
    count: u8,
    parts: BTreeMap<u8, Bytes>,
    sent: bool,
}

#[derive(Clone, Debug, Default)]
struct PeerCerts {
    reserved: bool,
    named: VecDeque<CertKey>,
    turn: u64,
    window: u64,
    refs: u32,
    misses: u32,
    silent: u32,
    late: VecDeque<(u64, CertKey)>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExpiredCerts {
    pub given_up: Vec<CertKey>,
    pub silent: Vec<u64>,
}

/// Bounded, deduplicating fetcher for missing QC/TC certificates referenced by `SyncInfoRef`.
#[derive(Clone, Debug, Default)]
pub struct CertRefFetcher {
    last_request_id: u64,
    last_turn: u64,
    wanted: BTreeSet<CertKey>,
    inflight: BTreeMap<CertKey, Inflight>,
    peers: BTreeMap<u64, PeerCerts>,
    given_up: Vec<CertKey>,
    failed: BTreeMap<CertKey, (u64, Option<u64>)>,
    tick: u64,
}

impl CertRefFetcher {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn inflight_len(&self) -> usize {
        self.inflight.len()
    }

    pub fn is_wanted(&self, kind: CertKind, cert_hash: B256) -> bool {
        self.wanted.contains(&(kind, cert_hash))
    }

    pub fn note_ref(
        &mut self,
        peer: u64,
        reserved: bool,
        certs: [CertKey; 2],
        now_tick: u64,
    ) -> Option<bool> {
        let p = self.peer(peer, reserved);
        if p.window != now_tick {
            (p.window, p.refs) = (now_tick, 0);
        }
        if p.refs >= MAX_SYNC_REFS_PER_PEER_PER_TICK {
            return None;
        }
        p.refs += 1;
        for key in certs {
            self.name(peer, key);
        }
        let [a, b] = certs.map(|key| {
            let other = self
                .failed
                .get(&key)
                .is_some_and(|(_, by)| *by != Some(peer));
            other && self.failed.remove(&key).is_some()
        });
        Some(a || b)
    }

    pub fn request(
        &mut self,
        from: Option<(u64, bool)>,
        kind: CertKind,
        cert_hash: B256,
    ) -> Result<bool, CertFetchError> {
        if cert_hash.is_zero() {
            return Err(CertFetchError::ZeroHash);
        }
        let key = (kind, cert_hash);
        let new = self.wanted.insert(key);
        self.failed.remove(&key);
        if let Some((peer, reserved)) = from {
            self.peer(peer, reserved);
            self.name(peer, key);
        }
        Ok(!self.forget_unnamed(&key, from.map(|f| f.0)) && new)
    }

    pub fn drain(&mut self, now_tick: u64) -> Vec<(u64, GetCertByHash)> {
        let mut out = Vec::new();
        while let Some((peer, key)) = self.next() {
            let turn = self.next_turn();
            if let Some(p) = self.peers.get_mut(&peer) {
                p.named.retain(|k| *k != key);
                p.turn = turn;
            }
            self.last_request_id = self.last_request_id.saturating_add(1);
            self.inflight.insert(
                key,
                Inflight {
                    peer,
                    request_id: self.last_request_id,
                    started: now_tick,
                    progress: now_tick,
                    count: 0,
                    parts: BTreeMap::new(),
                    sent: true,
                },
            );
            out.push((
                peer,
                GetCertByHash {
                    request_id: self.last_request_id,
                    kind: key.0,
                    cert_hash: key.1,
                },
            ));
        }
        out
    }

    pub fn mark_unsent(&mut self, req: &GetCertByHash) {
        if let Some(f) = self.inflight.get_mut(&(req.kind, req.cert_hash)) {
            f.sent &= f.request_id != req.request_id;
        }
    }

    /// Take one chunk of a certificate answer. It is held only for the open fetch it answers, so a peer
    /// has at most [`MAX_CERT_FETCHES_PER_PEER`] partial certificates here. Returns the whole answer
    /// after its last chunk. A chunk that contradicts the ones held ends the fetch from this peer.
    pub fn on_chunk(
        &mut self,
        peer: u64,
        msg: CertChunkMsg,
        now_tick: u64,
    ) -> Result<Option<CertByHashMsg>, CertFetchError> {
        let key = (msg.kind, msg.cert_hash);
        let Some(p) = self.peers.get_mut(&peer) else {
            return Err(CertFetchError::UnknownResponse);
        };
        let Some(f) = self
            .inflight
            .get_mut(&key)
            .filter(|f| f.peer == peer && f.request_id == msg.request_id)
        else {
            if p.late.contains(&(msg.request_id, key)) {
                p.silent = 0;
            }
            return Err(CertFetchError::UnknownResponse);
        };
        p.silent = 0;
        let clash = (f.count != 0 && f.count != msg.count)
            || f.parts.get(&msg.index).is_some_and(|b| *b != msg.payload);
        if clash {
            self.inflight.remove(&key);
            self.give_up_unnamed(key, peer);
            return Err(CertFetchError::Malformed);
        }
        if f.parts.contains_key(&msg.index) {
            return Ok(None);
        }
        f.count = msg.count;
        f.progress = now_tick;
        f.parts.insert(msg.index, msg.payload);
        if f.parts.len() < usize::from(f.count) {
            return Ok(None);
        }
        let mut payload = Vec::with_capacity(f.parts.values().map(|b| b.len()).sum());
        for part in std::mem::take(&mut f.parts).into_values() {
            payload.extend_from_slice(&part);
        }
        f.count = 0;
        Ok(Some(CertByHashMsg {
            request_id: msg.request_id,
            kind: msg.kind,
            cert_hash: msg.cert_hash,
            payload: Some(payload.into()),
        }))
    }

    /// Bytes of the chunks held for `peer`.
    pub fn partial_bytes(&self, peer: u64) -> usize {
        self.inflight
            .values()
            .filter(|f| f.peer == peer)
            .flat_map(|f| f.parts.values())
            .map(|b| b.len())
            .sum()
    }

    /// Validate and complete a certificate response. Rejects unknown, oversized, or hash-mismatched
    /// responses.
    pub fn on_response(
        &mut self,
        peer: u64,
        msg: CertByHashMsg,
        payload_hash: impl FnOnce(&[u8]) -> B256,
    ) -> Result<Option<Bytes>, CertFetchError> {
        let key = (msg.kind, msg.cert_hash);
        let current = self
            .inflight
            .get(&key)
            .is_some_and(|f| f.peer == peer && f.request_id == msg.request_id);
        let Some(p) = self.peers.get_mut(&peer) else {
            return Err(CertFetchError::UnknownResponse);
        };
        let late = p.late.iter().position(|l| *l == (msg.request_id, key));
        if let Some(i) = late {
            p.late.remove(i);
        } else if !current {
            return Err(CertFetchError::UnknownResponse);
        }
        p.silent = 0;
        if !self.wanted.contains(&key) {
            return Err(CertFetchError::UnknownResponse);
        }
        let result = match msg.payload {
            None => Ok(None),
            Some(b) if b.is_empty() || b.len() > MAX_CERT_FETCH_BYTES => {
                Err(CertFetchError::TooLarge)
            }
            Some(b) if payload_hash(&b) != msg.cert_hash => Err(CertFetchError::HashMismatch),
            Some(b) => Ok(Some(b)),
        };
        if matches!(result, Ok(Some(_))) {
            self.inflight.remove(&key);
            self.wanted.remove(&key);
            for p in self.peers.values_mut() {
                p.named.retain(|k| *k != key);
            }
        } else if current && (result.is_ok() || self.is_named(&key)) {
            self.inflight.remove(&key);
            self.forget_unnamed(&key, Some(peer));
        }
        result
    }

    /// Expire timed-out fetches so missing certificates never stall consensus.
    pub fn expire_timeouts(&mut self, now_tick: u64) -> ExpiredCerts {
        self.tick = now_tick;
        self.failed
            .retain(|_, (at, _)| now_tick.saturating_sub(*at) < FAILED_CERT_TICKS);
        let mut silent = Vec::new();
        let expired: Vec<CertKey> = self
            .inflight
            .iter()
            .filter(|(_, f)| {
                now_tick.saturating_sub(f.progress) >= CERT_FETCH_TIMEOUT_TICKS
                    || now_tick.saturating_sub(f.started) >= MAX_CERT_FETCH_TICKS
            })
            .map(|(k, _)| *k)
            .collect();
        for key in expired {
            let Some(f) = self.inflight.remove(&key) else {
                continue;
            };
            if let Some(p) = self.peers.get_mut(&f.peer).filter(|_| f.sent) {
                p.misses = p.misses.saturating_add(1).min(MAX_CERT_MISSES);
                p.silent = p.silent.saturating_add(u32::from(f.parts.is_empty()));
                p.late.push_back((f.request_id, key));
                if p.late.len() > MAX_LATE_CERT_REQUESTS {
                    p.late.pop_front();
                }
                if p.silent > MAX_SILENT_CERT_FETCHES {
                    silent.push(f.peer);
                }
            }
            self.give_up_unnamed(key, f.peer);
        }
        if now_tick.is_multiple_of(CERT_MISS_DECAY_TICKS) {
            for p in self.peers.values_mut() {
                p.misses = p.misses.saturating_sub(1);
            }
        }
        ExpiredCerts {
            given_up: std::mem::take(&mut self.given_up),
            silent,
        }
    }

    pub fn remove_peer(&mut self, peer: u64) {
        let mut keys: Vec<CertKey> = self
            .peers
            .remove(&peer)
            .into_iter()
            .flat_map(|p| p.named)
            .collect();
        self.inflight.retain(|k, f| {
            if f.peer == peer {
                keys.push(*k);
            }
            f.peer != peer
        });
        for key in keys {
            self.give_up_unnamed(key, peer);
        }
    }

    fn next_turn(&mut self) -> u64 {
        self.last_turn = self.last_turn.saturating_add(1);
        self.last_turn
    }

    fn peer(&mut self, peer: u64, reserved: bool) -> &mut PeerCerts {
        if !self.peers.contains_key(&peer) {
            let turn = self.next_turn();
            self.peers.entry(peer).or_default().turn = turn;
        }
        let p = self.peers.entry(peer).or_default();
        p.reserved = reserved;
        p
    }

    fn name(&mut self, peer: u64, key: CertKey) {
        if key.1.is_zero() || self.inflight.get(&key).is_some_and(|f| f.peer == peer) {
            return;
        }
        let Some(p) = self.peers.get_mut(&peer) else {
            return;
        };
        if p.named.contains(&key) {
            return;
        }
        let mut dropped = None;
        if p.named.len() >= MAX_NAMED_CERTS_PER_PEER {
            let spare = p.named.iter().position(|k| !self.wanted.contains(k));
            dropped = p.named.remove(spare.unwrap_or(0));
        }
        p.named.push_back(key);
        if let Some(old) = dropped {
            self.give_up_unnamed(old, peer);
        }
    }

    fn forget_unnamed(&mut self, key: &CertKey, by: Option<u64>) -> bool {
        let gone =
            !self.inflight.contains_key(key) && !self.is_named(key) && self.wanted.remove(key);
        if gone && self.failed.len() < MAX_FAILED_CERTS {
            self.failed.insert(*key, (self.tick, by));
        }
        gone
    }

    fn is_named(&self, key: &CertKey) -> bool {
        self.peers.values().any(|p| p.named.contains(key))
    }

    fn give_up_unnamed(&mut self, key: CertKey, by: u64) {
        if self.forget_unnamed(&key, Some(by)) {
            self.given_up.push(key);
        }
    }

    fn next(&self) -> Option<(u64, CertKey)> {
        if self.inflight.len() >= MAX_INFLIGHT_CERT_FETCHES
            || self.inflight.len() >= self.wanted.len()
        {
            return None;
        }
        let mut held = BTreeMap::<u64, usize>::new();
        let mut open = 0;
        for f in self.inflight.values() {
            *held.entry(f.peer).or_default() += 1;
            open += usize::from(!self.peers.get(&f.peer).is_some_and(|p| p.reserved));
        }
        let open_full = open >= MAX_INFLIGHT_CERT_FETCHES - RESERVED_CERT_FETCHES;
        let mut best = BTreeMap::new();
        for (id, p) in &self.peers {
            if (open_full && !p.reserved)
                || held.get(id).copied().unwrap_or(0) >= MAX_CERT_FETCHES_PER_PEER
            {
                continue;
            }
            for (at, key) in p.named.iter().enumerate() {
                if self.wanted.contains(key) && !self.inflight.contains_key(key) {
                    let rank = (!p.reserved, p.misses, p.turn, at, *id);
                    let b = best.entry(*key).or_insert(rank);
                    *b = rank.min(*b);
                }
            }
        }
        best.into_iter()
            .min_by_key(|(_, (open, _, turn, at, _))| (*open, *turn, *at))
            .map(|(key, (.., id))| (id, key))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use alloy_primitives::keccak256;

    const OPEN: usize = MAX_INFLIGHT_CERT_FETCHES - RESERVED_CERT_FETCHES;

    fn cert(peer: u64, i: u64) -> (Bytes, CertKey) {
        let raw = Bytes::from([peer.to_be_bytes(), i.to_be_bytes()].concat());
        let hash = keccak256(&raw);
        (raw, (CertKind::Tc, hash))
    }

    fn want(f: &mut CertRefFetcher, peer: u64, trusted: bool, key: CertKey) {
        f.request(Some((peer, trusted)), key.0, key.1).unwrap();
    }

    fn flood(f: &mut CertRefFetcher, peer: u64, from: u64) {
        for i in from..from + 40 {
            want(f, peer, false, cert(peer, i).1);
        }
    }

    fn answer(
        f: &mut CertRefFetcher,
        peer: u64,
        req: GetCertByHash,
        payload: Option<Bytes>,
    ) -> Result<Option<Bytes>, CertFetchError> {
        let msg = CertByHashMsg {
            request_id: req.request_id,
            kind: req.kind,
            cert_hash: req.cert_hash,
            payload,
        };
        f.on_response(peer, msg, |b| keccak256(b))
    }

    fn asked(sent: &[(u64, GetCertByHash)], key: CertKey) -> Option<(u64, GetCertByHash)> {
        sent.iter()
            .copied()
            .find(|(_, r)| (r.kind, r.cert_hash) == key)
    }

    #[test]
    fn one_peer_holds_its_share_and_waiting_certificates_follow() {
        let mut f = CertRefFetcher::new();
        for i in 0..8 {
            want(&mut f, 1, false, cert(1, i).1);
        }
        let first = f.drain(0);
        assert_eq!(first.len(), MAX_CERT_FETCHES_PER_PEER);
        assert!(f.drain(0).is_empty());
        let (raw, key) = cert(1, 0);
        let (_, req) = asked(&first, key).unwrap();
        assert_eq!(answer(&mut f, 1, req, Some(raw.clone())), Ok(Some(raw)));
        let next = f.drain(0);
        assert_eq!(next.len(), 1);
        assert!(asked(&next, cert(1, 4).1).is_some());
    }

    #[test]
    fn open_peers_never_take_the_reserved_slots() {
        let mut f = CertRefFetcher::new();
        for peer in 1..=20 {
            flood(&mut f, peer, 0);
        }
        assert_eq!(f.drain(0).len(), OPEN);
        let key = cert(99, 0).1;
        want(&mut f, 98, false, cert(98, 0).1);
        want(&mut f, 99, true, key);
        let sent = f.drain(0);
        assert_eq!(sent.len(), 1);
        assert_eq!(asked(&sent, key).unwrap().0, 99);
        for peer in 100..110 {
            for i in 0..8 {
                want(&mut f, peer, true, cert(peer, i).1);
            }
        }
        f.drain(0);
        assert_eq!(f.inflight_len(), MAX_INFLIGHT_CERT_FETCHES);
    }

    #[test]
    fn an_open_peer_gets_its_turn_among_49_flooding_sessions() {
        let mut f = CertRefFetcher::new();
        for peer in 1..=49 {
            flood(&mut f, peer, 0);
        }
        f.drain(0);
        let key = cert(500, 0).1;
        want(&mut f, 500, false, key);
        let limit = CERT_FETCH_TIMEOUT_TICKS * 50_u64.div_ceil(u64::try_from(OPEN).unwrap());
        let found = (1..=limit).find(|tick| {
            f.expire_timeouts(*tick);
            for peer in 1..=49 {
                flood(&mut f, peer, tick * 100);
            }
            let sent = f.drain(*tick);
            assert!(f.inflight_len() <= OPEN);
            asked(&sent, key).is_some()
        });
        assert!(found.is_some(), "no turn within {limit} ticks");
    }

    #[test]
    fn a_new_session_waits_behind_the_peers_already_waiting() {
        let mut f = CertRefFetcher::new();
        for peer in 1..=6 {
            flood(&mut f, peer, 0);
        }
        assert_eq!(f.drain(0).len(), OPEN);
        let key = cert(500, 0).1;
        want(&mut f, 500, false, key);
        for peer in 1..=6 {
            f.remove_peer(peer);
        }
        for peer in 1_000..1_100 {
            flood(&mut f, peer, 0);
        }
        assert_eq!(f.drain(0)[0].0, 500);
    }

    #[test]
    fn an_alternate_takes_the_slot_of_a_silent_peer_and_silent_peers_go_last() {
        let mut f = CertRefFetcher::new();
        let (raw, key) = cert(7, 0);
        want(&mut f, 1, false, key);
        assert_eq!(asked(&f.drain(0), key).unwrap().0, 1);
        want(&mut f, 2, false, key);
        assert!(f.drain(0).is_empty());
        assert_eq!(f.inflight_len(), 1);
        assert_eq!(f.expire_timeouts(4), ExpiredCerts::default());
        let (peer, req) = asked(&f.drain(4), key).unwrap();
        assert_eq!((peer, f.inflight_len()), (2, 1));
        assert_eq!(answer(&mut f, 2, req, Some(raw.clone())), Ok(Some(raw)));

        let key = cert(7, 1).1;
        want(&mut f, 1, false, key);
        want(&mut f, 2, false, key);
        assert_eq!(asked(&f.drain(5), key).unwrap().0, 2);
        let key = cert(7, 2).1;
        want(&mut f, 2, false, key);
        want(&mut f, 3, true, key);
        assert_eq!(asked(&f.drain(5), key).unwrap().0, 3);
    }

    #[test]
    fn a_missing_or_bad_answer_moves_to_the_alternate_at_once() {
        for bad in [
            None,
            Some(Bytes::from_static(b"other")),
            Some(Bytes::new()),
            Some(Bytes::from(vec![1; MAX_CERT_FETCH_BYTES + 1])),
        ] {
            let mut f = CertRefFetcher::new();
            let key = cert(7, 0).1;
            want(&mut f, 1, false, key);
            let (_, req) = f.drain(0)[0];
            want(&mut f, 2, false, key);
            let honest = bad.is_none();
            assert_eq!(answer(&mut f, 1, req, bad).is_ok(), honest);
            assert_eq!(asked(&f.drain(0), key).unwrap().0, 2);
        }
    }

    #[test]
    fn only_the_asked_peer_can_answer() {
        let mut f = CertRefFetcher::new();
        let (raw, key) = cert(7, 0);
        want(&mut f, 1, false, key);
        want(&mut f, 2, false, key);
        let (_, req) = f.drain(0)[0];
        for payload in [None, Some(raw.clone()), Some(Bytes::from_static(b"x"))] {
            assert_eq!(
                answer(&mut f, 2, req, payload),
                Err(CertFetchError::UnknownResponse)
            );
        }
        assert_eq!(f.inflight_len(), 1);
        assert_eq!(answer(&mut f, 1, req, Some(raw.clone())), Ok(Some(raw)));
    }

    #[test]
    fn a_late_answer_still_completes_a_fetch_that_moved_on() {
        let mut f = CertRefFetcher::new();
        let (raw, key) = cert(7, 0);
        want(&mut f, 1, false, key);
        let (_, slow) = f.drain(0)[0];
        want(&mut f, 2, false, key);
        f.expire_timeouts(4);
        assert_eq!(f.drain(4)[0].0, 2);
        assert_eq!(answer(&mut f, 1, slow, Some(raw.clone())), Ok(Some(raw)));
        assert_eq!((f.inflight_len(), f.wanted.len()), (0, 0));
    }

    #[test]
    fn only_a_peer_that_never_answers_is_reported() {
        let run = |reply: fn(u64) -> Option<bool>| {
            let mut f = CertRefFetcher::new();
            let mut reports = 0;
            for i in 0..100 {
                let tick = i * CERT_FETCH_TIMEOUT_TICKS;
                want(&mut f, 1, false, cert(1, i).1);
                let (_, req) = f.drain(tick)[0];
                if reply(i) == Some(false) {
                    assert_eq!(answer(&mut f, 1, req, None), Ok(None));
                }
                let out = f.expire_timeouts(tick + CERT_FETCH_TIMEOUT_TICKS);
                reports += out.silent.len();
                if reply(i) == Some(true) {
                    let _ = answer(&mut f, 1, req, Some(cert(1, i).0));
                }
            }
            reports
        };
        let limit = usize::try_from(MAX_SILENT_CERT_FETCHES).unwrap();
        assert_eq!(run(|_| None), 100 - limit);
        assert_eq!(run(|_| Some(false)), 0);
        assert_eq!(run(|_| Some(true)), 0);
        assert_eq!(run(|i| (i % 16 == 15).then_some(true)), 0);
    }

    #[test]
    fn a_burst_of_ticks_after_a_stall_and_an_unsent_request_report_nobody() {
        let mut f = CertRefFetcher::new();
        flood(&mut f, 1, 0);
        let mut asked = 0;
        for tick in 1..200 {
            asked += f.drain(tick).len();
            assert!(f.expire_timeouts(tick).silent.is_empty());
        }
        assert!(asked > 0 && asked <= MAX_NAMED_CERTS_PER_PEER);

        let mut f = CertRefFetcher::new();
        for i in 0..100 {
            let tick = i * CERT_FETCH_TIMEOUT_TICKS;
            want(&mut f, 1, false, cert(1, i).1);
            let (_, req) = f.drain(tick)[0];
            f.mark_unsent(&req);
            let out = f.expire_timeouts(tick + CERT_FETCH_TIMEOUT_TICKS);
            assert_eq!((out.given_up.len(), out.silent.len()), (1, 0));
        }
        assert_eq!(f.peers[&1].misses, 0);
    }

    #[test]
    fn references_over_the_rate_are_refused_until_the_next_tick() {
        let mut f = CertRefFetcher::new();
        let refs = |i| [cert(1, i).1, cert(2, i).1];
        for i in 0..u64::from(MAX_SYNC_REFS_PER_PEER_PER_TICK) {
            assert_eq!(f.note_ref(1, false, refs(i), 5), Some(false));
        }
        assert_eq!(f.note_ref(1, false, refs(900), 5), None);
        assert_eq!(f.note_ref(2, false, refs(900), 5), Some(false));
        assert_eq!(f.note_ref(1, false, refs(900), 6), Some(false));
        assert!(f.drain(6).is_empty(), "a name alone starts no fetch");
    }

    #[test]
    fn a_failed_certificate_is_fetched_again_when_another_peer_names_it() {
        let mut f = CertRefFetcher::new();
        let key = cert(7, 0).1;
        let other = cert(7, 1).1;
        want(&mut f, 1, false, key);
        let (_, req) = f.drain(0)[0];
        assert_eq!(answer(&mut f, 1, req, None), Ok(None));
        assert!(!f.is_wanted(key.0, key.1));
        assert_eq!(f.note_ref(1, false, [key, other], 0), Some(false));
        f.peers.get_mut(&1).unwrap().named.clear();
        assert_eq!(f.note_ref(2, false, [key, other], 0), Some(true));
        assert_eq!(f.note_ref(3, false, [key, other], 0), Some(false));
        want(&mut f, 2, false, key);
        assert_eq!(f.drain(0)[0].0, 2);
        f.expire_timeouts(4);
        assert_eq!(f.drain(4)[0].0, 3);
        f.expire_timeouts(8);
        f.expire_timeouts(8 + FAILED_CERT_TICKS);
        assert_eq!(f.note_ref(4, false, [key, other], 14), Some(false));
        assert!(f.failed.is_empty());
    }

    #[test]
    fn a_peer_that_leaves_frees_its_slots_and_its_certificates_are_given_up_or_moved() {
        let mut f = CertRefFetcher::new();
        let (shared, own) = (cert(7, 0).1, cert(7, 1).1);
        want(&mut f, 1, false, shared);
        want(&mut f, 1, false, own);
        f.drain(0);
        want(&mut f, 2, false, shared);
        f.remove_peer(1);
        assert_eq!(f.inflight_len(), 0);
        assert_eq!(f.drain(0)[0].0, 2);
        assert_eq!(f.expire_timeouts(1).given_up, vec![own]);
        assert!(!f.is_wanted(own.0, own.1));
        assert_eq!(f.request(None, own.0, own.1), Ok(false));
        assert!(!f.is_wanted(own.0, own.1));
        f.remove_peer(2);
        f.expire_timeouts(2);
        assert!(f.peers.is_empty() && f.wanted.is_empty() && f.given_up.is_empty());
    }

    #[test]
    fn tables_stay_bounded_and_consistent_under_mixed_traffic() {
        let mut f = CertRefFetcher::new();
        let mut rng = 0x9e37_79b9_u64;
        let mut open: Vec<(u64, GetCertByHash)> = Vec::new();
        let mut tick = 0;
        for _ in 0..20_000 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let peer = 1 + (rng >> 8) % 12;
            let trusted = peer > 10;
            let (raw, key) = cert(0, (rng >> 16) % 200);
            match rng % 16 {
                0..=5 => want(&mut f, peer, trusted, key),
                6..=8 => {
                    f.note_ref(peer, trusted, [key, cert(0, (rng >> 32) % 200).1], tick);
                }
                9..=12 => {
                    if let Some((p, req)) = open.pop() {
                        let good = (0..200)
                            .map(|i| cert(0, i))
                            .find(|c| c.1 .1 == req.cert_hash);
                        let payload = (rng >> 40)
                            .is_multiple_of(2)
                            .then(|| good.map_or(raw, |c| c.0));
                        let _ = answer(&mut f, p, req, payload);
                    }
                }
                13 => f.remove_peer(peer),
                _ => {
                    tick += 1;
                    f.expire_timeouts(tick);
                    assert!(f.given_up.is_empty());
                }
            }
            open.extend(f.drain(tick));
            assert!(f.inflight.len() <= MAX_INFLIGHT_CERT_FETCHES);
            assert!(f.inflight.keys().all(|k| f.wanted.contains(k)));
            assert!(f.wanted.iter().all(
                |k| f.inflight.contains_key(k) || f.peers.values().any(|p| p.named.contains(k))
            ));
            for (id, p) in &f.peers {
                assert!(p.named.len() <= MAX_NAMED_CERTS_PER_PEER);
                assert!(p.late.len() <= MAX_LATE_CERT_REQUESTS);
                assert!(p.misses <= MAX_CERT_MISSES);
                let held = f.inflight.values().filter(|i| i.peer == *id).count();
                assert!(held <= MAX_CERT_FETCHES_PER_PEER);
            }
        }
        for _ in 0..200 {
            tick += 1;
            f.expire_timeouts(tick);
            f.drain(tick);
        }
        assert!(f.wanted.is_empty() && f.inflight.is_empty() && f.failed.is_empty());
    }

    fn big(peer: u64, i: u64, len: usize) -> (Bytes, CertKey) {
        let mut raw = vec![0x5a; len];
        raw[..8].copy_from_slice(&peer.to_be_bytes());
        raw[8..16].copy_from_slice(&i.to_be_bytes());
        let hash = keccak256(&raw);
        (raw.into(), (CertKind::Tc, hash))
    }

    fn chunks(req: GetCertByHash, payload: &Bytes) -> Vec<CertChunkMsg> {
        let whole = CertByHashMsg {
            request_id: req.request_id,
            kind: req.kind,
            cert_hash: req.cert_hash,
            payload: Some(payload.clone()),
        };
        let frames = whole.encode_frames().unwrap();
        frames
            .iter()
            .map(|f| CertChunkMsg::decode(f).unwrap())
            .collect()
    }

    fn open(f: &mut CertRefFetcher, peer: u64, key: CertKey) -> GetCertByHash {
        want(f, peer, false, key);
        asked(&f.drain(0), key).unwrap().1
    }

    #[test]
    fn chunks_in_any_order_make_the_whole_answer() {
        let mut f = CertRefFetcher::new();
        let (raw, key) = big(1, 0, MAX_CERT_FETCH_BYTES);
        let req = open(&mut f, 1, key);
        let mut parts = chunks(req, &raw);
        assert_eq!(parts.len(), 8);
        parts.reverse();
        let last = parts.pop().unwrap();
        for p in parts {
            assert_eq!(f.on_chunk(1, p.clone(), 1), Ok(None));
            assert_eq!(f.on_chunk(1, p, 1), Ok(None), "the same chunk again");
        }
        let whole = f.on_chunk(1, last, 1).unwrap().unwrap();
        assert_eq!(f.partial_bytes(1), 0);
        assert_eq!(f.on_response(1, whole, |b| keccak256(b)), Ok(Some(raw)));
        assert_eq!(f.inflight_len(), 0);
    }

    #[test]
    fn a_chunk_that_contradicts_the_others_ends_the_fetch_and_asks_the_alternate() {
        for case in 0..2 {
            let mut f = CertRefFetcher::new();
            let (raw, key) = big(1, 0, 400_000);
            let req = open(&mut f, 1, key);
            want(&mut f, 2, false, key);
            let parts = chunks(req, &raw);
            assert_eq!(f.on_chunk(1, parts[0].clone(), 0), Ok(None));
            let mut bad = parts[case].clone();
            if case == 0 {
                bad.payload = vec![1; bad.payload.len()].into();
            } else {
                bad.count += 1;
            }
            assert_eq!(f.on_chunk(1, bad, 0), Err(CertFetchError::Malformed));
            assert_eq!(f.partial_bytes(1), 0);
            assert_eq!(asked(&f.drain(0), key).unwrap().0, 2);
        }
    }

    #[test]
    fn a_chunk_nobody_asked_for_is_not_held() {
        let mut f = CertRefFetcher::new();
        let (raw, key) = big(1, 0, 400_000);
        let req = open(&mut f, 1, key);
        want(&mut f, 2, false, cert(2, 0).1);
        let parts = chunks(req, &raw);
        let mut other = parts[0].clone();
        other.request_id += 1;
        let unknown = Err(CertFetchError::UnknownResponse);
        assert_eq!(f.on_chunk(1, other, 0), unknown);
        assert_eq!(f.on_chunk(2, parts[0].clone(), 0), unknown);
        assert_eq!(f.on_chunk(3, parts[0].clone(), 0), unknown);
        assert_eq!([1, 2, 3].map(|p| f.partial_bytes(p)), [0; 3]);
    }

    #[test]
    fn one_peer_holds_at_most_four_partial_certificates() {
        let mut f = CertRefFetcher::new();
        let certs: Vec<_> = (0..8).map(|i| big(1, i, MAX_CERT_FETCH_BYTES)).collect();
        for (_, key) in &certs {
            want(&mut f, 1, false, *key);
        }
        let sent = f.drain(0);
        for (raw, key) in &certs {
            let req = asked(&sent, *key).map_or(
                GetCertByHash {
                    request_id: 99,
                    kind: key.0,
                    cert_hash: key.1,
                },
                |s| s.1,
            );
            for p in chunks(req, raw).into_iter().take(7) {
                let _ = f.on_chunk(1, p, 0);
            }
        }
        let held = f.partial_bytes(1);
        assert_eq!(held, 4 * 7 * crate::pq_sidecar::MAX_SIDECAR_CHUNK_BYTES);
        assert!(held < MAX_CERT_FETCHES_PER_PEER * MAX_CERT_FETCH_BYTES);
        f.remove_peer(1);
        assert_eq!(f.partial_bytes(1), 0);
    }

    #[test]
    fn a_slow_sender_gets_more_time_for_each_chunk_up_to_a_fixed_limit() {
        let (raw, key) = big(1, 0, MAX_CERT_FETCH_BYTES);
        let mut f = CertRefFetcher::new();
        let req = open(&mut f, 1, key);
        let mut parts = chunks(req, &raw).into_iter();
        for tick in 1..MAX_CERT_FETCH_TICKS {
            if tick % 3 == 0 {
                assert_eq!(f.on_chunk(1, parts.next().unwrap(), tick), Ok(None));
            }
            f.expire_timeouts(tick);
            assert_eq!(f.inflight_len(), 1, "tick {tick}");
        }
        f.expire_timeouts(MAX_CERT_FETCH_TICKS);
        assert_eq!((f.inflight_len(), f.partial_bytes(1)), (0, 0));
        let late = f.on_chunk(1, parts.next().unwrap(), MAX_CERT_FETCH_TICKS);
        assert_eq!(late, Err(CertFetchError::UnknownResponse));

        let mut f = CertRefFetcher::new();
        let req = open(&mut f, 1, key);
        let first = chunks(req, &raw).remove(0);
        assert_eq!(f.on_chunk(1, first.clone(), 1), Ok(None));
        assert_eq!(f.on_chunk(1, first, 4), Ok(None));
        f.expire_timeouts(1 + CERT_FETCH_TIMEOUT_TICKS);
        assert_eq!(f.inflight_len(), 0, "a repeated chunk is no progress");
    }
}
