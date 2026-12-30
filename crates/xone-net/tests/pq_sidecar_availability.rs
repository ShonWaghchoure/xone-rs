#![cfg(feature = "pq-devnet")]
#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! WP v0.6 sidecar availability across the public API: delayed sidecar then arrival, withheld
//! sidecar until timeout with peer fallback, a bad peer's answer scored and the next peer asked,
//! oversized frames and requests refused before decoding, and pre-v0.6 blocks unaffected.

use alloy_primitives::{Bytes, B256};
use xone_net::pq_sidecar::{SidecarChunk, SidecarStore, MAX_SIDECAR_FRAME_BYTES};
use xone_net::pq_sidecar_avail::{
    chunk_sidecar, decide, AvailActions, Availability, SidecarAvailability, SidecarCheck,
    SidecarRequest, GET_SIDECAR_CODE, MAX_SIDECAR_AVAIL_OFFENCES, MAX_SIDECAR_REQUEST_BYTES,
    SIDECAR_AVAILABILITY_TIMEOUT_TICKS, SIDECAR_FETCH_TIMEOUT_TICKS,
};

const PROPOSER: u64 = 1;
const PEER_B: u64 = 2;
const PEER_C: u64 = 3;

fn block(n: u8) -> B256 {
    B256::repeat_byte(n)
}

fn sidecar_frames(epoch: u64, b: B256, payload: &[u8]) -> Vec<Vec<u8>> {
    chunk_sidecar(epoch, b, 6, payload)
        .unwrap()
        .into_iter()
        .map(|c| c.encode().unwrap())
        .collect()
}

/// Deliver every answer frame from `peer` into `store`; returns true when complete.
fn deliver(
    avail: &mut SidecarAvailability,
    store: &mut SidecarStore,
    peer: u64,
    frames: &[Vec<u8>],
    out: &mut AvailActions,
) -> bool {
    let mut complete = false;
    for f in frames {
        let chunk: SidecarChunk = avail.on_answer(peer, f, out).expect("solicited answer");
        let key = (chunk.epoch, chunk.block_hash);
        complete = store.insert_from(Some(peer), chunk).unwrap()
            == xone_net::pq_sidecar::InsertOutcome::Complete
            || store.is_complete(key.0, key.1);
    }
    complete
}

#[test]
fn delayed_sidecar_then_arrival() {
    let mut avail = SidecarAvailability::new();
    let mut store = SidecarStore::default();
    let mut out = AvailActions::default();
    let b = block(0xa1);
    assert!(avail.on_block((5, b), PROPOSER, &[PEER_B], None, 100, &mut out));
    assert_eq!(out.send.len(), 1);
    let (to, code, body) = out.send[0].clone();
    assert_eq!((to, code), (PROPOSER, GET_SIDECAR_CODE));
    assert_eq!(
        SidecarRequest::decode(&body).unwrap(),
        SidecarRequest::new(5, b)
    );
    // the proposer delays: still pending before the request timeout
    let mut later = AvailActions::default();
    avail.on_tick(100 + SIDECAR_FETCH_TIMEOUT_TICKS - 1, &mut later);
    assert!(later.send.is_empty() && later.withheld.is_empty());
    assert_eq!(avail.availability(b, 102), Some(Availability::Pending));
    assert!(!avail.availability(b, 102).unwrap().may_vote());

    // the sidecar arrives late but before the availability timeout
    let frames = sidecar_frames(5, b, &[9; 150_000]);
    assert_eq!(frames.len(), 2);
    assert!(deliver(
        &mut avail, &mut store, PROPOSER, &frames, &mut later
    ));
    let payload = store.get(5, b).unwrap();
    assert_eq!(payload, Bytes::from(vec![9; 150_000]));
    avail.on_sidecar(b, SidecarCheck::Valid, Some(PROPOSER), 103, &mut later);
    assert_eq!(later.available, vec![b]);
    assert_eq!(avail.pending_len(), 0);
    assert!(decide(true, Some(SidecarCheck::Valid), 3).may_vote());
}

#[test]
fn withheld_sidecar_until_timeout_then_late_arrival() {
    let mut avail = SidecarAvailability::new();
    let mut out = AvailActions::default();
    let b = block(0xa2);
    avail.on_block((5, b), PROPOSER, &[PEER_B, PEER_C], None, 0, &mut out);
    let mut asked = vec![PROPOSER];
    for t in 1..=SIDECAR_AVAILABILITY_TIMEOUT_TICKS {
        let mut o = AvailActions::default();
        avail.on_tick(t, &mut o);
        asked.extend(o.send.iter().map(|m| m.0));
        if t < SIDECAR_AVAILABILITY_TIMEOUT_TICKS {
            assert!(o.withheld.is_empty(), "withheld reported early at {t}");
        } else {
            assert_eq!(o.withheld, vec![b]);
        }
    }
    // proposer, then both fallbacks, each once
    assert_eq!(asked, vec![PROPOSER, PEER_B, PEER_C]);
    assert_eq!(
        avail.availability(b, SIDECAR_AVAILABILITY_TIMEOUT_TICKS),
        Some(Availability::Withheld)
    );
    let w = avail
        .availability(b, SIDECAR_AVAILABILITY_TIMEOUT_TICKS)
        .unwrap();
    assert!(!w.is_invalid() && !w.counts_for_fork_choice());
    // a sidecar that arrives after the timeout still makes the block available
    let mut o = AvailActions::default();
    avail.on_sidecar(b, SidecarCheck::Valid, None, 40, &mut o);
    assert_eq!(o.available, vec![b]);
}

#[test]
fn bad_peer_is_scored_and_fallback_peer_serves() {
    let mut avail = SidecarAvailability::new();
    let mut store = SidecarStore::default();
    let mut out = AvailActions::default();
    let b = block(0xa3);
    avail.on_block((5, b), PROPOSER, &[PEER_B], None, 0, &mut out);

    // the proposer serves a sidecar that does not match the header commitment
    let bad = sidecar_frames(5, b, &[1; 64]);
    let mut o = AvailActions::default();
    assert!(deliver(&mut avail, &mut store, PROPOSER, &bad, &mut o));
    avail.on_sidecar(b, SidecarCheck::Invalid, Some(PROPOSER), 1, &mut o);
    assert_eq!(o.invalid, vec![b]);
    assert_eq!(avail.offences(PROPOSER), 1);
    assert_eq!(o.send.iter().map(|m| m.0).collect::<Vec<_>>(), vec![PEER_B]);
    assert!(decide(true, Some(SidecarCheck::Invalid), 1).is_invalid());

    // oversized answer from the fallback is refused before decoding and scored
    assert!(avail
        .on_answer(PEER_B, &[0u8; MAX_SIDECAR_FRAME_BYTES + 1], &mut o)
        .is_none());
    assert_eq!(avail.offences(PEER_B), 1);

    // an unsolicited sidecar for this block from a peer that was not asked is ignored
    let good = sidecar_frames(5, b, &[2; 64]);
    assert!(avail.on_answer(PEER_C, &good[0], &mut o).is_none());
    assert_eq!(avail.offences(PEER_C), 0);
}

#[test]
fn oversized_request_refused_and_repeat_offenders_disconnected() {
    let mut avail = SidecarAvailability::new();
    let mut out = AvailActions::default();
    assert!(avail
        .on_request(
            PEER_C,
            &[0u8; MAX_SIDECAR_REQUEST_BYTES + 1],
            0,
            |_, _| None,
            &mut out
        )
        .is_empty());
    assert_eq!(avail.offences(PEER_C), 1);
    for _ in 1..MAX_SIDECAR_AVAIL_OFFENCES {
        let _ = avail.on_request(PEER_C, &[0xc0], 0, |_, _| None, &mut out);
    }
    assert_eq!(out.disconnect, vec![PEER_C]);
}

#[test]
fn pre_v06_blocks_keep_their_rules() {
    for check in [None, Some(SidecarCheck::Valid), Some(SidecarCheck::Invalid)] {
        for waited in [0, SIDECAR_AVAILABILITY_TIMEOUT_TICKS, 10_000] {
            let a = decide(false, check, waited);
            assert_eq!(a, Availability::NotRequired);
            assert!(a.may_vote() && a.counts_for_fork_choice() && !a.is_invalid());
        }
    }
}
