#![cfg(feature = "pq-devnet")]
#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! Inbound announce-and-fetch vote gossip in `PqGossip`: announcement then fetch, timeout and
//! alternate announcer, invalid body scored, and no duplicate body delivery.

use alloy_primitives::{keccak256, Bytes, B256};
use xone_net::eth::{codes, BftMessage};
use xone_net::pq_gossip::PqGossip;
use xone_net::pq_vote_fetch::{
    FETCH_TIMEOUT_TICKS, MAX_INFLIGHT_PER_PEER, SAME_PEER_RETRY_DELAY_TICKS,
};
use xone_net::pq_vote_wire::{announcement_of, VoteGossipMessage};
use xone_net::rlpx::PeerId;
use xone_primitives::limits::Offence;
use xone_primitives::{BlockInfo, Vote};

fn vote(round: u64) -> Vec<u8> {
    BftMessage::Vote(Vote {
        proposed_block_info: BlockInfo {
            hash: B256::repeat_byte(9),
            round,
            number: 10,
        },
        signature: vec![1; 65].into(),
        gap_number: 450,
    })
    .encode_body()
}

fn ann(body: &[u8]) -> Vec<u8> {
    announcement_of(codes::VOTE, body).unwrap().encode()
}

fn reply(body: Option<&[u8]>, digest: B256) -> Vec<u8> {
    VoteGossipMessage::Body {
        code: codes::VOTE,
        digest,
        body: body.map(Bytes::copy_from_slice),
    }
    .encode()
}

fn setup() -> (PqGossip, PeerId, PeerId, PeerId) {
    let mut g = PqGossip::new();
    let (a, b, c) = (
        PeerId::repeat_byte(1),
        PeerId::repeat_byte(2),
        PeerId::repeat_byte(3),
    );
    g.on_connected(a, codes::PQ_AF_WIRE_VERSION);
    g.on_connected(b, codes::PQ_AF_WIRE_VERSION);
    g.on_connected(c, codes::PQ_WIRE_VERSION);
    g.set_active(true);
    (g, a, b, c)
}

#[test]
fn announcement_then_fetch_delivers_the_body_once() {
    let (mut g, a, b, c) = setup();
    let body = vote(5);
    let d = keccak256(&body);
    let (send, got, bad) = g.on_vote_gossip(&a, codes::VOTE_ANNOUNCE, &ann(&body));
    assert_eq!(
        send,
        vec![(
            a,
            codes::GET_VOTE,
            VoteGossipMessage::Get { digest: d }.encode()
        )]
    );
    assert!(got.is_none() && bad.is_none());
    // second announcer is coalesced: fetched once
    let (send, _, _) = g.on_vote_gossip(&b, codes::VOTE_ANNOUNCE, &ann(&body));
    assert!(send.is_empty());
    // a session on 110 is not an announce-and-fetch peer
    // a session on eth/101 is not a PQ peer: ignored
    let e = PeerId::repeat_byte(4);
    g.on_connected(e, 101);
    let (send, _, _) = g.on_vote_gossip(&e, codes::VOTE_ANNOUNCE, &ann(&vote(6)));
    assert!(send.is_empty());
    let _ = c;

    let (send, got, bad) = g.on_vote_gossip(&a, codes::VOTE_BODY, &reply(Some(&body), d));
    assert!(send.is_empty() && bad.is_none());
    assert_eq!(got, Some((codes::VOTE, body.clone())));
    // duplicate body: unsolicited now, not delivered again, a light score
    let (_, got, bad) = g.on_vote_gossip(&a, codes::VOTE_BODY, &reply(Some(&body), d));
    assert!(got.is_none());
    assert_eq!(bad, Some(Offence::Useless));
    // later announcement of the known body: no fetch
    let (send, _, _) = g.on_vote_gossip(&b, codes::VOTE_ANNOUNCE, &ann(&body));
    assert!(send.is_empty());
}

#[test]
fn timeout_and_empty_answer_move_to_an_alternate_announcer() {
    let (mut g, a, b, _) = setup();
    let body = vote(7);
    let d = keccak256(&body);
    let (send, _, _) = g.on_vote_gossip(&a, codes::VOTE_ANNOUNCE, &ann(&body));
    assert_eq!(send[0].0, a);
    g.on_vote_gossip(&b, codes::VOTE_ANNOUNCE, &ann(&body));
    for _ in 0..FETCH_TIMEOUT_TICKS {
        g.on_tick();
    }
    let (retry, slow) = g.on_vote_tick();
    // a announced it and did not serve it in time
    assert_eq!(slow, vec![a]);
    assert_eq!(
        retry,
        vec![(
            b,
            codes::GET_VOTE,
            VoteGossipMessage::Get { digest: d }.encode()
        )]
    );
    assert_eq!(g.vote_score(&a).unwrap().timeouts, 1);
    // b answers that it no longer holds it: no alternate left, nothing delivered
    let (send, got, bad) = g.on_vote_gossip(&b, codes::VOTE_BODY, &reply(None, d));
    assert!(send.is_empty() && got.is_none() && bad.is_none());

    // empty answer with an alternate: retry there
    let body = vote(8);
    let d = keccak256(&body);
    g.on_vote_gossip(&a, codes::VOTE_ANNOUNCE, &ann(&body));
    g.on_vote_gossip(&b, codes::VOTE_ANNOUNCE, &ann(&body));
    let (send, got, _) = g.on_vote_gossip(&a, codes::VOTE_BODY, &reply(None, d));
    assert_eq!(
        send,
        vec![(
            b,
            codes::GET_VOTE,
            VoteGossipMessage::Get { digest: d }.encode()
        )]
    );
    assert!(got.is_none());
    let (_, got, _) = g.on_vote_gossip(&b, codes::VOTE_BODY, &reply(Some(&body), d));
    assert_eq!(got, Some((codes::VOTE, body)));
}

#[test]
fn invalid_body_is_scored_and_a_full_body_already_seen_is_not_fetched() {
    let (mut g, a, b, _) = setup();
    let body = vote(9);
    let d = keccak256(&body);
    g.on_vote_gossip(&a, codes::VOTE_ANNOUNCE, &ann(&body));
    g.on_vote_gossip(&b, codes::VOTE_ANNOUNCE, &ann(&body));
    let wrong = vote(10);
    let (send, got, bad) = g.on_vote_gossip(&a, codes::VOTE_BODY, &reply(Some(&wrong), d));
    assert!(got.is_none());
    assert_eq!(bad, Some(Offence::Invalid));
    assert_eq!(g.vote_score(&a).unwrap().digest_mismatch, 1);
    assert_eq!(
        send,
        vec![(
            b,
            codes::GET_VOTE,
            VoteGossipMessage::Get { digest: d }.encode()
        )]
    );
    // malformed announcement
    let (_, _, bad) = g.on_vote_gossip(&b, codes::VOTE_ANNOUNCE, &[0xc0]);
    assert_eq!(bad, Some(Offence::Invalid));

    // a full body that arrived on the old path is known: its announcement is not fetched
    let full = vote(11);
    g.on_full_vote(&full);
    let (send, _, _) = g.on_vote_gossip(&b, codes::VOTE_ANNOUNCE, &ann(&full));
    assert!(send.is_empty());
}

fn get(peer: PeerId, body: &[u8]) -> (PeerId, u64, Vec<u8>) {
    let digest = keccak256(body);
    (
        peer,
        codes::GET_VOTE,
        VoteGossipMessage::Get { digest }.encode(),
    )
}

fn burst(g: &mut PqGossip, peer: &PeerId, rounds: std::ops::Range<u64>) -> Vec<Vec<u8>> {
    let bodies: Vec<Vec<u8>> = rounds.map(vote).collect();
    for (i, b) in bodies.iter().enumerate() {
        let (send, _, bad) = g.on_vote_gossip(peer, codes::VOTE_ANNOUNCE, &ann(b));
        assert_eq!(send.len(), usize::from(i < MAX_INFLIGHT_PER_PEER));
        assert!(bad.is_none());
    }
    bodies
}

#[test]
fn an_accepted_an_invalid_and_an_empty_body_each_send_the_next_request() {
    let (mut g, a, _, _) = setup();
    let v = burst(&mut g, &a, 100..112);
    let answers = [
        (Some(v[0].as_slice()), None),
        (Some(v[11].as_slice()), Some(Offence::Invalid)),
        (None, None),
    ];
    for (i, (body, want)) in answers.into_iter().enumerate() {
        let r = reply(body, keccak256(&v[i]));
        let (send, got, bad) = g.on_vote_gossip(&a, codes::VOTE_BODY, &r);
        assert_eq!(send, vec![get(a, &v[8 + i])], "answer {i}");
        assert_eq!((got.is_some(), bad), (i == 0, want), "answer {i}");
        assert_eq!(g.votes().inflight_len(), MAX_INFLIGHT_PER_PEER);
    }
    let big = reply(Some(&vec![0; 16 * 1024 + 1]), keccak256(&v[3]));
    let (send, got, bad) = g.on_vote_gossip(&a, codes::VOTE_BODY, &big);
    assert_eq!((send, got, bad), (vec![], None, Some(Offence::Invalid)));
    for _ in 1..FETCH_TIMEOUT_TICKS {
        g.on_vote_tick();
    }
    assert!(g.on_vote_tick().0.contains(&get(a, &v[11])));
}

#[test]
fn an_empty_answer_of_the_only_announcer_is_asked_again_once() {
    let (mut g, a, _, _) = setup();
    let v = burst(&mut g, &a, 200..201);
    let empty = reply(None, keccak256(&v[0]));
    let (send, _, bad) = g.on_vote_gossip(&a, codes::VOTE_BODY, &empty);
    assert!(send.is_empty() && bad.is_none());
    for _ in 1..SAME_PEER_RETRY_DELAY_TICKS {
        assert_eq!(g.on_vote_tick(), (vec![], vec![]));
    }
    assert_eq!(g.on_vote_tick(), (vec![get(a, &v[0])], vec![]));
    g.on_vote_gossip(&a, codes::VOTE_BODY, &empty);
    for _ in 0..40 {
        assert_eq!(g.on_vote_tick(), (vec![], vec![]));
    }
    assert_eq!((g.votes().inflight_len(), g.votes().queued_len()), (0, 0));
}

#[test]
fn a_timeout_sends_the_queued_requests_and_scores_the_slow_peer_only_for_the_timeouts() {
    let (mut g, a, _, _) = setup();
    let v = burst(&mut g, &a, 300..312);
    for _ in 1..FETCH_TIMEOUT_TICKS {
        assert_eq!(g.on_vote_tick(), (vec![], vec![]));
    }
    let (send, slow) = g.on_vote_tick();
    let want: Vec<_> = v[8..].iter().map(|b| get(a, b)).collect();
    assert_eq!(send, want);
    assert_eq!(slow, vec![a; MAX_INFLIGHT_PER_PEER]);
    for _ in 1..SAME_PEER_RETRY_DELAY_TICKS {
        g.on_vote_tick();
    }
    let (send, slow) = g.on_vote_tick();
    assert_eq!((send.len(), slow.len()), (4, 0));
    assert!(send.iter().all(|s| v[..8].iter().any(|b| *s == get(a, b))));
}

#[test]
fn failover_waits_for_a_slot_of_the_alternate_and_is_sent_when_one_frees() {
    let (mut g, a, b, _) = setup();
    let v = burst(&mut g, &a, 400..401);
    let w = burst(&mut g, &b, 500..508);
    let (send, _, _) = g.on_vote_gossip(&b, codes::VOTE_ANNOUNCE, &ann(&v[0]));
    assert!(send.is_empty());
    let (send, _, _) = g.on_vote_gossip(&a, codes::VOTE_BODY, &reply(None, keccak256(&v[0])));
    assert!(send.is_empty());
    let done = reply(Some(&w[0]), keccak256(&w[0]));
    let (send, got, _) = g.on_vote_gossip(&b, codes::VOTE_BODY, &done);
    assert_eq!(send, vec![get(b, &v[0])]);
    assert!(got.is_some());
}

#[test]
fn a_full_push_frees_its_slot_and_a_queued_digest() {
    let (mut g, a, _, _) = setup();
    let v = burst(&mut g, &a, 600..611);
    g.on_full_vote(&v[8]);
    g.on_full_vote(&v[0]);
    assert_eq!(g.on_vote_tick().0, vec![get(a, &v[9])]);
    g.on_full_vote(&v[1]);
    let late = reply(Some(&v[1]), keccak256(&v[1]));
    let (send, got, _) = g.on_vote_gossip(&a, codes::VOTE_BODY, &late);
    assert_eq!(send, vec![get(a, &v[10])]);
    assert!(got.is_none());
}

#[test]
fn a_peer_that_leaves_has_no_queue_and_its_fetches_go_to_the_alternates() {
    let (mut g, a, b, _) = setup();
    let v = burst(&mut g, &a, 700..720);
    g.on_vote_gossip(&b, codes::VOTE_ANNOUNCE, &ann(&v[0]));
    assert_eq!(g.votes().queued_len(), 12);
    g.on_disconnected(&a);
    assert_eq!((g.votes().inflight_len(), g.votes().queued_len()), (0, 1));
    assert_eq!(g.on_vote_tick(), (vec![get(b, &v[0])], vec![]));
    g.on_disconnected(&b);
    assert_eq!((g.votes().inflight_len(), g.votes().queued_len()), (0, 0));
}
