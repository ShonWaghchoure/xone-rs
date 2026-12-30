//! Announce-and-fetch vote gossip messages on the PQ announce-and-fetch eth version
//! ([`crate::eth::codes::PQ_AF_WIRE_VERSION`]): wire codec, the bounded body cache that serves
//! requests, and the square-root push split (XDPoS PQ Consensus design paper v0.6, section 5.7).
//!
//! Devnet-only, behind the `pq-devnet` feature. Pure codecs and state: no I/O and no wall clock.
//!
//! Wire bodies (canonical RLP lists, strict):
//! - 0xe9 `VoteAnnounce`: `[code, round, blockHash, gapNumber, digest]`, where `code` is 0xe0
//!   (vote) or 0xe1 (timeout) and `digest` is `keccak256` of the full 0xe0/0xe1 body.
//! - 0xea `GetVote`: `[digest]`
//! - 0xeb `VoteBody`: `[code, digest, body]`, where `body` is the full 0xe0/0xe1 body, or the
//!   empty string when the peer no longer holds it.
//!
//! Side-channel note: votes, timeouts and digests are public gossip data; no secret key material
//! is handled.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use alloy_primitives::{keccak256, Bytes, B256};
use alloy_rlp::{Decodable, Encodable, Header};

use crate::eth::codes::{GET_VOTE, TIMEOUT, VOTE, VOTE_ANNOUNCE, VOTE_BODY};
use crate::pq_vote_fetch::{VoteAnnouncement, MAX_VOTE_PAYLOAD_BYTES};

/// Scheme id recorded in the announce-and-fetch state for a body whose scheme is only known to
/// the consensus verifier. It is never zero, which the state treats as malformed.
pub const VOTE_GOSSIP_SCHEME: u16 = 1;
/// Bodies kept to serve vote requests.
pub const MAX_CACHED_BODIES: usize = 4096;
/// Bytes of bodies kept to serve vote requests (32 MiB).
pub const MAX_CACHED_BODY_BYTES: usize = 32 * 1024 * 1024;
/// Vote requests for a body we do not hold, or for one already sent to the peer, that one peer is
/// answered in one logical tick. Past it the peer floods.
pub const MAX_SERVED_PER_PEER_PER_TICK: u32 = 32;

/// Held bodies new to a peer that it is sent in one logical tick: a vote and a timeout from every
/// masternode, at least 32. The masternode count is the chain's (`pq_limits`), else 108.
pub fn max_new_bodies_per_peer_per_tick() -> usize {
    let slots = xone_primitives::MAX_SIGNER_SLOTS;
    let masternodes =
        xone_primitives::pq_limits::active().map_or(slots, |l| l.cert_items.min(slots));
    (2 * masternodes).max(32)
}

/// How to answer one vote request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServeVerdict {
    /// Within budget: send the body, or the empty answer when it is not held.
    Serve,
    /// A held body new to the peer, past its budget: send the empty answer, no offence.
    Defer,
    /// Repeated or unknown digests past the budget: no answer, over its rate.
    Flood,
}

/// Requests of one peer. `sent` spans ticks and drops the bodies that left the cache; the other
/// fields count one tick.
#[derive(Clone, Debug, Default)]
struct Served {
    tick: u64,
    sent: BTreeSet<B256>,
    new_bodies: usize,
    deferred: BTreeSet<B256>,
    other: u32,
}

/// Why a vote gossip message was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum VoteWireError {
    #[error("vote gossip message exceeds the size cap")]
    TooLarge,
    #[error("malformed vote gossip RLP")]
    Malformed,
    #[error("not a vote or timeout code")]
    BadCode,
    #[error("zero digest")]
    ZeroDigest,
}

/// One decoded vote gossip message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VoteGossipMessage {
    /// 0xe9.
    Announce {
        code: u64,
        round: u64,
        block_hash: B256,
        gap_number: u64,
        digest: B256,
    },
    /// 0xea.
    Get { digest: B256 },
    /// 0xeb. `body` is `None` for the empty answer.
    Body {
        code: u64,
        digest: B256,
        body: Option<Bytes>,
    },
}

impl VoteGossipMessage {
    pub fn code(&self) -> u64 {
        match self {
            Self::Announce { .. } => VOTE_ANNOUNCE,
            Self::Get { .. } => GET_VOTE,
            Self::Body { .. } => VOTE_BODY,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Announce {
                code,
                round,
                block_hash,
                gap_number,
                digest,
            } => list(&[
                enc(code),
                enc(round),
                enc(block_hash),
                enc(gap_number),
                enc(digest),
            ]),
            Self::Get { digest } => list(&[enc(digest)]),
            Self::Body { code, digest, body } => {
                let b = body
                    .as_ref()
                    .map_or_else(|| vec![0x80], |b| enc(&b.as_ref()));
                list(&[enc(code), enc(digest), b])
            }
        }
    }

    /// Strict decode; the size cap is checked before RLP decoding.
    pub fn decode(code: u64, body: &[u8]) -> Result<Self, VoteWireError> {
        if body.len() > crate::eth::codes::MAX_VOTE_GOSSIP_MESSAGE {
            return Err(VoteWireError::TooLarge);
        }
        let mut b = open_list(body)?;
        Ok(match code {
            VOTE_ANNOUNCE => {
                let c: u64 = field(&mut b)?;
                check_bft(c)?;
                let round = field(&mut b)?;
                let block_hash = field(&mut b)?;
                let gap_number = field(&mut b)?;
                let digest: B256 = field(&mut b)?;
                finish(b)?;
                if digest.is_zero() {
                    return Err(VoteWireError::ZeroDigest);
                }
                Self::Announce {
                    code: c,
                    round,
                    block_hash,
                    gap_number,
                    digest,
                }
            }
            GET_VOTE => {
                let digest: B256 = field(&mut b)?;
                finish(b)?;
                if digest.is_zero() {
                    return Err(VoteWireError::ZeroDigest);
                }
                Self::Get { digest }
            }
            VOTE_BODY => {
                let c: u64 = field(&mut b)?;
                check_bft(c)?;
                let digest: B256 = field(&mut b)?;
                let raw: Bytes = field(&mut b)?;
                finish(b)?;
                if raw.len() > MAX_VOTE_PAYLOAD_BYTES {
                    return Err(VoteWireError::TooLarge);
                }
                Self::Body {
                    code: c,
                    digest,
                    body: (!raw.is_empty()).then_some(raw),
                }
            }
            _ => return Err(VoteWireError::BadCode),
        })
    }
}

fn check_bft(code: u64) -> Result<(), VoteWireError> {
    if code == VOTE || code == TIMEOUT {
        Ok(())
    } else {
        Err(VoteWireError::BadCode)
    }
}

/// The announcement of a full vote or timeout `body` of BFT `code`. `None` when the body does
/// not decode strictly.
pub fn announcement_of(code: u64, body: &[u8]) -> Option<VoteGossipMessage> {
    let digest = keccak256(body);
    match crate::eth::BftMessage::decode_body(code, body).ok()? {
        crate::eth::BftMessage::Vote(v) if code == VOTE => Some(VoteGossipMessage::Announce {
            code,
            round: v.proposed_block_info.round,
            block_hash: v.proposed_block_info.hash,
            gap_number: v.gap_number,
            digest,
        }),
        crate::eth::BftMessage::Timeout(t) if code == TIMEOUT => {
            Some(VoteGossipMessage::Announce {
                code,
                round: t.round,
                block_hash: B256::ZERO,
                gap_number: t.gap_number,
                digest,
            })
        }
        _ => None,
    }
}

impl VoteGossipMessage {
    /// The announce-and-fetch state entry of a 0xe9 announcement.
    pub fn to_announcement(&self) -> Option<VoteAnnouncement> {
        match *self {
            Self::Announce {
                round,
                block_hash,
                gap_number,
                digest,
                ..
            } => Some(VoteAnnouncement {
                round,
                block_hash,
                // The signer is recovered by the consensus verifier from the fetched body.
                signer: {
                    let mut a = [0u8; 20];
                    a[12..].copy_from_slice(&gap_number.to_be_bytes());
                    alloy_primitives::Address::from(a)
                },
                scheme_id: VOTE_GOSSIP_SCHEME,
                digest,
            }),
            _ => None,
        }
    }
}

/// How many of `n` peers get the full body: ceil(sqrt(n)), at least 1 when `n > 0`.
pub fn sqrt_push_count(n: usize) -> usize {
    if n == 0 {
        return 0;
    }
    let mut k = 1usize;
    while k.saturating_mul(k) < n {
        k += 1;
    }
    k
}

/// Split `peers` (sorted by id) into the full-body set and the announcement set. The full-body
/// set starts at an offset taken from `digest`, so different bodies reach different peers.
pub fn split_push<T: Copy + Ord>(peers: &[T], digest: B256) -> (Vec<T>, Vec<T>) {
    let mut sorted = peers.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let n = sorted.len();
    let k = sqrt_push_count(n);
    if n == 0 {
        return (Vec::new(), Vec::new());
    }
    let start = usize::try_from(u32::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3],
    ]))
    .unwrap_or(0)
        % n;
    let mut full = Vec::with_capacity(k);
    let mut ann = Vec::with_capacity(n - k);
    for i in 0..n {
        let p = sorted[(start + i) % n];
        if i < k {
            full.push(p);
        } else {
            ann.push(p);
        }
    }
    (full, ann)
}

/// Bounded cache of full vote and timeout bodies, keyed by digest, that answers 0xea requests.
#[derive(Clone, Debug, Default)]
pub struct BodyCache {
    bodies: BTreeMap<B256, (u64, Vec<u8>)>,
    order: VecDeque<B256>,
    bytes: usize,
    served: BTreeMap<u64, Served>,
}

impl BodyCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.bodies.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bodies.is_empty()
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Remember a full vote or timeout body. Oversized bodies are not cached.
    pub fn insert(&mut self, code: u64, body: &[u8]) {
        if !(code == VOTE || code == TIMEOUT)
            || body.is_empty()
            || body.len() > MAX_VOTE_PAYLOAD_BYTES
        {
            return;
        }
        let digest = keccak256(body);
        if self.bodies.contains_key(&digest) {
            return;
        }
        self.bodies.insert(digest, (code, body.to_vec()));
        self.order.push_back(digest);
        self.bytes += body.len();
        while self.bodies.len() > MAX_CACHED_BODIES || self.bytes > MAX_CACHED_BODY_BYTES {
            let Some(old) = self.order.pop_front() else {
                break;
            };
            if let Some((_, b)) = self.bodies.remove(&old) {
                self.bytes = self.bytes.saturating_sub(b.len());
            }
        }
    }

    pub fn get(&self, digest: &B256) -> Option<(u64, &[u8])> {
        self.bodies.get(digest).map(|(c, b)| (*c, b.as_slice()))
    }

    /// Count one request of `peer` for `digest` at `tick`. A held body is new to the peer until it
    /// is sent once; asking for it again counts as a repeat, in later ticks too.
    pub fn on_request(&mut self, peer: u64, tick: u64, digest: B256) -> ServeVerdict {
        let e = self.served.entry(peer).or_default();
        if e.tick != tick {
            let mut sent = std::mem::take(&mut e.sent);
            sent.retain(|d| self.bodies.contains_key(d));
            *e = Served {
                tick,
                sent,
                ..Served::default()
            };
        }
        if self.bodies.contains_key(&digest)
            && !e.sent.contains(&digest)
            && !e.deferred.contains(&digest)
        {
            if e.new_bodies < max_new_bodies_per_peer_per_tick() {
                e.new_bodies += 1;
                e.sent.insert(digest);
                return ServeVerdict::Serve;
            }
            if e.deferred.len() < MAX_CACHED_BODIES {
                e.deferred.insert(digest);
                return ServeVerdict::Defer;
            }
        }
        if e.other >= MAX_SERVED_PER_PEER_PER_TICK {
            return ServeVerdict::Flood;
        }
        e.other += 1;
        ServeVerdict::Serve
    }

    pub fn remove_peer(&mut self, peer: u64) {
        self.served.remove(&peer);
    }

    /// Peers with a serving budget entry (tests).
    #[doc(hidden)]
    pub fn served_peers(&self) -> usize {
        self.served.len()
    }
}

fn list(items: &[Vec<u8>]) -> Vec<u8> {
    let len: usize = items.iter().map(Vec::len).sum();
    let mut out = Vec::with_capacity(len + 4);
    Header {
        list: true,
        payload_length: len,
    }
    .encode(&mut out);
    for i in items {
        out.extend_from_slice(i);
    }
    out
}

fn enc<T: Encodable>(v: &T) -> Vec<u8> {
    let mut b = Vec::new();
    v.encode(&mut b);
    b
}

fn open_list(body: &[u8]) -> Result<&[u8], VoteWireError> {
    let mut b = body;
    let h = Header::decode(&mut b).map_err(|_| VoteWireError::Malformed)?;
    if !h.list || h.payload_length != b.len() {
        return Err(VoteWireError::Malformed);
    }
    Ok(b)
}

fn field<T: Decodable>(b: &mut &[u8]) -> Result<T, VoteWireError> {
    T::decode(b).map_err(|_| VoteWireError::Malformed)
}

fn finish(b: &[u8]) -> Result<(), VoteWireError> {
    if b.is_empty() {
        Ok(())
    } else {
        Err(VoteWireError::Malformed)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::eth::BftMessage;
    use xone_primitives::{BlockInfo, Vote};

    fn vote(round: u64) -> (u64, Vec<u8>) {
        let m = BftMessage::Vote(Vote {
            proposed_block_info: BlockInfo {
                hash: B256::repeat_byte(3),
                round,
                number: round,
            },
            signature: Bytes::from(vec![7; 65]),
            gap_number: 1,
        });
        (m.code(), m.encode_body())
    }

    #[test]
    fn vote_gossip_messages_round_trip_and_refuse_bad_input() {
        let (code, body) = vote(9);
        let a = announcement_of(code, &body).unwrap();
        assert_eq!(
            VoteGossipMessage::decode(VOTE_ANNOUNCE, &a.encode()),
            Ok(a.clone())
        );
        let ann = a.to_announcement().unwrap();
        assert_eq!(ann.digest, keccak256(&body));
        assert_eq!(ann.round, 9);
        let g = VoteGossipMessage::Get {
            digest: keccak256(&body),
        };
        assert_eq!(VoteGossipMessage::decode(GET_VOTE, &g.encode()), Ok(g));
        for b in [Some(Bytes::from(body.clone())), None] {
            let m = VoteGossipMessage::Body {
                code,
                digest: keccak256(&body),
                body: b,
            };
            assert_eq!(VoteGossipMessage::decode(VOTE_BODY, &m.encode()), Ok(m));
        }
        let mut trailing = a.encode();
        trailing.push(0);
        assert_eq!(
            VoteGossipMessage::decode(VOTE_ANNOUNCE, &trailing),
            Err(VoteWireError::Malformed)
        );
        let bad = VoteGossipMessage::Body {
            code: 0xe2,
            digest: B256::repeat_byte(1),
            body: None,
        };
        assert_eq!(
            VoteGossipMessage::decode(VOTE_BODY, &bad.encode()),
            Err(VoteWireError::BadCode)
        );
        assert_eq!(
            VoteGossipMessage::decode(VOTE_BODY, &vec![0; 17 * 1024]),
            Err(VoteWireError::TooLarge)
        );
    }

    #[test]
    fn sqrt_push_splits_peers_and_rotates_by_digest() {
        assert_eq!(sqrt_push_count(0), 0);
        assert_eq!(sqrt_push_count(1), 1);
        assert_eq!(sqrt_push_count(9), 3);
        assert_eq!(sqrt_push_count(10), 4);
        let peers: Vec<u64> = (0..16).collect();
        let (full, ann) = split_push(&peers, keccak256(b"a"));
        assert_eq!(full.len(), 4);
        assert_eq!(ann.len(), 12);
        let (full2, _) = split_push(&peers, keccak256(b"a"));
        assert_eq!(full, full2, "deterministic");
        let starts: std::collections::BTreeSet<u64> = (0..64u8)
            .map(|i| split_push(&peers, keccak256([i])).0[0])
            .collect();
        assert!(starts.len() > 1, "offset rotates");
    }

    #[test]
    fn body_cache_is_bounded_and_serving_is_rate_limited() {
        let mut c = BodyCache::new();
        for r in 0..(u64::try_from(MAX_CACHED_BODIES).unwrap() + 5) {
            let (code, body) = vote(r);
            c.insert(code, &body);
        }
        assert_eq!(c.len(), MAX_CACHED_BODIES);
        let (code, body) = vote(0);
        assert!(c.get(&keccak256(&body)).is_none(), "oldest evicted");
        let (_, last) = vote(u64::try_from(MAX_CACHED_BODIES).unwrap() + 4);
        assert_eq!(c.get(&keccak256(&last)).map(|x| x.0), Some(code));
        use ServeVerdict::{Defer, Flood, Serve};
        let unknown = |i: u32| keccak256(i.to_be_bytes());
        for i in 0..MAX_SERVED_PER_PEER_PER_TICK {
            assert_eq!(c.on_request(1, 5, unknown(i)), Serve);
        }
        assert_eq!(
            c.on_request(1, 5, unknown(99)),
            Flood,
            "new unknown digests"
        );
        assert_eq!(c.on_request(2, 5, unknown(99)), Serve);
        assert_eq!(c.on_request(1, 6, unknown(99)), Serve);

        // every held body once: the budget is sent, the rest deferred, none is an offence
        let new = max_new_bodies_per_peer_per_tick();
        assert_eq!(new, 216, "108 masternodes when no committee is set");
        let held: Vec<B256> = c.order.iter().copied().collect();
        for (i, d) in held.iter().enumerate() {
            let want = if i < new { Serve } else { Defer };
            assert_eq!(c.on_request(3, 7, *d), want);
        }
        // a sent body and a deferred one asked for again are both repeats
        for i in 0..MAX_SERVED_PER_PEER_PER_TICK {
            let d = if i % 2 == 0 { held[0] } else { held[new] };
            assert_eq!(c.on_request(3, 7, d), Serve);
        }
        assert_eq!(c.on_request(3, 7, held[0]), Flood);
        assert_eq!(c.on_request(3, 7, held[new]), Flood);

        // a new tick does not make a sent body new again; the deferred ones follow
        for d in &held[..usize::try_from(MAX_SERVED_PER_PEER_PER_TICK).unwrap()] {
            assert_eq!(c.on_request(3, 8, *d), Serve);
        }
        assert_eq!(c.on_request(3, 8, held[40]), Flood);
        assert_eq!(c.on_request(3, 8, held[new]), Serve);
        assert_eq!(c.served[&3].sent.len(), new + 1);

        // the memory of a peer follows the cache
        for r in 0..u64::try_from(MAX_CACHED_BODIES).unwrap() {
            let (code, body) = vote(1_000_000 + r);
            c.insert(code, &body);
        }
        assert_eq!(c.on_request(3, 9, unknown(1)), Serve);
        assert!(c.served[&3].sent.is_empty());
        assert!(c.served[&3].deferred.is_empty());
    }
}
