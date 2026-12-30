//! The `chain` service: a minimal live-follow driver over `xone-net` that the staged import pipeline replaces.
//!
//! It keeps no schedule of its own. The best peer by TD rank is asked for the headers that follow our
//! head (`GetBlockHeaders` from our head hash, so that the first answer must be that block: a peer
//! that answers from another block is put aside), then for the bodies of those headers; the
//! blocks go through `Core::import` in order. An empty continuation from the best peer is the
//! caught-up proof (hash equality: the peer's chain holds our head and nothing above it). `NewBlock`
//! that extends the head is imported at once, also while a request is in flight (geth-XDC
//! `eth/handler_eth.go:205-296`); the answer to that request then skips what is already ours. A
//! peer that has not yet got our head, or not yet imported the head it announced, is "not yet", not
//! wrong: it is set aside for [`NOT_YET`] only. Receipts are not requested: the node executes every
//! block and compares the roots with the header, so a peer's receipts add nothing to verify.
//!
//! Header polls stay one at a time (a peer's fork search beside them); body ranges of a header batch are fetched from several
//! peers at once and imported in header order. Request sizes follow measured per-peer
//! throughput and RTT. No fork handling above what `Core` supports (the parent of a
//! block must be the head).

use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Condvar, Mutex,
    },
    time::{Duration, SystemTime},
};

use alloy_primitives::{keccak256, Address, Bytes, B256};
use tokio::{
    runtime::Handle,
    sync::{
        mpsc::{self, Receiver},
        watch, Semaphore,
    },
    task::JoinHandle,
    time::{interval, timeout, Instant},
};
use xone_consensus::verify::Body;
use xone_net::{
    eth::{
        custody_indices, is_blob_tx, BftMessage, BlockBody, Framing, GetHeaders, Message, Origin,
        Raw,
    },
    peers::{Event, Peers},
    rlpx::{DisconnectReason, PeerId},
};
use xone_primitives::Header;
#[cfg(feature = "pq-devnet")]
use xone_sync::chain::ChainRead;

use super::{
    core::{now, Core, FUTURE_WINDOW},
    from_wire,
    net::NetHandle,
    pool::PoolShared,
    short,
    snap::{Request, SnapServer},
    to_wire,
};
use crate::lifecycle::{Service, ServiceError};
use crate::observe::slow;

mod announced;
mod early;
mod siblings;
use announced::{Announced, Meta};

/// Headers asked for at a time (geth `MaxHeaderFetch` is 192).
const BATCH: u64 = 128;
#[cfg(feature = "pq-devnet")]
const PQ_TIP_LAG: u64 = 4;
/// Concurrent full-sync body ranges in flight at once.
const MAX_BODY_PEERS: usize = 4;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const BAN: Duration = Duration::from_secs(60);
/// A peer that is behind us or still importing the block it announced (geth-XDC broadcasts
/// `NewBlock` before its own import) answers an empty poll. geth-XDC never counts an empty answer at
/// the tip against a peer (`eth/sync_xdc.go:305-311`); here it only moves the next poll to another
/// peer for two block intervals.
const NOT_YET: Duration = Duration::from_secs(4);

/// Body and receipts answers read from the store at once: a 128-block batch of 20,000-tx blocks is a
/// long read, so a few run side by side and the rest wait their turn.
const SERVING: usize = 4;
/// Body and receipts requests admitted beyond the [`SERVING`] in work, waiting for a slot.
/// A request above this is dropped at once, as a full peer queue drops an answer: the peer's own
/// request times out and it asks again, perhaps of another node.
const SERVE_QUEUE: usize = 64;
/// Jobs one peer may hold of [`SERVING`] + [`SERVE_QUEUE`], so one peer cannot take them all
/// (geth answers a peer's requests one at a time in its own loop).
const SERVE_PER_PEER: usize = 4;
/// geth `maxBodiesServe` and `maxReceiptsServe` (`eth/protocols/eth/handler.go:50,56`).
const MAX_SERVE: usize = 1024;
/// geth `softResponseLimit` (`eth/protocols/eth/handler.go:37`): the answer stops once it holds this
/// many bytes, so one request never fills the 10 MiB message limit of the transport.
const SOFT_LIMIT: usize = 2 * 1024 * 1024;

/// geth `ServiceGetBlockBodiesQuery` (`eth/protocols/eth/handlers.go:260-277`): the bodies in the order
/// asked, up to [`MAX_SERVE`] and until [`SOFT_LIMIT`] bytes are held (the block that crosses it is
/// included), and the answer stops at the first hash that `get` does not hold. A peer that holds none
/// of the range, such as an anchored node below its retention floor, answers an empty list at once: the
/// client reads "not here" and asks another peer, as it does geth. Skipping a missing block instead
/// would shift every later body against its hash.
fn bodies_answer(hashes: &[B256], mut get: impl FnMut(B256) -> Option<Body>) -> Vec<BlockBody> {
    let (mut out, mut bytes) = (vec![], 0);
    for h in hashes.iter().take(MAX_SERVE) {
        if bytes >= SOFT_LIMIT {
            break;
        }
        let Some(b) = get(*h) else {
            break;
        };
        let wire = BlockBody {
            transactions: b.transactions.iter().map(to_wire).collect(),
            uncles: b.uncles,
            withdrawals: b
                .withdrawals
                .map(|w| w.into_iter().map(xone_net::eth::Raw).collect()),
            epoch_proof: b
                .epoch_proof
                .map(|p| xone_net::eth::Raw(lab_tamper_epoch_proof(p))),
        };
        bytes += alloy_rlp::Encodable::length(&wire);
        out.push(wire);
    }
    out
}

/// Lab only (`pq-devnet` build): with `XONE_LAB_TAMPER_EPOCH_PROOF=1` in its environment, a node
/// serves every block-body epoch proof with its last byte flipped, so the body no longer matches the
/// header's `epoch_proof_hash`. Its own store stays honest. Run it on a throwaway non-validator
/// follower to check that peers refuse the body and keep following the real chain; never on a seat.
fn lab_tamper_epoch_proof(p: alloy_primitives::Bytes) -> alloy_primitives::Bytes {
    #[cfg(feature = "pq-devnet")]
    if std::env::var_os("XONE_LAB_TAMPER_EPOCH_PROOF").is_some_and(|v| v == "1") {
        return flip_last_byte(p);
    }
    p
}

/// The last byte of an `rlp([epoch, proof_bytes])` item is a payload byte of `proof_bytes`, so the
/// item still decodes and only the proof hash changes.
#[cfg(any(test, feature = "pq-devnet"))]
fn flip_last_byte(p: alloy_primitives::Bytes) -> alloy_primitives::Bytes {
    let mut v = p.to_vec();
    if let Some(last) = v.last_mut() {
        *last ^= 0x01;
    }
    v.into()
}

/// The hashes of a `GetCells` that an answer can look at: the first
/// [`super::custody::MAX_SERVE_CELL_HASHES`]. A job copies only these.
fn cell_hashes(hashes: &[B256]) -> Vec<B256> {
    hashes[..hashes.len().min(super::custody::MAX_SERVE_CELL_HASHES)].to_vec()
}

/// The cell bytes one `Cells` answer may carry: [`SOFT_LIMIT`], or nothing once the
/// `--p2p.maxupload` budget is spent (the empty answer sends the peer elsewhere).
fn cells_soft_limit(budget: Option<&super::upload_budget::UploadBudget>) -> usize {
    if super::upload_budget::allows(budget) {
        SOFT_LIMIT
    } else {
        0
    }
}

/// The per-transaction cell lists of a `Cells` answer as one RLP list, charged to the budget.
fn cells_raw(
    cells: Vec<Vec<alloy_primitives::Bytes>>,
    budget: Option<&super::upload_budget::UploadBudget>,
) -> xone_net::eth::Raw {
    let raw = alloy_rlp::encode(&cells);
    super::upload_budget::charge(budget, raw.len());
    xone_net::eth::Raw(raw.into())
}

/// The hashes of a request that an answer can serve: the first [`MAX_SERVE`]. A job copies only these, not
/// the whole decoded list of up to about 317,000 hashes of a 10 MiB message.
fn served(hashes: &[B256]) -> Vec<B256> {
    hashes[..hashes.len().min(MAX_SERVE)].to_vec()
}

/// geth `ServiceGetReceiptsQueryXDPOS2` (`eth/protocols/eth/handlers.go:350-373`), the same rules as
/// [`bodies_answer`] for the receipts of each block.
/// Known pooled transactions in request order. Unknown hashes are omitted (geth
/// `ServiceGetPooledTxs`, not bodies: a missing hash does not stop the rest). The answer
/// stops at [`MAX_SERVE`] hashes considered and [`SOFT_LIMIT`] response bytes; a request
/// larger than that is truncated, not rejected as a protocol error.
///
/// Each payload is wrapped with [`to_wire`] so typed transactions (EIP-2718, first byte
/// `< 0xc0`) go on the wire as RLP strings. Consensus bytes as a raw item decode as a
/// "typed transaction too short" on the peer.
///
/// `elide` (an eth/72 or eth/73 peer, see [`elides_blobs`]): each type-3 wrapper goes out with
/// `blobs = []` ([`elide_blobs`]); the peer fetches the cells with `GetCells`.
fn pooled_answer(
    hashes: &[B256],
    elide: bool,
    mut get: impl FnMut(B256) -> Option<Bytes>,
) -> Vec<Raw> {
    let (mut out, mut bytes) = (vec![], 0);
    for h in hashes.iter().take(MAX_SERVE) {
        if bytes >= SOFT_LIMIT {
            break;
        }
        let Some(mut raw) = get(*h) else {
            continue;
        };
        if elide {
            raw = elide_blobs(&raw).unwrap_or(raw);
        }
        let wire = to_wire(&raw);
        bytes = bytes.saturating_add(wire.0.len());
        if !out.is_empty() && bytes > SOFT_LIMIT {
            break;
        }
        out.push(wire);
    }
    out
}

/// EIP-8070: a `PooledTransactions` answer to an eth/72 peer (and eth/73, which extends it)
/// elides the blob payload of each type-3 transaction. eth/66-71 and XDC eth/100-101 keep it.
pub(super) fn elides_blobs(version: u64) -> bool {
    matches!(version, 72 | 73 | xone_net::eth::sender_announce::VERSION)
}

/// The size to announce for pooled transaction `raw` to a peer of eth `version`: that of what
/// [`pooled_answer`] serves it, blobs elided for eth/72 and eth/73. A peer drops one whose
/// delivery differs from the announced size (geth, and [`Follower::announced_mismatch`]).
pub(super) fn announced_size(version: Option<u64>, raw: &[u8]) -> u32 {
    let elided = if version.is_some_and(elides_blobs) {
        elide_blobs(raw)
    } else {
        None
    };
    let n = elided.as_ref().map_or(raw.len(), |e| e.len());
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// A type-3 network wrapper of EIP-7594 version 1, `0x03 || rlp([tx_payload_body,
/// wrapper_version, blobs, commitments, cell_proofs])`, with `blobs` encoded as the empty list
/// (`0xc0`), as EIP-8070 puts it on eth/72. Commitments and cell proofs stay. `None` for any
/// other bytes: another type, the consensus encoding, a version 0 wrapper (eth/72 has none) or
/// bytes that do not parse.
fn elide_blobs(raw: &[u8]) -> Option<Bytes> {
    // one RLP item of `buf`, header included, and the rest
    fn item(buf: &[u8]) -> Option<(alloy_rlp::Header, &[u8], &[u8])> {
        let mut b = buf;
        let h = alloy_rlp::Header::decode(&mut b).ok()?;
        let len = (buf.len() - b.len()).checked_add(h.payload_length)?;
        let (one, rest) = (buf.get(..len)?, buf.get(len..)?);
        Some((h, one, rest))
    }
    let (&ty, rest) = raw.split_first()?;
    if ty != 3 {
        return None;
    }
    let (outer, all, tail) = item(rest)?;
    if !outer.list || !tail.is_empty() {
        return None;
    }
    let fields = &all[all.len() - outer.payload_length..];
    let (body_h, body, fields) = item(fields)?;
    let (version_h, version, fields) = item(fields)?;
    let (blobs_h, _, fields) = item(fields)?;
    let (commitments_h, commitments, fields) = item(fields)?;
    let (proofs_h, proofs, fields) = item(fields)?;
    if !body_h.list
        || version_h.list
        || version != [1u8]
        || !blobs_h.list
        || !commitments_h.list
        || !proofs_h.list
        || !fields.is_empty()
    {
        return None;
    }
    let payload_length = body.len() + version.len() + 1 + commitments.len() + proofs.len();
    let mut out = Vec::with_capacity(1 + 9 + payload_length);
    out.push(3);
    alloy_rlp::Header {
        list: true,
        payload_length,
    }
    .encode(&mut out);
    out.extend_from_slice(body);
    out.extend_from_slice(version);
    out.push(alloy_rlp::EMPTY_LIST_CODE);
    out.extend_from_slice(commitments);
    out.extend_from_slice(proofs);
    Some(out.into())
}

/// geth `maxPacketSize`: a mid-block receipt list is trimmed so one packet stays under 10 MiB
/// (`eth/protocols/eth/handler.go`).
const MAX_PACKET: usize = 10 * 1024 * 1024;
/// The bodies of all peers' branches held while they are joined over several answers.
const BRANCH_BYTES: usize = 4 * MAX_PACKET;

/// geth `serviceGetReceiptsQuery70` (`handlers.go:309-347`). `first_index` applies only to the
/// first hash. The answer stops at a missing block, [`MAX_SERVE`] blocks, or [`SOFT_LIMIT`] at a
/// block boundary. A single block that would exceed [`MAX_PACKET`] is trimmed and
/// `last_incomplete` is set so the peer can continue from the next receipt.
fn receipts_answer(
    hashes: &[B256],
    first_index: u64,
    mut get: impl FnMut(B256) -> Option<Vec<alloy_primitives::Bytes>>,
) -> (Vec<Raw>, bool) {
    let (mut out, mut bytes) = (vec![], 0);
    for (i, h) in hashes.iter().take(MAX_SERVE).enumerate() {
        if bytes >= SOFT_LIMIT {
            break;
        }
        let Some(r) = get(*h) else {
            break;
        };
        let start = if i == 0 {
            usize::try_from(first_index).unwrap_or(usize::MAX)
        } else {
            0
        };
        let slice = if start >= r.len() {
            &[][..]
        } else {
            &r[start..]
        };
        // Leave room for the request-id / last_incomplete frame so the encoded
        // packet stays under [`codes::MAX_MESSAGE`] (10 MiB).
        let limit = MAX_PACKET.saturating_sub(bytes).saturating_sub(256);
        let Some((wire, cut)) = receipts_fit(slice, limit) else {
            // The first remaining receipt of this block does not fit: stop without appending it.
            break;
        };
        bytes = bytes.saturating_add(wire.0.len());
        out.push(wire);
        if cut {
            return (out, true);
        }
    }
    (out, false)
}

/// Encode `receipts` as one RLP list, taking a prefix that stays at or under `size_limit`.
/// `None` when the first receipt itself would exceed the limit (geth returns nothing for that
/// block and treats the response as finished).
///
/// Each receipt is converted once and the list length is summed as the prefix grows, so the work is
/// linear in the receipts taken (a block with thousands of receipts took quadratic work when the
/// whole prefix was re-encoded after every receipt).
fn receipts_fit(receipts: &[alloy_primitives::Bytes], size_limit: usize) -> Option<(Raw, bool)> {
    let mut items: Vec<Raw> = Vec::new();
    let mut payload = 0usize;
    for (i, r) in receipts.iter().enumerate() {
        let item = receipt_item(r);
        let next = payload.saturating_add(item.0.len());
        if next.saturating_add(alloy_rlp::length_of_length(next)) > size_limit {
            if i == 0 {
                return None;
            }
            return Some((Raw(alloy_rlp::encode(&items).into()), true));
        }
        payload = next;
        items.push(item);
    }
    Some((Raw(alloy_rlp::encode(&items).into()), false))
}

/// One raw RLP value per requested hash, in request order. A missing or unstored BAL is the
/// RLP empty string (`0x80`), not an empty list (EIP-8159). Unknown hashes do not stop
/// the rest of the request.
fn access_lists_answer(hashes: &[B256], mut get: impl FnMut(B256) -> Option<Bytes>) -> Vec<Raw> {
    let empty = Raw(alloy_primitives::Bytes::from_static(&[0x80]));
    let (mut out, mut bytes) = (vec![], 0);
    for h in hashes.iter().take(MAX_SERVE) {
        if bytes >= SOFT_LIMIT {
            break;
        }
        let wire = get(*h).map(Raw).unwrap_or_else(|| empty.clone());
        bytes = bytes.saturating_add(wire.0.len());
        if !out.is_empty() && bytes > SOFT_LIMIT {
            break;
        }
        out.push(wire);
    }
    out
}

/// The `BlockAccessLists` answer from the lists kept in memory for the last executed blocks
/// ([`super::core::BAL_CACHE_BLOCKS`]). Each kept list was checked against its header's
/// `block_access_list_hash` when the block was executed. An older or unknown block is
/// unavailable (EIP-8159). With the `--p2p.maxupload` budget spent every block is unavailable;
/// the bytes of the answer are charged to the budget.
fn access_lists_served(
    core: &Core,
    hashes: &[B256],
    budget: Option<&super::upload_budget::UploadBudget>,
) -> Vec<Raw> {
    let lists = if super::upload_budget::allows(budget) {
        access_lists_answer(hashes, |h| core.hist.recent_bal(h))
    } else {
        access_lists_answer(hashes, |_| None)
    };
    super::upload_budget::charge(budget, alloy_rlp::Encodable::length(&lists));
    lists
}

/// Entries of one `NewBlockHashes` that are read. A node announces one block at a time; the rest of a
/// longer list is dropped, since each entry costs a log line and a compare (CertiK XDC-20).
const MAX_BLOCK_ANNOUNCES: usize = 256;

/// The prefix of an announcement list that is read.
fn announces_read<T>(list: &[T]) -> &[T] {
    list.get(..MAX_BLOCK_ANNOUNCES).unwrap_or(list)
}

/// geth `MaxHeaderFetch`: headers served for one `GetBlockHeaders`.
const MAX_HEADERS_SERVE: u64 = 192;

/// The `GetBlockHeaders` answer from block `start`: up to `amount` (capped at
/// [`MAX_HEADERS_SERVE`]) headers `skip + 1` apart, forward or `reverse`, stopping at the first
/// block `get` does not hold. The answer is also bounded by encoded bytes: a header that
/// would take it past [`SOFT_LIMIT`] is left for the next request, except the first one, so a
/// single oversized header still makes progress.
///
/// Consecutive headers (`skip == 0`) must also be linked by their parent hashes: if the
/// canonical chain changes under the read, the answer stops at the break rather than mixing two
/// branches.
fn headers_answer(
    start: Option<u64>,
    amount: u64,
    skip: u64,
    reverse: bool,
    mut get: impl FnMut(u64) -> Option<Header>,
) -> Vec<Header> {
    let amount = amount.min(MAX_HEADERS_SERVE);
    let step = skip.saturating_add(1);
    let (mut out, mut bytes) = (Vec::<Header>::new(), 0usize);
    let mut at = start;
    while let (Some(n), true) = (at, u64::try_from(out.len()).is_ok_and(|l| l < amount)) {
        let Some(h) = get(n) else {
            break;
        };
        if skip == 0 {
            if let Some(prev) = out.last() {
                let linked = if reverse {
                    prev.parent_hash == h.hash()
                } else {
                    h.parent_hash == prev.hash()
                };
                if !linked {
                    break;
                }
            }
        }
        let len = alloy_rlp::Encodable::length(&h);
        if !out.is_empty() && bytes.saturating_add(len) > SOFT_LIMIT {
            break;
        }
        bytes = bytes.saturating_add(len);
        out.push(h);
        at = if reverse {
            n.checked_sub(step)
        } else {
            n.checked_add(step)
        };
    }
    out
}

/// Commitments and cell proofs of one type-3 tx.
/// What a branch check leaves for the adoption: the sidecars that wait for a gap block of the branch,
/// and the body epoch proofs of epochs that end on the branch, by the hash of the block that carries them.
#[cfg(feature = "pq-devnet")]
type V06BranchChecks = (
    HashMap<B256, Bytes>,
    HashMap<B256, xone_net::pq_sidecar::BlockEpochProof>,
);
type CellProofs = (Vec<Vec<u8>>, Vec<Vec<u8>>);

/// What the RPC and the logs read of the follower.
#[derive(Default)]
pub struct Progress {
    pub start: AtomicU64,
    pub highest: AtomicU64,
    /// The highest block number backed by headers, not by an announcement ([`Mark::proven`]): the
    /// producer's "behind" gate. `highest` also carries per-peer claims, which any peer can send.
    pub proven: AtomicU64,
    /// An empty continuation from the best peer was seen at the current head.
    pub confirmed: AtomicBool,
    /// Unix seconds of the last block a peer sent (a `NewBlock` or a non-empty bodies
    /// answer); 0 before the first.
    pub last_peer_block: AtomicU64,
}

impl Progress {
    /// The producer's "behind" gate: headers, not announcements, show a block above `head` (148).
    pub fn ahead_of(&self, head: u64) -> bool {
        self.proven.load(Ordering::Relaxed) > head
    }
}

/// how far ahead of our head a single peer's uncorroborated announcement may raise
/// [`Progress::highest`]. A larger single-peer claim is cut to this until a linked header proves it
/// or another independent peer corroborates the higher tip.
const MAX_AHEAD: u64 = 1_000_000;

/// anti-overflow / anti-`u64::MAX` cap for corroborated multi-peer claims (>100M mainnet
/// catchup from low/mid heights without letting sybil peers report `u64::MAX`).
const MAX_CORROBORATED_AHEAD: u64 = 500_000_000;

const SYNCING_BEHIND_PERIODS: u64 = 32;

/// the source of [`Progress::highest`]. Numbers proven by headers we hold (`verified`) only grow;
/// the top of a linked run a peer served (`linked`) and a number a peer only announced (NewBlockHashes, NewBlock, BlockRangeUpdate,
/// a vote) are tracked per peer and dropped when the peer leaves or is set aside.
/// - Any single peer's uncorroborated claim is bounded to `head + MAX_AHEAD`.
/// - When at least two connected peers independently announce tips above `head + MAX_AHEAD`, the
///   second-highest claim (bounded by `head + MAX_CORROBORATED_AHEAD`) is honoured so long catchups
///   (e.g. XDC mainnet >109M) report the true peer tip while one forged `u64::MAX` still cannot
///   raise `highestBlock` past `head + MAX_AHEAD` or past the best honest peer.
#[derive(Debug, Default)]
struct Mark {
    verified: u64,
    claims: HashMap<PeerId, u64>,
    corroborated_claims: HashMap<PeerId, u64>,
    /// per peer, the top of a linked header run it served and we have not imported yet. Linkage is not a
    /// seal check, so the number leaves with its peer like a claim, but it counts in [`Mark::proven`].
    linked: HashMap<PeerId, u64>,
}

impl Mark {
    fn verified(&mut self, n: u64) {
        self.verified = self.verified.max(n);
    }

    fn claim(&mut self, peer: PeerId, n: u64, head: u64) {
        let single = n.min(head.saturating_add(MAX_AHEAD));
        let c = self.claims.entry(peer).or_default();
        *c = (*c).max(single);

        let corr = n.min(head.saturating_add(MAX_CORROBORATED_AHEAD));
        let rc = self.corroborated_claims.entry(peer).or_default();
        *rc = (*rc).max(corr);
    }

    fn linked(&mut self, peer: PeerId, n: u64) {
        let l = self.linked.entry(peer).or_default();
        *l = (*l).max(n);
    }

    fn drop_claim(&mut self, peer: &PeerId) {
        self.claims.remove(peer);
        self.corroborated_claims.remove(peer);
        self.linked.remove(peer);
    }

    fn value(&self) -> u64 {
        let base = self.claims.values().copied().fold(self.proven(), u64::max);
        let mut top1 = 0u64;
        let mut top2 = 0u64;
        for &v in self.corroborated_claims.values() {
            if v >= top1 {
                top2 = top1;
                top1 = v;
            } else if v > top2 {
                top2 = v;
            }
        }
        base.max(top2)
    }

    /// [`Mark::value`] without the announced claims: a number no peer can raise by sending a message.
    fn proven(&self) -> u64 {
        self.linked.values().copied().fold(self.verified, u64::max)
    }
}

struct Peer {
    version: u64,
    rank: u64,
    /// The head the peer last advertised: its Status head, then its announcements.
    head: B256,
    shown: B256,
    /// Measured verified throughput and RTT used to size the next request.
    cap: PeerCap,
}

/// Per-peer download capacity from verified answers only. A stalling peer
/// shrinks; advertised or unauthenticated latency is never used, and sizes stay
/// inside the protocol caps ([`MAX_HEADERS_SERVE`], [`MAX_SERVE`]).
#[derive(Clone, Copy)]
struct PeerCap {
    bps: f64,
    rtt_ms: f64,
    timeouts: u32,
}

impl Default for PeerCap {
    fn default() -> Self {
        // ~128 new headers in the 2s target window
        Self {
            bps: 32_000.0,
            rtt_ms: 200.0,
            timeouts: 0,
        }
    }
}

impl PeerCap {
    const TARGET_S: f64 = 2.0;
    const HDR_BYTES: f64 = 500.0;
    const BODY_BYTES: f64 = 8_000.0;
    const MAX_BPS: f64 = 32.0 * 1024.0 * 1024.0;

    fn record(&mut self, bytes: usize, rtt: Duration) {
        let s = rtt.as_secs_f64().max(0.001);
        let inst = (bytes as f64 / s).min(Self::MAX_BPS);
        let blended = 0.2 * inst + 0.8 * self.bps;
        // An answer inside the target window never lowers the capacity: bytes over round-trip time of a small
        // answer measures latency, not the peer, and shrank every request to one block.
        self.bps = if s > Self::TARGET_S {
            blended
        } else {
            blended.max(self.bps)
        }
        .min(Self::MAX_BPS);
        self.rtt_ms = 0.2 * rtt.as_secs_f64() * 1000.0 + 0.8 * self.rtt_ms;
        self.timeouts = 0;
    }

    fn timeout(&mut self) {
        self.timeouts = self.timeouts.saturating_add(1);
        self.bps *= 0.5;
    }

    fn stall(&self) -> f64 {
        f64::from(1u32 << self.timeouts.min(4))
    }

    /// Headers to ask, including the origin: `1..=MAX_HEADERS_SERVE`.
    fn header_amount(&self) -> u64 {
        let n = (self.bps * Self::TARGET_S / Self::HDR_BYTES / self.stall()).floor() as u64;
        n.clamp(1, MAX_HEADERS_SERVE.saturating_sub(1)) + 1
    }

    fn body_count(&self, want: usize) -> usize {
        let n = (self.bps * Self::TARGET_S / Self::BODY_BYTES / self.stall()).floor() as usize;
        n.clamp(1, MAX_SERVE).min(want)
    }
}

enum Stage {
    /// Asked from this hash: the answer must start with it.
    Headers(B256),
    /// Full-sync bodies starting at this index of [`BodyBatch`].
    Bodies(usize),
    /// Headers from our committed block, asked of a peer that does not know our head; the pages joined so far
    /// (the next page starts with the last of them).
    Fork(Vec<Header>),
    /// The bodies of a peer's branch that leaves our chain above the committed block, and those of its first
    /// headers received so far (the next answer continues them).
    Branch(Vec<Header>, Vec<BlockBody>),
    /// The body of a sibling of our head, asked of the peer that voted for it.
    Sibling(Box<Header>),
    /// Headers after a stopped body batch, from this hash, for the search of an epoch's committed
    /// proof ([`ProofTail`]).
    #[cfg(feature = "pq-devnet")]
    ProofHeaders(B256),
    /// The body of this header of the [`ProofTail`], a block that commits to an epoch proof.
    #[cfg(feature = "pq-devnet")]
    ProofBody(B256),
}

/// A vote for a block we do not hold, at the height of our head: a sibling proposal that the network
/// may have no push of for us (geth keeps it beside the head, `keepsV2Head`). Polling from our head
/// cannot find it, so it is asked by its own hash.
fn is_sibling_vote(head_number: u64, voted_number: u64) -> bool {
    head_number != 0 && voted_number == head_number
}

/// Where the peer's `headers` (consecutive, from a block we hold) leave our chain: the index of the first one
/// that is not ours. `ours(n)` is our canonical hash at `n`. `Err` when they do not link, do not start on our
/// chain, or do not end above our head (`head`): only a longer branch replaces ours (geth `keepsV2Head`,
/// `core/blockchain.go:2419-2442`).
fn branch_start(
    headers: &[Header],
    ours: impl Fn(u64) -> Option<B256>,
    head: u64,
) -> Result<usize, &'static str> {
    let first = headers.first().ok_or("no headers")?;
    // hash each header once, not up to three times.
    let hashes: Vec<B256> = headers.iter().map(Header::hash).collect();
    if ours(first.number) != Some(hashes[0]) {
        return Err("the headers do not start on our chain");
    }
    let linked = headers
        .windows(2)
        .zip(&hashes)
        .all(|(w, h0)| w[1].parent_hash == *h0 && w[1].number == w[0].number + 1);
    if !linked {
        return Err("headers do not link");
    }
    let at = headers
        .iter()
        .zip(&hashes)
        .position(|(h, x)| ours(h.number) != Some(*x))
        .ok_or("no branch: every header is ours")?;
    if headers.last().map_or(0, |h| h.number) <= head {
        return Err("the branch does not end above our head");
    }
    Ok(at)
}

/// Whether a `Stage::Fork` answer that names no branch is only lag. Our own chain echoed back (the peer has not
/// imported our newest block yet, or holds a sibling of our head at its height) is not an offence (geth does
/// not drop a peer for a head it lacks): the peer is only rested, so `best()` polls another peer first
/// instead of asking the same one forever. Anything else is a ban.
fn fork_lag(why: &str) -> bool {
    matches!(
        why,
        "no branch: every header is ours" | "the branch does not end above our head"
    )
}

struct Inflight {
    peer: PeerId,
    id: u64,
    stage: Stage,
    deadline: Instant,
    sent: Instant,
}

/// One header batch whose bodies are being fetched from one or more peers.
/// Import only advances `next` when every earlier slot is filled, so a late
/// answer cannot reorder execution.
struct BodyBatch {
    headers: Vec<Header>,
    got: Vec<Option<BlockBody>>,
    /// The peer whose answer filled each slot.
    from: Vec<Option<PeerId>>,
    next: usize,
    /// Non-overlapping ranges currently asked of a peer: `[start, end)`.
    reserved: HashMap<PeerId, (usize, usize)>,
    /// The peer that sent the headers: only it vouched for them (the seals are checked at import).
    supplier: PeerId,
    /// Empty bodies answers since the last filled slot.
    empty: usize,
    /// The block whose missing sidecar stops the import, and since when.
    #[cfg(feature = "pq-devnet")]
    stopped: Option<(B256, Instant)>,
}

impl BodyBatch {
    fn new(headers: Vec<Header>, supplier: PeerId) -> Self {
        let n = headers.len();
        Self {
            headers,
            got: vec![None; n],
            from: vec![None; n],
            next: 0,
            reserved: HashMap::new(),
            supplier,
            empty: 0,
            #[cfg(feature = "pq-devnet")]
            stopped: None,
        }
    }

    fn done(&self) -> bool {
        self.next >= self.headers.len()
    }

    fn reserved_at(&self, i: usize) -> bool {
        self.reserved.values().any(|&(a, b)| i >= a && i < b)
    }

    /// Whether an unfilled, unreserved slot is left.
    fn has_run(&self) -> bool {
        (self.next..self.headers.len()).any(|i| self.got[i].is_none() && !self.reserved_at(i))
    }

    /// The next unfilled, unreserved run, up to `n` headers.
    fn take_run(&mut self, peer: PeerId, n: usize) -> Option<(usize, Vec<Header>)> {
        let n = n.max(1);
        let start = (self.next..self.headers.len())
            .find(|&i| self.got[i].is_none() && !self.reserved_at(i))?;
        let mut end = start;
        while end < self.headers.len()
            && end - start < n
            && self.got[end].is_none()
            && !self.reserved_at(end)
        {
            end += 1;
        }
        if end == start {
            return None;
        }
        self.reserved.insert(peer, (start, end));
        Some((start, self.headers[start..end].to_vec()))
    }

    fn release(&mut self, peer: &PeerId) {
        self.reserved.remove(peer);
    }

    /// The range reserved for `peer`, if any.
    fn reserved_of(&self, peer: &PeerId) -> Option<(usize, usize)> {
        self.reserved.get(peer).copied()
    }

    /// Fill `[start, end)`, the range asked of `peer`, from its answer. Bodies beyond the
    /// range are ignored, and each is checked against its header (transaction root, uncle hash)
    /// before it is taken. `Err(i)`: the body for slot `i` does not match; nothing from it on is
    /// taken. Each filled slot records `peer`.
    fn fill(
        &mut self,
        peer: PeerId,
        start: usize,
        end: usize,
        bodies: Vec<BlockBody>,
    ) -> Result<(), usize> {
        let end = end.min(self.got.len());
        for (at, b) in (start..end).zip(bodies) {
            if self.got[at].is_some() {
                continue;
            }
            if !body_matches(&self.headers[at], &b) {
                return Err(at);
            }
            self.got[at] = Some(b);
            self.from[at] = Some(peer);
        }
        Ok(())
    }
}

/// Whether a body belongs to its header: the transaction root and the uncle hash. The
/// full body rules run at import; this only attributes a wrong body to the peer that sent it.
fn body_matches(h: &Header, b: &BlockBody) -> bool {
    let txs: Vec<_> = b.transactions.iter().map(from_wire).collect();
    let epoch_proof_ok = match (&h.epoch_proof_hash, &b.epoch_proof) {
        (None, None) => true,
        (Some(expected), None) => expected.is_zero(),
        (Some(expected), Some(raw)) if !expected.is_zero() => {
            xone_consensus::verify::decode_body_epoch_proof(&raw.0)
                .map(|(_, proof_bytes)| keccak256(&proof_bytes) == *expected)
                .unwrap_or(false)
        }
        _ => false,
    };
    epoch_proof_ok
        && keccak256(alloy_rlp::encode(&b.uncles)) == h.uncle_hash
        && alloy_trie::root::ordered_trie_root_encoded(&txs) == h.tx_root
}

/// Serves the data requests of peers (headers, bodies, receipts), apart from the follower: an import that
/// the follower awaits (seconds, for a block of 20,000 transactions) never delays an answer, and an
/// answer never delays an import.
/// The requests the peer-events task hands to [`Server::serve`]; every other event goes on to
/// the follower.
fn for_server(m: &Message) -> bool {
    matches!(
        m,
        Message::GetBlockHeaders { .. }
            | Message::GetBlockBodies { .. }
            | Message::GetReceipts { .. }
            | Message::GetPooledTransactions { .. }
            | Message::GetBlockAccessLists { .. }
            | Message::GetCells { .. }
            | Message::GetCellsIndexed { .. }
    )
}

struct Server {
    core: Arc<Core>,
    peers: Peers,
    pool: Arc<PoolShared>,
    /// Header, body, receipts and pooled-transaction answers in work at once ([`SERVING`]).
    serving: Arc<Semaphore>,
    /// Admitted header, body, receipts and pooled-transaction jobs, in work or waiting for `serving`.
    jobs: ServeJobs,
    /// `--p2p.maxupload`: bodies and receipts count against it.
    budget: Option<Arc<super::upload_budget::UploadBudget>>,
    /// `--net.serve-cells` (or `--net.eth73`): answer `GetCells` from the held custody cells.
    /// Off by default: inbound `GetCells` then get no answer, as before.
    serve_cells: bool,
}

/// The bounded set of body and receipts jobs: at most [`SERVING`] + [`SERVE_QUEUE`] exist at once,
/// in work or waiting. The tasks belong to a `JoinSet`, so dropping the server (the end of the
/// event stream at shutdown) aborts every queued job instead of leaving it behind.
struct ServeJobs {
    admitted: Arc<Semaphore>,
    /// [`SERVE_PER_PEER`] tickets of each peer that holds a job.
    per_peer: HashMap<PeerId, Arc<Semaphore>>,
    tasks: tokio::task::JoinSet<()>,
}

impl ServeJobs {
    fn new(capacity: usize) -> Self {
        Self {
            admitted: Arc::new(Semaphore::new(capacity)),
            per_peer: HashMap::new(),
            tasks: tokio::task::JoinSet::new(),
        }
    }

    /// Runs `job` of `peer` holding one admission ticket and one of the peer's own; `false`
    /// (nothing spawned) when all are taken.
    fn try_spawn<F>(&mut self, peer: PeerId, job: impl FnOnce() -> F) -> bool
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        while self.tasks.try_join_next().is_some() {}
        self.per_peer
            .retain(|_, s| s.available_permits() < SERVE_PER_PEER);
        let Ok(own) = self
            .per_peer
            .entry(peer)
            .or_insert_with(|| Arc::new(Semaphore::new(SERVE_PER_PEER)))
            .clone()
            .try_acquire_owned()
        else {
            return false;
        };
        let Ok(ticket) = self.admitted.clone().try_acquire_owned() else {
            return false;
        };
        let fut = job();
        self.tasks.spawn(async move {
            fut.await;
            drop((ticket, own));
        });
        true
    }
}

impl Server {
    /// Answers a header, body or receipts request of a peer. Every answer is built on the serving pool.
    /// Bodies and receipts of old blocks are read from the segment files, which for 20,000-tx blocks is
    /// long: that read runs on a blocking thread of its own, and nothing of the follower is awaited, so
    /// a request waits neither for an import in progress nor for the import lock ([`Core::records`],
    /// the old-body serving fix).
    fn serve(&mut self, peer: &PeerId, msg: &Message) {
        let reply = match msg {
            Message::GetBlockHeaders { id, query } => {
                // Up to 192 store reads under the history lock: on the serving pool, not on the
                // peer-events task that also carries the BFT messages.
                let (id, query) = (*id, query.clone());
                return self.serve_blocking(*peer, move |core| {
                    // A hash origin answers that exact header, never the canonical block at the same
                    // height: a side block this node stores is answered from its own branch, and a
                    // hash it does not hold gets an empty answer.
                    if let Origin::Hash(x) = query.origin {
                        if core.hist.read().header_by_hash(x).is_none() {
                            let headers = siblings::side_headers(core, x, &query);
                            return Message::BlockHeaders { id, headers };
                        }
                    }
                    let h = core.hist.read();
                    let start = match query.origin {
                        Origin::Number(n) => Some(n),
                        Origin::Hash(x) => h.header_by_hash(x).map(|hd| hd.number),
                    };
                    let headers =
                        headers_answer(start, query.amount, query.skip, query.reverse, |n| {
                            h.header_at(n).map(|s| s.into_owned())
                        });
                    Message::BlockHeaders { id, headers }
                });
            }
            Message::GetBlockBodies { id, .. } | Message::GetReceipts { id, .. }
                if !super::upload_budget::allows(self.budget.as_deref()) =>
            {
                // the budget is spent; the empty answer sends the peer elsewhere
                if matches!(msg, Message::GetReceipts { .. }) {
                    Message::Receipts {
                        id: *id,
                        last_incomplete: false,
                        per_block: Vec::new(),
                    }
                } else {
                    Message::BlockBodies {
                        id: *id,
                        bodies: Vec::new(),
                    }
                }
            }
            Message::GetBlockBodies { id, hashes } => {
                let (id, hashes, budget) = (*id, served(hashes), self.budget.clone());
                return self.serve_blocking(*peer, move |core| {
                    let bodies = bodies_answer(&hashes, |h| siblings::body_by_hash(core, h));
                    super::upload_budget::charge(
                        budget.as_deref(),
                        alloy_rlp::Encodable::length(&bodies),
                    );
                    Message::BlockBodies { id, bodies }
                });
            }
            Message::GetReceipts {
                id,
                first_index,
                hashes,
            } => {
                let (id, first_index, hashes) = (*id, *first_index, served(hashes));
                let budget = self.budget.clone();
                return self.serve_blocking(*peer, move |core| {
                    let (per_block, last_incomplete) = receipts_answer(&hashes, first_index, |h| {
                        siblings::receipts_by_hash(core, h)
                    });
                    super::upload_budget::charge(
                        budget.as_deref(),
                        alloy_rlp::Encodable::length(&per_block),
                    );
                    Message::Receipts {
                        id,
                        last_incomplete,
                        per_block,
                    }
                });
            }
            Message::GetCells { .. } | Message::GetCellsIndexed { .. } if !self.serve_cells => {
                return
            }
            // on the serving pool like every other answer: the custody lock is process-wide and
            // this task also carries the BFT messages
            Message::GetCells { id, hashes, mask } => {
                let (id, mask, budget) = (*id, *mask, self.budget.clone());
                let hashes = cell_hashes(hashes);
                return self.serve_blocking(*peer, move |_| {
                    let soft = cells_soft_limit(budget.as_deref());
                    let (hashes, cells) =
                        super::custody::held().shared_answer(&hashes, &mask, soft);
                    Message::Cells {
                        id,
                        hashes,
                        cells: cells_raw(cells, budget.as_deref()),
                        mask,
                    }
                });
            }
            Message::GetCellsIndexed {
                id,
                hashes,
                masks,
                mask_ids,
            } => {
                let (id, budget) = (*id, self.budget.clone());
                let (hashes, masks, mask_ids) =
                    (cell_hashes(hashes), masks.clone(), mask_ids.clone());
                return self.serve_blocking(*peer, move |_| {
                    let soft = cells_soft_limit(budget.as_deref());
                    let (hashes, cells, masks, mask_ids) =
                        super::custody::held().indexed_answer(&hashes, &masks, &mask_ids, soft);
                    Message::CellsIndexed {
                        id,
                        hashes,
                        cells: cells_raw(cells, budget.as_deref()),
                        masks,
                        mask_ids,
                    }
                });
            }
            Message::GetPooledTransactions { id, hashes } => {
                let (id, hashes, pool) = (*id, served(hashes), self.pool.clone());
                let elide = self.peers.eth_version(peer).is_some_and(elides_blobs);
                return self.serve_blocking(*peer, move |_| Message::PooledTransactions {
                    id,
                    txs: pooled_answer(&hashes, elide, |h| pool.raw_served(&h)),
                });
            }
            Message::GetBlockAccessLists { id, hashes } => {
                let (id, hashes, budget) = (*id, served(hashes), self.budget.clone());
                return self.serve_blocking(*peer, move |core| Message::BlockAccessLists {
                    id,
                    lists: access_lists_served(core, &hashes, budget.as_deref()),
                });
            }
            _ => return,
        };
        // a full queue of the peer drops the answer; it asks again
        let _ = self.peers.send(peer, reply);
    }

    /// Builds the answer on a blocking thread, at most [`SERVING`] at a time, and sends it.
    /// Admission is bounded ([`ServeJobs`]): a flood drops the excess instead of piling up waiters.
    fn serve_blocking(
        &mut self,
        peer: PeerId,
        make: impl FnOnce(&Core) -> Message + Send + 'static,
    ) {
        let (core, peers, gate) = (self.core.clone(), self.peers.clone(), self.serving.clone());
        let admitted = self.jobs.try_spawn(peer, || async move {
            let Ok(_slot) = gate.acquire_owned().await else {
                return;
            };
            if let Ok(reply) = tokio::task::spawn_blocking(move || make(&core)).await {
                // a full queue of the peer drops the answer; it asks again
                let _ = peers.send(&peer, reply);
            }
        });
        if !admitted {
            tracing::debug!(target: "chain", "serving queue full: request of {} dropped", short(&peer));
        }
    }
}

/// Unanswered pool requests kept per peer; the oldest is forgotten beyond it.
const MAX_TX_REQUESTS_PER_PEER: usize = 32;
/// A pool request not answered in this time is closed; a later reply is unsolicited.
const TX_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Blob sidecars kept for `Cells` verification, oldest out first. Each entry holds at most
/// one transaction's commitments and cell proofs.
const MAX_BLOB_SIDECARS: usize = 1024;
/// Blobs one cached transaction may carry on any fork: the largest per-transaction limit of
/// [`xone_evm::spec::max_blobs_per_tx`] (Prague, 9). The fork's own limit is applied before
/// caching, by [`super::pool::PoolShared::check_basics`].
const MAX_CACHED_BLOBS_PER_TX: usize = 9;
/// Commitment and proof bytes of the largest honest [`BlobSidecars`] entry across forks: a
/// version-1 Osaka sidecar of 6 blobs, one commitment and `CELLS_PER_EXT_BLOB` cell proofs per
/// blob, 48 bytes each (37152 bytes). A version-0 Prague one of 9 blobs, one commitment and one
/// proof each, is 864 bytes.
const MAX_HONEST_SIDECAR_BYTES: usize = 6 * (1 + xone_evm::kzg::CELLS_PER_EXT_BLOB) * 48;
/// Commitment and proof bytes [`BlobSidecars`] holds at most: [`MAX_BLOB_SIDECARS`] entries of
/// [`MAX_HONEST_SIDECAR_BYTES`], about 36 MiB. Honest traffic meets the entry cap first; no
/// delivery can make the cache hold more.
const MAX_BLOB_SIDECAR_BYTES: usize = MAX_BLOB_SIDECARS * MAX_HONEST_SIDECAR_BYTES;
/// Bytes of one EIP-7594 cell (`BYTES_PER_CELL`).
const CELL_BYTES: usize = 2048;
/// `Cells` replies waiting for their sidecar, and how long one waits.
const MAX_PENDING_CELL_REPLIES: usize = 256;
const PENDING_CELLS_TIMEOUT: Duration = Duration::from_secs(30);
/// Blobs of one transaction (geth `params.BlobTxMaxBlobs`): a waiting `Cells` entry holds at
/// most this many cells per asked column.
const MAX_CELL_BLOBS: usize = 6;
/// Cell bytes held by [`PendingCellReplies`], oldest out first: one full-mask answer of a
/// six-blob transaction (1.5 MiB) for each of the [`MAX_TX_REQUESTS_PER_PEER`] `GetCells` one
/// peer may have open, 48 MiB, well under the 384 MiB of 256 such entries.
const MAX_PENDING_CELL_BYTES: usize = MAX_TX_REQUESTS_PER_PEER * MAX_CELL_BLOBS * 128 * CELL_BYTES;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TxAsk {
    Pooled,
    Cells,
}

/// Open `GetPooledTransactions` / `GetCells` requests per peer. A `PooledTransactions` or
/// `Cells` message that answers none is unsolicited and dropped. A bare (eth/100) request has no
/// id; its reply closes the oldest bare request of that kind.
#[derive(Debug, Default)]
struct TxRequests {
    open: HashMap<PeerId, VecDeque<OpenTxRequest>>,
}

/// An open request: its kind, id and send time, and for `GetCells` the hashes and mask asked.
type OpenTxRequest = (TxAsk, Option<u64>, Instant, Vec<B256>, [u8; 16]);

impl TxRequests {
    fn sent(&mut self, peer: PeerId, ask: TxAsk, id: Option<u64>, now: Instant) {
        self.push(peer, (ask, id, now, Vec::new(), [0; 16]));
    }

    /// Records a `GetCells` of `hashes` with `mask`.
    fn sent_cells(
        &mut self,
        peer: PeerId,
        id: Option<u64>,
        hashes: Vec<B256>,
        mask: [u8; 16],
        now: Instant,
    ) {
        self.push(peer, (TxAsk::Cells, id, now, hashes, mask));
    }

    fn push(&mut self, peer: PeerId, r: OpenTxRequest) {
        let q = self.open.entry(peer).or_default();
        q.push_back(r);
        while q.len() > MAX_TX_REQUESTS_PER_PEER {
            q.pop_front();
        }
    }

    /// Whether a reply of `ask` with `id` answers an open request of `peer`; that request closes.
    fn answer(&mut self, peer: &PeerId, ask: TxAsk, id: Option<u64>, now: Instant) -> bool {
        self.take(peer, ask, id, now).is_some()
    }

    /// The hashes and mask of the open `GetCells` of `peer` that a `Cells` with `id` answers;
    /// that request closes.
    fn answer_cells(
        &mut self,
        peer: &PeerId,
        id: Option<u64>,
        mask: [u8; 16],
        now: Instant,
    ) -> Option<Vec<B256>> {
        let q = self.open.get_mut(peer)?;
        q.retain(|(_, _, at, _, _)| now.saturating_duration_since(*at) < TX_REQUEST_TIMEOUT);
        let at = q
            .iter()
            .position(|(a, i, _, _, m)| *a == TxAsk::Cells && *i == id && *m == mask)?;
        q.remove(at).map(|(_, _, _, hashes, _)| hashes)
    }

    fn take(
        &mut self,
        peer: &PeerId,
        ask: TxAsk,
        id: Option<u64>,
        now: Instant,
    ) -> Option<OpenTxRequest> {
        let q = self.open.get_mut(peer)?;
        q.retain(|(_, _, at, _, _)| now.saturating_duration_since(*at) < TX_REQUEST_TIMEOUT);
        let at = q.iter().position(|(a, i, _, _, _)| *a == ask && *i == id)?;
        q.remove(at)
    }

    fn forget(&mut self, peer: &PeerId) {
        self.open.remove(peer);
    }
}

/// [`CellProofs`] by transaction hash, with the peer that delivered them, at most
/// [`MAX_BLOB_SIDECARS`] and [`MAX_BLOB_SIDECAR_BYTES`], oldest out first. Proofs of more than
/// [`MAX_CACHED_BLOBS_PER_TX`] blobs are not stored. The first delivery of a hash is kept: a later one
/// for the same hash does not replace it. Each entry also keeps the first other peer whose cells
/// failed against it, and the columns whose cells from another peer passed against it.
#[derive(Debug, Default)]
struct BlobSidecars {
    map: HashMap<B256, (CellProofs, PeerId, Option<PeerId>, u128)>,
    order: VecDeque<B256>,
    bytes: usize,
}

/// The commitment and proof bytes of one [`BlobSidecars`] entry.
fn cell_proofs_bytes((commitments, proofs): &CellProofs) -> usize {
    commitments.iter().chain(proofs).map(Vec::len).sum()
}

impl BlobSidecars {
    /// Stores the proofs of `h` as delivered by `from`. An entry that is already there stays.
    fn insert(&mut self, h: B256, v: CellProofs, from: PeerId) {
        if v.0.len() > MAX_CACHED_BLOBS_PER_TX {
            return;
        }
        if let std::collections::hash_map::Entry::Vacant(e) = self.map.entry(h) {
            self.bytes += cell_proofs_bytes(&v);
            e.insert((v, from, None, 0));
            self.order.push_back(h);
        }
        while self.order.len() > MAX_BLOB_SIDECARS || self.bytes > MAX_BLOB_SIDECAR_BYTES {
            let Some(old) = self.order.pop_front() else {
                break;
            };
            if let Some((v, ..)) = self.map.remove(&old) {
                self.bytes -= cell_proofs_bytes(&v);
            }
        }
    }

    fn get(&self, h: &B256) -> Option<&CellProofs> {
        self.map.get(h).map(|(v, _, _, _)| v)
    }

    /// The cells of `h` that `sender` delivered do not match the stored proofs. Returns the peer
    /// at fault, if it is known: `sender` for its own proofs, or for columns `cols` whose cells from
    /// another peer already passed (the entry stays); for another peer's unconfirmed proofs, that
    /// peer once a second distinct sender's cells also fail (one disagreeing cell sender could
    /// otherwise drop an honest sidecar and its sender for free). The entry goes with that verdict.
    /// ponytail: two colluding cell senders still drop an honest sidecar before any column is
    /// confirmed; drop without disconnecting the proofs' sender if that shows.
    fn dispute(&mut self, h: &B256, sender: PeerId, cols: u128) -> Option<PeerId> {
        let (_, from, failed, confirmed) = self.map.get_mut(h)?;
        let from = *from;
        if from != sender && cols != 0 && cols & !*confirmed == 0 {
            return Some(sender);
        }
        let guilty = if from == sender {
            sender
        } else {
            match *failed {
                Some(f) if f != sender => from,
                _ => {
                    *failed = Some(sender);
                    return None;
                }
            }
        };
        self.remove(h);
        Some(guilty)
    }

    /// Cells of `cols` from a peer other than the proofs' sender passed: those proofs are good, and
    /// an earlier failing sender no longer counts toward blaming them.
    fn confirm(&mut self, h: &B256, sender: PeerId, cols: u128) {
        if let Some((_, from, failed, confirmed)) = self.map.get_mut(h) {
            if *from != sender {
                *confirmed |= cols;
                *failed = None;
            }
        }
    }

    fn remove(&mut self, h: &B256) {
        if let Some((v, ..)) = self.map.remove(h) {
            self.bytes -= cell_proofs_bytes(&v);
            self.order.retain(|x| x != h);
        }
    }

    fn contains_key(&self, h: &B256) -> bool {
        self.map.contains_key(h)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.map.len()
    }
}

/// One `Cells` entry that arrived before its sidecar.
#[derive(Debug)]
struct PendingCell {
    peer: PeerId,
    hash: B256,
    cells: Vec<Bytes>,
    mask: [u8; 16],
    at: Instant,
}

/// [`PendingCell`]s, at most [`MAX_PENDING_CELL_REPLIES`] and [`MAX_PENDING_CELL_BYTES`] of
/// cells (oldest out first), each for at most [`PENDING_CELLS_TIMEOUT`], and none of a peer that
/// went.
#[derive(Debug, Default)]
struct PendingCellReplies {
    q: VecDeque<PendingCell>,
    bytes: usize,
}

/// Cell bytes of `c`.
fn pending_bytes(c: &PendingCell) -> usize {
    c.cells.iter().map(|b| b.len()).sum()
}

impl PendingCellReplies {
    fn push(&mut self, c: PendingCell) {
        self.bytes += pending_bytes(&c);
        self.q.push_back(c);
        while self.q.len() > MAX_PENDING_CELL_REPLIES || self.bytes > MAX_PENDING_CELL_BYTES {
            let Some(old) = self.q.pop_front() else { break };
            self.bytes -= pending_bytes(&old);
        }
    }

    /// Every entry not timed out, oldest first; the queue is left empty.
    fn take(&mut self, now: Instant) -> Vec<PendingCell> {
        self.bytes = 0;
        self.q
            .drain(..)
            .filter(|c| now.saturating_duration_since(c.at) < PENDING_CELLS_TIMEOUT)
            .collect()
    }

    /// Drops the entries timed out at `now`.
    fn expire(&mut self, now: Instant) {
        self.retain(|c| now.saturating_duration_since(c.at) < PENDING_CELLS_TIMEOUT);
    }

    fn forget(&mut self, peer: &PeerId) {
        self.retain(|c| c.peer != *peer);
    }

    fn retain(&mut self, keep: impl Fn(&PendingCell) -> bool) {
        self.q.retain(keep);
        self.bytes = self.q.iter().map(pending_bytes).sum();
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.q.len()
    }
}

/// Checks the leanSig attestation record of `file` and, when `epoch` at `leaf` may be signed,
/// records it (written and synced, with the started marker) before returning `true`. `false`
/// refuses the attestation; a record that cannot be read or parsed is never overwritten.
#[cfg(feature = "pq-devnet")]
fn leansig_attestation_allowed(
    file: &std::path::Path,
    epoch: u64,
    digest: B256,
    leaf: u32,
) -> bool {
    let last = match read_leansig_attestation_record(file) {
        Ok(last) => last,
        Err(why) => {
            tracing::error!(target: "pq", epoch, "leanSig epoch attestation refused: {why}");
            return false;
        }
    };
    if last.is_some() {
        if let Err(e) = mark_leansig_attestation_started(file) {
            tracing::error!(target: "pq", "leanSig attestation marker for {}: {e}", file.display());
            return false;
        }
    }
    match last {
        Some((e, d, _)) if e > epoch || (e == epoch && d != digest) => {
            tracing::warn!(target: "pq", epoch, "leanSig epoch attestation refused: the record holds epoch {e}");
            return false;
        }
        Some((e, _, l)) if leaf < l || (leaf == l && e != epoch) => {
            tracing::warn!(target: "pq", epoch, "leanSig epoch attestation refused: leaf {leaf} is not above the signed leaf {l}");
            return false;
        }
        Some((_, _, l)) if leaf == l => {}
        _ => {
            let write = || -> std::io::Result<()> {
                use std::io::Write as _;
                let body =
                    serde_json::to_vec(&(epoch, digest, leaf)).map_err(std::io::Error::other)?;
                if let Some(dir) = file.parent() {
                    std::fs::create_dir_all(dir)?;
                }
                let tmp = file.with_extension("tmp");
                let mut w = std::fs::File::create(&tmp)?;
                w.write_all(&body)?;
                w.sync_all()?;
                std::fs::rename(&tmp, file)?;
                if let Some(dir) = file.parent() {
                    std::fs::File::open(dir)?.sync_all()?;
                }
                Ok(())
            };
            if let Err(e) = write().and_then(|()| mark_leansig_attestation_started(file)) {
                tracing::error!(target: "pq", "leanSig attestation record {}: {e}", file.display());
                return false;
            }
        }
    }
    true
}

/// The leanSig attestation record of `file`: `Ok(None)` only when neither the record nor its
/// started marker exists, which is the first use of the key. A record that exists but cannot be
/// read or parsed, and a missing record whose marker exists (the record was lost after the first
/// signature), are errors: the caller refuses to attest instead of starting over.
#[cfg(feature = "pq-devnet")]
fn read_leansig_attestation_record(
    file: &std::path::Path,
) -> Result<Option<(u64, B256, u32)>, String> {
    let bytes = match std::fs::read(file) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let marker = leansig_attestation_marker(file);
            return match std::fs::symlink_metadata(&marker) {
                Err(m) if m.kind() == std::io::ErrorKind::NotFound => Ok(None),
                _ => Err(format!(
                    "leanSig attestation record {} is missing, but {} shows the key already signed",
                    file.display(),
                    marker.display()
                )),
            };
        }
        Err(e) => {
            return Err(format!(
                "leanSig attestation record {} cannot be read: {e}",
                file.display()
            ))
        }
    };
    if let Ok(rec) = serde_json::from_slice::<(u64, B256, u32)>(&bytes) {
        return Ok(Some(rec));
    }
    // A record of the older `(epoch, digest)` form reads as leaf 0.
    if let Ok((e, d)) = serde_json::from_slice::<(u64, B256)>(&bytes) {
        return Ok(Some((e, d, 0)));
    }
    Err(format!(
        "leanSig attestation record {} is malformed",
        file.display()
    ))
}

/// The marker written beside the leanSig attestation record before the first signature, so a
/// record lost later is not mistaken for a first use.
#[cfg(feature = "pq-devnet")]
fn leansig_attestation_marker(file: &std::path::Path) -> std::path::PathBuf {
    file.with_extension("started")
}

/// Creates the started marker beside `file` and syncs it and its directory.
#[cfg(feature = "pq-devnet")]
fn mark_leansig_attestation_started(file: &std::path::Path) -> std::io::Result<()> {
    let marker = leansig_attestation_marker(file);
    if marker.exists() {
        return Ok(());
    }
    std::fs::File::create(&marker)?.sync_all()?;
    if let Some(dir) = marker.parent() {
        std::fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

/// Validator-side Option B PQ epoch attestation signer (loaded from `--mine.pq-key` on pq-devnet
/// validator nodes). Signs deterministic epoch transition digests matching the validator's active
/// leaf in `PQRegistry` (`0x009b`).
#[cfg(feature = "pq-devnet")]
pub struct EpochAttestationSigner {
    candidate: alloy_primitives::Address,
    keys: Vec<xone_consensus::v2::hybrid::PqKey>,
    /// The leanSig `0x0017` key and the file of its (epoch, digest) record: one attestation leaf
    /// never signs two digests ([`Self::with_leansig`]).
    leansig: Option<(
        std::sync::Mutex<Vec<xone_consensus::v2::hybrid::LeanSigKey>>,
        std::path::PathBuf,
    )>,
    /// The next key of a rotation, loaded while the node runs ([`Self::with_next_leansig_watch`]).
    next_leansig: Option<super::producer::NextLeanSigWatch>,
}

#[cfg(feature = "pq-devnet")]
impl EpochAttestationSigner {
    pub fn new(
        candidate: alloy_primitives::Address,
        keys: Vec<xone_consensus::v2::hybrid::PqKey>,
    ) -> Self {
        Self {
            candidate,
            keys,
            leansig: None,
            next_leansig: None,
        }
    }

    /// Adds the leanSig key; `record` is the file of the last (epoch, digest) it signed, written and
    /// synced before each signature.
    pub fn with_leansig(
        mut self,
        key: xone_consensus::v2::hybrid::LeanSigKey,
        record: std::path::PathBuf,
    ) -> Self {
        self.leansig = Some((std::sync::Mutex::new(vec![key]), record));
        self
    }

    /// Adds the next leanSig key of a rotation: an attestation is signed by the held key
    /// that the epoch's registry leaf names ([`Self::sign_for_leaf`]). One record serves both: the
    /// leaf rule is chain-wide, so the leaves of the two keys never go down.
    pub fn with_next_leansig(mut self, key: xone_consensus::v2::hybrid::LeanSigKey) -> Self {
        if let Some((keys, _)) = self.leansig.as_mut() {
            keys.get_mut()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(key);
        }
        self
    }

    /// The next key file does not exist yet: it is loaded when it appears, while the node runs.
    pub fn with_next_leansig_watch(mut self, w: super::producer::NextLeanSigWatch) -> Self {
        self.next_leansig = Some(w);
        self
    }

    /// The leanSig attestation of `epoch` over `digest` at `leaf`: refused for an epoch below the
    /// recorded one, or for its epoch with another digest. The same digest signs again (signing is
    /// deterministic, the bytes are the same). The record also holds the leaf: r0 moves when the row
    /// block is reorged, so a leaf below it, or the same leaf for another epoch, is refused.
    /// A record of the older `(epoch, digest)` form reads as leaf 0.
    /// Only a missing record with no started marker is a first use: a record that cannot be read
    /// or parsed, or one lost after the first signature, refuses the attestation and is left as is.
    fn sign_leansig(&self, which: usize, epoch: u64, digest: B256, leaf: u32) -> Option<Vec<u8>> {
        let (keys, file) = self.leansig.as_ref()?;
        let mut keys = keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = keys.get_mut(which)?;
        if !leansig_attestation_allowed(file, epoch, digest, leaf) {
            return None;
        }
        key.sign_attestation(leaf, &digest).ok()
    }

    pub fn candidate(&self) -> alloy_primitives::Address {
        self.candidate
    }

    /// `leansig_leaf`: the epoch-attestation leaf of a leanSig `0x0017` key (`None`: such a key
    /// signs nothing).
    pub fn sign_for_leaf(
        &self,
        leaf: &xone_consensus::v2::pq_keys_root::ActiveKeyLeaf,
        epoch: u64,
        digest: B256,
        leansig_leaf: Option<u32>,
    ) -> Option<Vec<u8>> {
        if leaf.candidate != self.candidate {
            return None;
        }
        if leaf.scheme_id == xone_consensus::v2::hybrid::LEANSIG {
            let (keys, _) = self.leansig.as_ref()?;
            if let Some(k) = self.next_leansig.as_ref().and_then(|w| w.take()) {
                tracing::info!(target: "pq", "next leanSig key loaded for the epoch attestations");
                keys.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(k);
            }
            let which = keys
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
                .position(|k| k.public_key().as_ref() == leaf.active_pk.as_slice())?;
            return self.sign_leansig(which, epoch, digest, leansig_leaf?);
        }
        let key = self.keys.iter().find(|k| {
            k.id() == leaf.scheme_id && k.public_key().as_ref() == leaf.active_pk.as_slice()
        })?;
        key.sign(digest.as_slice()).ok()
    }
}

/// Record a verified Option B epoch proof into `Core::pq_epoch_proofs` for `eth_getPqEpochProof`.
#[cfg(feature = "pq-devnet")]
fn cache_pq_epoch_proof(core: &Core, proof: &xone_net::pq_epoch_proof::EpochProof) {
    let view = xone_rpc::api::PqEpochProofView {
        epoch: proof.epoch,
        circuit_version: proof.circuit_version,
        last_block_hash: proof.last_block_hash,
        headers_root: proof.headers_root,
        pq_keys_root: proof.pq_keys_root,
        proof: proof.proof.clone(),
    };
    let mut map = core
        .pq_epoch_proofs
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    map.insert(proof.epoch, view);
    while map.len() > 64 {
        let Some(&oldest) = map.keys().next() else {
            break;
        };
        map.remove(&oldest);
    }
}

/// Masternodes, timeout keys, candidate count, certificate threshold and registry epoch index
/// of a TC's epoch.
#[cfg(feature = "pq-devnet")]
type TcCommittee = (
    Vec<alloy_primitives::Address>,
    std::collections::BTreeMap<alloy_primitives::Address, alloy_primitives::Bytes>,
    usize,
    f64,
    u64,
);

/// PQ gossip for a `pq_devnet` chain spec: active from its `pqConsensusBlock`. Other chains get none.
#[cfg(feature = "pq-devnet")]
fn pq_gossip_for(
    spec: &xone_chainspec::ChainSpec,
    retain_sidecars: bool,
    archive_dir: Option<&std::path::Path>,
    disk_budget: (u64, usize),
) -> Option<super::pq_gossip::NodePqGossip> {
    if !spec.pq_devnet() {
        return None;
    }
    let fork = match spec.pq_consensus_block {
        xone_chainspec::ForkBlock::At(n) => n,
        _ => u64::MAX,
    };
    let mut pq =
        super::pq_gossip::NodePqGossip::new_with_archive(fork, spec.xdpos.epoch, retain_sidecars);
    pq.set_v06_block(match spec.pq_v06_sidecar_block {
        xone_chainspec::ForkBlock::At(n) => n,
        _ => u64::MAX,
    });
    // Before the directory is read, so reloaded files are held to the configured budget.
    pq.set_disk_budget(disk_budget.0, disk_budget.1);
    if let Some(dir) = archive_dir {
        pq.set_archive_dir(dir.join(PQ_SIDECAR_ARCHIVE_DIR));
    }
    Some(pq)
}

/// Subdirectory of the node data directory holding persisted post-quantum consensus sidecars
/// (unbounded for archive nodes, bounded to the store's disk budget for non-archive nodes).
#[cfg(feature = "pq-devnet")]
const PQ_SIDECAR_ARCHIVE_DIR: &str = "pq-sidecars";

struct Follower {
    core: Arc<Core>,
    peers: Peers,
    pool: Arc<PoolShared>,
    progress: Arc<Progress>,
    known: HashMap<PeerId, Peer>,
    banned: HashMap<PeerId, Instant>,
    /// Peers whose fork answer was only lag ([`fork_lag`]), until when: `best()` polls them last. Unlike
    /// `banned`, a rested peer keeps its deferred wants, claims and body work.
    rested: HashMap<PeerId, Instant>,
    /// Monotonic zero of the receive log lines.
    started: Instant,
    /// transactions each peer sent that were refused for a state-independent reason.
    bad_txs: HashMap<PeerId, u32>,
    next_id: u64,
    /// EIP-8070 availability check: a partial `GetCells` needs two full-availability announcers.
    avail: super::custody::Availability<PeerId>,
    /// eth/68+ announcements per peer, bounded.
    ann: Announced,
    /// Commitments and cell proofs of type-3 txs, used to verify `Cells` replies, bounded.
    blob_sidecars: BlobSidecars,
    /// PQ consensus sidecars and epoch proofs of peers on the PQ devnet eth version.
    #[cfg(feature = "pq-devnet")]
    pq: Option<super::pq_gossip::NodePqGossip>,
    /// Historical/full sync epoch-proof collector (WP v0.6 section 5.8).
    #[cfg(feature = "pq-devnet")]
    pq_hist: Option<super::snapsync::pq_historical::HistoricalEpochSync>,
    /// Next canonical block the historical sync scan reads.
    #[cfg(feature = "pq-devnet")]
    pq_hist_next: u64,
    /// Synced blocks whose header commits to a block-body epoch proof, by block number.
    /// Bounded to the trailing epochs; entries leave once their epoch is verified.
    #[cfg(feature = "pq-devnet")]
    pq_hist_committed: std::collections::BTreeMap<u64, alloy_primitives::B256>,
    /// WP v0.6 public-inputs commitment of collected body proofs, by proved epoch.
    #[cfg(feature = "pq-devnet")]
    pq_hist_v06_hash: std::collections::BTreeMap<u64, alloy_primitives::B256>,
    /// Collected epochs whose proof verification was tried once: a failed one is not retried.
    #[cfg(feature = "pq-devnet")]
    pq_hist_tried: std::collections::BTreeSet<u64>,
    /// Head epoch of the last raw-sidecar coverage check (run once per epoch switch).
    #[cfg(feature = "pq-devnet")]
    pq_hist_cov_epoch: u64,
    /// Canonical hash and header reads made by the historical sync scan (a cost gauge).
    #[cfg(feature = "pq-devnet")]
    pq_hist_reads: u64,
    /// Hash of the last head sampled for P0 registration. A reorg can reuse its height.
    #[cfg(feature = "pq-devnet")]
    pq_p0_sampled_head: Option<B256>,
    /// Highest canonical (block number, hash) already streamed into the epoch prover accumulator.
    #[cfg(feature = "pq-devnet")]
    pq_streamed_head: Option<(u64, B256)>,
    /// Bounded cache of per-epoch PQRegistry slot-7 roots used while streaming blocks to the prover.
    #[cfg(feature = "pq-devnet")]
    pq_epoch_keys_root_cache: std::collections::BTreeMap<u64, B256>,
    /// Bounded cache of per-epoch active validator roster sizes (from epoch checkpoint headers).
    #[cfg(feature = "pq-devnet")]
    pq_epoch_roster_size_cache: std::collections::BTreeMap<u64, usize>,
    /// Option B off-critical-path epoch prover daemon (non-masternode full nodes only).
    #[cfg(feature = "pq-devnet")]
    epoch_prover: Option<Arc<super::pq_epoch_prover::EpochProverDaemon>>,
    /// Validator-side PQ epoch attestation signer (`--mine.pq-key` on validator nodes only).
    #[cfg(feature = "pq-devnet")]
    epoch_attestation_signer: Option<Arc<EpochAttestationSigner>>,
    /// Validator epoch attestations that came over `0xe5`, for `epoch_prover`.
    #[cfg(feature = "pq-devnet")]
    epoch_attestations: super::epoch_attestations::EpochAttestations,
    /// Epochs for which this validator already originated a `0xe5` attestation (bounded to 64).
    #[cfg(feature = "pq-devnet")]
    epoch_attested: std::collections::BTreeSet<u64>,
    /// Epochs for which this prover already enqueued an Option B proof job (bounded to 64).
    #[cfg(feature = "pq-devnet")]
    epoch_proved_or_queued: std::collections::BTreeSet<u64>,
    /// Recent hash-referenced `SyncInfoRef` messages whose QC/TC are being fetched, with the
    /// peer that sent each, bounded.
    #[cfg(feature = "pq-devnet")]
    pq_sync_refs: std::collections::VecDeque<(PeerId, xone_primitives::SyncInfoRef)>,
    /// Hash-verified QC/TC certificates fetched by hash, bounded.
    #[cfg(feature = "pq-devnet")]
    pq_fetched_certs:
        std::collections::BTreeMap<(xone_net::pq_sidecar::CertKind, B256), alloy_primitives::Bytes>,
    /// Insertion order of `pq_fetched_certs` keys, oldest first (FIFO eviction).
    #[cfg(feature = "pq-devnet")]
    pq_fetched_cert_order: std::collections::VecDeque<(xone_net::pq_sidecar::CertKind, B256)>,
    /// Cells delivered before the matching sidecar was stored, bounded.
    pending_cell_replies: PendingCellReplies,
    /// Open `GetPooledTransactions` and `GetCells` requests: a reply must answer one.
    tx_reqs: TxRequests,
    inflights: HashMap<PeerId, Inflight>,
    /// Full-sync bodies of the current header batch, filled by concurrent peers.
    batch: Option<BodyBatch>,
    /// Requests of snap/1 and xpre/1, to the [`SnapServer`] task.
    snap: mpsc::Sender<Request>,
    /// Votes, timeouts and SyncInfos for the producer's BFT machine (`--mine` only).
    bft: Option<BftIntake>,
    /// Closed by the disk guard: no block is imported while it is closed (ADR-007 section 7).
    gate: crate::diskguard::ImportGate,
    /// `--synctarget`: nothing above this block is imported; once it is held, no more headers are asked.
    stop_at: Option<B256>,
    /// `--halt.block` / `--halt.time`.
    halt: Arc<crate::syncstop::Halt>,
    /// remote `Transactions` are taken only once the initial sync is done (the first empty
    /// continuation from the best peer at our head), as geth `acceptTxs`; it never closes again.
    /// Before, they are dropped unread: a far-behind head would judge them on stale state and
    /// their validation would compete with the import.
    txs: TxIntake,
    /// whose ordinary transactions are taken (`--txpool.ingress`).
    ingress: crate::config::TxIngress,
    /// Votes for a block this node does not hold.
    wants: BlockWants,
    /// verified and claimed block numbers behind [`Progress::highest`].
    mark: Mark,
    /// BFT messages refused because the intake queue was full (or the peer's share of it).
    bft_dropped: u64,
    /// BFT messages dropped before the queue because they need a block far past the head ([`bft_far_ahead`]).
    bft_ahead: u64,
    /// BFT messages each peer handed the producer this second.
    bft_rate: BftRate,
    /// TC sidecars of each peer whose signatures were checked this second.
    #[cfg(feature = "pq-devnet")]
    tc_rate: BftRate,
    /// Epoch attestations of each peer whose signature was bad this second.
    #[cfg(feature = "pq-devnet")]
    att_failed: BftRate,
    /// Sibling wants of votes that came while their peer had a request open, asked by `kick`.
    deferred: Vec<Want>,
    sibling_asks: siblings::SiblingAsks,
    sibling_relays: siblings::SiblingRelays,
    /// Blocks refused only for a timestamp ahead of our clock, kept to be imported once it arrives.
    future: FutureQueue,
    /// Blocks and WP v0.6 consensus sidecars that wait for each other.
    #[cfg(feature = "pq-devnet")]
    sidecar_wait: SidecarWait,
    /// The clock the import rules read, unix seconds (a test sets its own).
    clock: fn() -> u64,
}

/// The bound of [`Follower::deferred`].
const DEFERRED_WANTS: usize = 16;

/// The bound of [`FutureQueue`]. A resource bound of this queue, not taken from the pin.
const FUTURE_PARKED: usize = 32;

/// A block that was refused only because its timestamp is ahead of our clock, with the peer that sent it.
struct Parked {
    header: Header,
    body: Body,
    peer: PeerId,
    /// Sent as `NewBlock`, not asked for: its sender may have relayed it before importing it.
    relayed: bool,
}

/// Blocks waiting for the clock, at most [`FUTURE_PARKED`], none further ahead than
/// [`FUTURE_WINDOW`] when kept. Each is handed out once, when `now >= timestamp`.
#[derive(Default)]
struct FutureQueue {
    held: Vec<Parked>,
    branches: Vec<early::EarlyBranch>,
    failed: Option<(B256, Instant)>,
    retry: Option<early::Retry>,
}

impl FutureQueue {
    /// Keeps `p` for a retry; `false` when it is not kept: a block at or below our head `head`,
    /// one more than [`FUTURE_WINDOW`] ahead of `now`, one already held, or, with the queue
    /// full, one later than all held.
    fn park(&mut self, now: u64, head: u64, p: Parked) -> bool {
        let (number, time) = (p.header.number, p.header.timestamp);
        if number <= head || time > now.saturating_add(FUTURE_WINDOW) {
            return false;
        }
        let hash = p.header.hash();
        if self.held.iter().any(|q| q.header.hash() == hash) {
            return false;
        }
        if self.held.len() >= FUTURE_PARKED {
            let Some((i, last)) = self
                .held
                .iter()
                .map(|q| q.header.timestamp)
                .enumerate()
                .max_by_key(|(_, t)| *t)
            else {
                return false;
            };
            if last <= time {
                return false;
            }
            self.held.swap_remove(i);
        }
        self.held.push(p);
        true
    }

    /// The blocks whose time has come, lowest number first, removed. A block at or below `head` is stale and
    /// dropped without being returned.
    fn take_due(&mut self, now: u64, head: u64) -> Vec<Parked> {
        let mut due = Vec::new();
        for p in std::mem::take(&mut self.held) {
            if p.header.number <= head {
                continue;
            }
            if p.header.timestamp <= now {
                due.push(p);
            } else {
                self.held.push(p);
            }
        }
        due.sort_by_key(|p| p.header.number);
        due
    }
}

/// `NewBlock`s kept until their WP v0.6 consensus sidecar arrives, all peers together and per peer.
#[cfg(feature = "pq-devnet")]
const SIDECAR_BLOCKS: (usize, usize) = (16, 2);
/// 0xe5 chunks kept for blocks not seen yet, all peers together and per peer (one whole sidecar).
#[cfg(feature = "pq-devnet")]
const SIDECAR_EARLY: (usize, usize) = (32, xone_net::pq_sidecar::MAX_SIDECAR_CHUNKS as usize);
/// Sidecars a body batch asks for at once, and the time between two such asks: under the
/// `MAX_SIDECAR_REQUESTS_SERVED_PER_PEER_PER_TICK` a peer answers, with room for a `NewBlock`.
#[cfg(feature = "pq-devnet")]
const SIDECAR_BATCH: usize = 6;
#[cfg(feature = "pq-devnet")]
const SIDECAR_BATCH_EVERY: Duration = Duration::from_secs(2);
/// How long a body batch waits for one sidecar before it is dropped: the availability timeout.
#[cfg(feature = "pq-devnet")]
const SIDECAR_BATCH_WAIT: Duration =
    Duration::from_secs(xone_net::pq_sidecar_avail::SIDECAR_AVAILABILITY_TIMEOUT_TICKS);

/// The bound of [`SidecarWait::ready`]; more than a full set of waiting blocks and one batch ask.
#[cfg(feature = "pq-devnet")]
const SIDECAR_READY: usize = 32;
/// A supplier's failures are forgotten this long after the last one.
#[cfg(feature = "pq-devnet")]
const SIDECAR_FAILED_FOR: Duration = Duration::from_secs(600);
/// How long body batches stop at one block for want of its sidecar before its epoch may import
/// against its committed epoch proof (`spec/consensus/pq-v06-sidecar-availability.md`, section 6,
/// rule 5).
#[cfg(feature = "pq-devnet")]
const SIDECAR_PROOF_AFTER: Duration = Duration::from_secs(120);

/// Blocks and consensus sidecars that wait for each other. A missing sidecar is never the sender's
/// fault (`spec/consensus/pq-v06-sidecar-availability.md`, section 2), so the block is kept.
#[cfg(feature = "pq-devnet")]
#[derive(Default)]
struct SidecarWait {
    /// Blocks that extend our head and lack their sidecar: hash, sender, block.
    blocks: std::collections::VecDeque<(B256, PeerId, Box<xone_net::eth::NewBlock>)>,
    /// Chunks that came before their block: sender, block hash, frame.
    early: std::collections::VecDeque<(PeerId, B256, alloy_primitives::Bytes)>,
    /// The last time the body batch asked for sidecars.
    asked: Option<Instant>,
    /// Complete sidecars of blocks not imported yet: sender, block number and hash, scheme.
    ready: std::collections::VecDeque<(PeerId, u64, B256, u16)>,
    /// Suppliers whose batches were dropped for want of a sidecar: how often in a row, and when last.
    failed: HashMap<PeerId, (u32, Instant)>,
    /// Branch blocks whose sidecars were asked of their supplier, which is set aside meanwhile.
    branch: std::collections::VecDeque<(PeerId, B256)>,
    /// The block body batches stop at for want of its sidecar, and since when; kept across batches
    /// (section 6, rule 5).
    unserved: Option<(B256, Instant)>,
    /// Blocks of an epoch whose committed proof verified: they import without their sidecars.
    proven: std::collections::HashSet<B256>,
    /// What the proof search fetched after the batch the stop is in.
    tail: Option<ProofTail>,
}

/// The blocks after a stopped body batch, fetched from the batch's supplier until one commits to
/// the proof of the stopped block's epoch: epochs of 900 blocks end far from the 128 headers of a
/// batch. Their bodies are kept only when the header commits to an epoch proof.
#[cfg(feature = "pq-devnet")]
struct ProofTail {
    /// The block the batch is stopped at.
    stopped: B256,
    since: Instant,
    /// The last block number looked at: 4 epochs after the stopped block's epoch.
    until: u64,
    headers: Vec<Header>,
    bodies: HashMap<B256, BlockBody>,
}

/// Where the proof search stands when no proof was verified.
#[cfg(feature = "pq-devnet")]
enum Unproved {
    /// More headers or a body were asked of the supplier; the batch is kept meanwhile.
    Asked,
    Not(String),
}

/// How long the proof search may fetch before the batch is dropped as before.
#[cfg(feature = "pq-devnet")]
const PROOF_SCAN_MAX: Duration = Duration::from_secs(120);

/// Makes room in `q` for one more entry of `peer`: its own oldest beyond `cap.1`, else the oldest
/// of all beyond `cap.0`.
#[cfg(feature = "pq-devnet")]
fn make_room<T>(
    q: &mut std::collections::VecDeque<T>,
    cap: (usize, usize),
    peer: PeerId,
    of: impl Fn(&T) -> PeerId,
) {
    if q.iter().filter(|x| of(x) == peer).count() >= cap.1 {
        if let Some(i) = q.iter().position(|x| of(x) == peer) {
            q.remove(i);
        }
    } else if q.len() >= cap.0 {
        q.pop_front();
    }
}

#[cfg(feature = "pq-devnet")]
impl SidecarWait {
    fn block(&self, hash: B256) -> Option<&xone_net::eth::NewBlock> {
        let b = self.blocks.iter().find(|b| b.0 == hash)?;
        Some(&b.2)
    }

    fn hold(&mut self, hash: B256, peer: PeerId, nb: Box<xone_net::eth::NewBlock>) {
        if self.block(hash).is_none() {
            make_room(&mut self.blocks, SIDECAR_BLOCKS, peer, |b| b.1);
            self.blocks.push_back((hash, peer, nb));
        }
    }

    fn take(&mut self, hash: B256) -> Option<(PeerId, Box<xone_net::eth::NewBlock>)> {
        let i = self.blocks.iter().position(|b| b.0 == hash)?;
        self.blocks.remove(i).map(|(_, p, nb)| (p, nb))
    }

    fn ask_branch(&mut self, peer: PeerId, hash: B256) {
        if !self.branch.contains(&(peer, hash)) {
            make_room(
                &mut self.branch,
                (SIDECAR_EARLY.0, SIDECAR_EARLY.0),
                peer,
                |e| e.0,
            );
            self.branch.push_back((peer, hash));
        }
    }

    /// A full queue drops the oldest chunk of a block not asked for a branch first: the 0xe5 pushes
    /// of a live tip the node cannot place yet must not push out the answers it waits for.
    fn keep_early(&mut self, peer: PeerId, hash: B256, frame: alloy_primitives::Bytes) {
        if self.early.iter().any(|e| e.1 == hash && e.2 == frame) {
            return;
        }
        let own = self.early.iter().filter(|e| e.0 == peer).count();
        if own >= SIDECAR_EARLY.1 || self.early.len() < SIDECAR_EARLY.0 {
            make_room(&mut self.early, SIDECAR_EARLY, peer, |e| e.0);
        } else {
            let asked = |h: &B256| self.branch.iter().any(|b| b.1 == *h);
            let i = self.early.iter().position(|e| !asked(&e.1)).unwrap_or(0);
            self.early.remove(i);
        }
        self.early.push_back((peer, hash, frame));
    }

    /// Counts a batch of `supplier` dropped for want of a sidecar and returns how long it rests:
    /// [`NOT_YET`], doubled for each failure in a row, at most [`BAN`].
    fn rest_after_failure(&mut self, supplier: PeerId) -> Duration {
        let now = Instant::now();
        self.failed
            .retain(|_, f| now.duration_since(f.1) < SIDECAR_FAILED_FOR);
        let (n, last) = self.failed.entry(supplier).or_insert((0, now));
        let rest = NOT_YET.saturating_mul(1_u32.checked_shl(*n).unwrap_or(u32::MAX));
        (*n, *last) = (n.saturating_add(1), now);
        rest.min(BAN)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    Sender,
    Early,
    Local,
    #[cfg(feature = "pq-devnet")]
    Unknown,
}

/// What a node can say about a certificate from a peer.
#[cfg(feature = "pq-devnet")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Judged {
    Valid,
    /// Malformed or wrongly signed: the sender is at fault.
    Invalid,
    /// The keys or the masternodes of its epoch are not known here yet: it is dropped, and the
    /// sender is not at fault.
    Unknown,
}

/// Whether the encoded sidecar `raw` is the one `header` commits to. The encoding decides the
/// stage: one that carries the ECDSA counterparts is checked with the hybrid commitments.
#[cfg(feature = "pq-devnet")]
fn sidecar_matches(header: &Header, extra: &xone_primitives::ExtraFieldsV3, raw: &[u8]) -> bool {
    use xone_net::pq_sidecar::{ConsensusSidecarPayload, SidecarStage};
    ConsensusSidecarPayload::decode(raw).is_ok_and(|p| {
        let stage = match p.ecdsa {
            Some(_) => SidecarStage::P1Hybrid,
            None => SidecarStage::P2PqOnly,
        };
        p.verify_against_header_for_stage(header, extra, stage)
            .is_ok()
    })
}

/// the transactions of a peer's `Transactions` message that `ingress` takes. A limited
/// ingress keeps only the sign transactions (to 0x89 or 0x90) of an untrusted peer, read from the
/// RLP before any sender recovery, so the validators' liveness never depends on the policy.
///
/// At most [`MAX_TXS_PER_MESSAGE`] are taken from one message: their decode and sender
/// recovery run serially on the follower task, and a 10 MiB message holds up to 163,840 of them.
fn ingress_filter(
    ingress: crate::config::TxIngress,
    trusted: bool,
    xdc: bool,
    mut raws: Vec<Raw>,
) -> Vec<Raw> {
    raws.truncate(MAX_TXS_PER_MESSAGE);
    if ingress.takes(trusted) {
        return raws;
    }
    raws.into_iter()
        .filter(|r| xdc && xone_builder::txpool::special::raw_is_special(&from_wire(r)))
        .collect()
}

/// The transactions taken from one peer `Transactions` message. An honest sender packs about 100 KiB
/// per message (canonical `txsyncPackSize`, xOne `MAX_TX_PACKET_SIZE`), which is well under this many;
/// the rest of a larger message is dropped unread.
const MAX_TXS_PER_MESSAGE: usize = xone_builder::txpool::propagate::Q6_TXS;

/// whether remote transactions are taken, see [`Follower::txs`].
#[derive(Debug, Default)]
struct TxIntake {
    open: bool,
    /// Transaction messages dropped while the initial sync ran.
    dropped: u64,
}

impl TxIntake {
    /// A `Transactions` message arrived: `true` when it is to be handled.
    fn admit(&mut self) -> bool {
        if !self.open {
            self.dropped += 1;
        }
        self.open
    }
    /// The initial sync is done; `true` the first time.
    fn open(&mut self) -> bool {
        !std::mem::replace(&mut self.open, true)
    }
}

/// the bound of [`BlockWants`] between two follower drains.
const MAX_BLOCK_WANTS: usize = 256;

/// A vote named a block this node does not hold. The producer queues the sending peer
/// and hash so the follower can request that block from that peer.
#[derive(Clone, Default)]
pub struct BlockWants {
    inner: Arc<Mutex<Vec<Want>>>,
}

/// One queued fetch: the peer that sent the vote, and the block it voted for.
#[derive(Clone, Copy, Debug)]
pub struct Want {
    pub peer: PeerId,
    pub hash: B256,
    pub number: u64,
}

impl BlockWants {
    /// Records a fetch when `have` is `None` (the hash is not in local history).
    pub fn want_if_missing(
        &self,
        have: Option<u64>,
        peer: PeerId,
        hash: B256,
        number: u64,
    ) -> bool {
        if have.is_some() {
            return false;
        }
        self.push(peer, hash, number);
        true
    }

    /// a `(peer, hash)` already queued is not queued again, and a full queue drops the want
    /// (the next vote or SyncInfo for that block asks again).
    pub fn push(&self, peer: PeerId, hash: B256, number: u64) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.len() < MAX_BLOCK_WANTS && !g.iter().any(|w| w.peer == peer && w.hash == hash) {
            g.push(Want { peer, hash, number });
        }
    }

    pub fn take(&self) -> Vec<Want> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut *g)
    }
}

/// Where the follower hands the BFT messages of its peers: the producer verifies them, then relays them.
/// Bounded: a producer stalled in a seal wait or a retrying signer no longer lets it grow.
/// This is the short hand-off channel behind [`BftIntake`]; the producer and the relay read it as before.
pub type Bft = std::sync::mpsc::SyncSender<(PeerId, BftMessage)>;

/// the bound of the [`BftIntake`] queue. 4096 messages is about 16 rounds of votes and timeouts of
/// 108 masternodes and 100 peers' SyncInfos; per peer the net layer already keeps at most 256.
pub const BFT_QUEUE: usize = 4096;

/// the bound of the hand-off [`Bft`] channel that [`BftIntake`] feeds in round-robin order. It holds a
/// couple of producer ticks (`INBOUND_PER_TICK` is 256), so the producer is never starved, while the
/// queue behind it, where the fairness applies, is the part that grows under a flood.
pub const BFT_HANDOFF: usize = 512;

/// BFT messages one peer may hold in the [`BftIntake`] queue at once: a quarter of it. A peer past it
/// is refused until the producer has taken some of its messages. An honest relay of a 108-node committee
/// sends about 216 votes and timeouts a round, so it stays far below this.
pub const BFT_PER_PEER_QUEUED: usize = BFT_QUEUE / 4;

/// the bound of the side lane of [`BftIntake`] that holds messages needing a block past the head: an eighth of
/// [`BFT_QUEUE`]. The node cannot judge such a message until it imports that block, so the lane is small and lossy.
const BFT_AHEAD_QUEUE: usize = BFT_QUEUE / 8;

/// messages one peer may hold in the side lane at once: a quarter of [`BFT_AHEAD_QUEUE`].
const BFT_AHEAD_PER_PEER: usize = BFT_AHEAD_QUEUE / 4;

/// BFT messages one peer may hand the producer per second. A committee of 108 sends about 108 votes and
/// 108 timeouts a round, so an honest relay stays far below this. It bounds the work one peer can cause;
/// [`BftIntake`] bounds the share of the queue it can hold, so a few peers together cannot crowd out the
/// rest either. Messages past it are dropped; the sender relays again or a SyncInfo carries
/// the certificate.
const BFT_PER_PEER_SEC: u32 = 1024;

/// TC sidecars of one peer whose signatures are checked per second. An honest peer sends one per
/// round that timed out, and a copy of a verified one is not checked again.
#[cfg(feature = "pq-devnet")]
const TC_CHECKS_PER_PEER_SEC: u32 = 8;

/// Epoch attestations with a bad signature that one peer may send per second before its others wait
/// for the next second. It is not punished: an honest peer relays such a chunk without checking it.
#[cfg(feature = "pq-devnet")]
const ATT_FAILED_PER_PEER_SEC: u32 = 64;

/// A one-second window count per peer, such as of the BFT messages handed to the producer.
#[derive(Default)]
struct BftRate {
    peers: HashMap<PeerId, (Instant, u32)>,
    /// A clock that tests hold still, so a slow run stays in one window.
    #[cfg(test)]
    held: Option<Instant>,
}

impl BftRate {
    fn allow(&mut self, peer: PeerId, now: Instant) -> bool {
        self.allow_up_to(BFT_PER_PEER_SEC, peer, now)
    }

    fn allow_up_to(&mut self, max: u32, peer: PeerId, now: Instant) -> bool {
        // peers that left keep no entry for long
        let now = self.clock(now);
        if self.peers.len() > 4096 {
            self.peers
                .retain(|_, (t, _)| now.duration_since(*t) < Duration::from_secs(1));
        }
        let (start, n) = self.peers.entry(peer).or_insert((now, 0));
        if now.duration_since(*start) >= Duration::from_secs(1) {
            (*start, *n) = (now, 0);
        }
        *n += 1;
        *n <= max
    }

    /// Whether `peer` used up `max` in this window. Does not count.
    #[cfg(feature = "pq-devnet")]
    fn is_used_up(&self, max: u32, peer: &PeerId, now: Instant) -> bool {
        let now = self.clock(now);
        self.peers
            .get(peer)
            .is_some_and(|(t, n)| *n >= max && now.duration_since(*t) < Duration::from_secs(1))
    }

    /// `now`, or the clock a test holds.
    fn clock(&self, now: Instant) -> Instant {
        #[cfg(test)]
        if let Some(held) = self.held {
            return held;
        }
        now
    }
}

#[cfg(feature = "pq-devnet")]
const MAX_SYNC_REFS: usize = 64;

#[cfg(feature = "pq-devnet")]
const MAX_SYNC_REFS_PER_PEER: usize = 4;

#[cfg(feature = "pq-devnet")]
fn keep_sync_ref(
    refs: &mut VecDeque<(PeerId, xone_primitives::SyncInfoRef)>,
    peer: PeerId,
    info: xone_primitives::SyncInfoRef,
) {
    if refs.contains(&(peer, info)) {
        return;
    }
    refs.push_back((peer, info));
    let held = |p: &PeerId| refs.iter().filter(|(q, _)| q == p).count();
    let over = if held(&peer) > MAX_SYNC_REFS_PER_PEER {
        refs.iter().position(|(p, _)| *p == peer)
    } else if refs.len() > MAX_SYNC_REFS {
        (0..refs.len()).min_by_key(|i| std::cmp::Reverse(refs.get(*i).map(|(p, _)| held(p))))
    } else {
        None
    };
    if let Some(i) = over {
        refs.remove(i);
    }
}

/// What [`FairQueue::push`] did with a message.
#[derive(Debug, PartialEq, Eq)]
enum Pushed {
    /// queued, nothing else lost
    Queued,
    /// queued; the oldest message of the peer that held the most was dropped to make room
    Evicted,
    /// refused: the peer is at its own share, or the queue is full and the peer holds the most
    Refused,
}

/// The queue of BFT messages between the peers and the producer: one FIFO per peer, read round-robin.
/// - a peer holds at most `per_peer` messages, so a few peers cannot take the whole queue;
/// - when the queue is full, a message from a peer that holds less than the heaviest peer drops the
///   heaviest peer's oldest message (longest-queue drop), so a flooder loses its own messages first and an
///   honest relay with a few queued still gets in; a message from the heaviest peer itself is refused;
/// - the producer takes one message per peer in turn, so an honest vote waits behind at most one message of
///   every other peer, not behind everything a flooder queued before it.
///
/// A message that needs a block past the head goes to a second, smaller [`FairQueue`] (see [`Lanes`]).
struct FairQueue {
    cap: usize,
    per_peer: usize,
    len: usize,
    /// the queued messages of each peer, oldest first; only non-empty queues are kept
    queues: HashMap<PeerId, VecDeque<BftMessage>>,
    /// the peers in `queues`, in the order their next message is taken
    ring: VecDeque<PeerId>,
}

impl FairQueue {
    fn new(cap: usize, per_peer: usize) -> Self {
        Self {
            cap,
            per_peer,
            len: 0,
            queues: HashMap::new(),
            ring: VecDeque::new(),
        }
    }

    fn push(&mut self, peer: PeerId, m: BftMessage) -> Pushed {
        let own = self.queues.get(&peer).map_or(0, VecDeque::len);
        if own >= self.per_peer {
            return Pushed::Refused;
        }
        let mut out = Pushed::Queued;
        if self.len >= self.cap {
            // the heaviest peer; on a tie the incoming peer is the one refused
            let heaviest = self
                .queues
                .iter()
                .max_by_key(|(_, q)| q.len())
                .map(|(p, q)| (*p, q.len()));
            match heaviest {
                Some((victim, n)) if victim != peer && n > own => {
                    self.evict_oldest(victim);
                    out = Pushed::Evicted;
                }
                _ => return Pushed::Refused,
            }
        }
        match self.queues.get_mut(&peer) {
            Some(q) => q.push_back(m),
            None => {
                self.queues.insert(peer, VecDeque::from([m]));
                self.ring.push_back(peer);
            }
        }
        self.len += 1;
        out
    }

    fn evict_oldest(&mut self, peer: PeerId) {
        if let Some(q) = self.queues.get_mut(&peer) {
            q.pop_front();
            self.len -= 1;
            if q.is_empty() {
                self.queues.remove(&peer);
                self.ring.retain(|p| *p != peer);
            }
        }
    }

    /// the oldest message of the peer whose turn it is
    fn pop(&mut self) -> Option<(PeerId, BftMessage)> {
        let peer = self.ring.pop_front()?;
        let q = self.queues.get_mut(&peer)?;
        let m = q.pop_front()?;
        self.len -= 1;
        if q.is_empty() {
            self.queues.remove(&peer);
        } else {
            self.ring.push_back(peer);
        }
        Some((peer, m))
    }

    #[cfg(test)]
    fn queued(&self, peer: &PeerId) -> usize {
        self.queues.get(peer).map_or(0, VecDeque::len)
    }
}

/// The two lanes of the [`BftIntake`] queue. A message whose block is at or below the head ([`bft_past_head`]
/// false) goes to `now`; one that needs a block past the head goes to the small `ahead` lane. The producer takes
/// from `ahead` only when `now` is empty, so a message that needs a block past the head never delays one that
/// does not. The lane is the block number's, not a full judgement: a message at or below the head that the node
/// still cannot judge (a `gap_number` that is not a gap block, a QC hash it does not hold) goes to `now`, where
/// the per-peer share of [`FairQueue`] bounds it. The lane is chosen once, at [`BftIntake::offer`]: a message in
/// `ahead` whose block is imported later still waits for `now` to empty.
struct Lanes {
    now: FairQueue,
    ahead: FairQueue,
}

impl Lanes {
    fn new(cap: usize, per_peer: usize) -> Self {
        Self {
            now: FairQueue::new(cap, per_peer),
            ahead: FairQueue::new(BFT_AHEAD_QUEUE.min(cap), BFT_AHEAD_PER_PEER.min(per_peer)),
        }
    }

    fn push(&mut self, peer: PeerId, m: BftMessage, ahead: bool) -> Pushed {
        if ahead {
            self.ahead.push(peer, m)
        } else {
            self.now.push(peer, m)
        }
    }

    fn pop(&mut self) -> Option<(PeerId, BftMessage)> {
        self.now.pop().or_else(|| self.ahead.pop())
    }
}

struct IntakeShared {
    queue: Mutex<Lanes>,
    ready: Condvar,
    closed: AtomicBool,
}

/// The follower's side of the BFT queue to the producer. [`BftIntake::offer`] queues a peer's message in
/// a per-peer fair queue; a thread moves them, one peer at a time, into the short [`Bft`] hand-off channel that
/// the producer or the relay reads. Dropping it stops the thread.
pub struct BftIntake {
    shared: Arc<IntakeShared>,
}

impl BftIntake {
    /// a queue with no thread behind it; see [`BftIntake::spawn`]
    fn unpumped(cap: usize, per_peer: usize) -> Self {
        Self {
            shared: Arc::new(IntakeShared {
                queue: Mutex::new(Lanes::new(cap, per_peer)),
                ready: Condvar::new(),
                closed: AtomicBool::new(false),
            }),
        }
    }

    /// the intake of a node: [`BFT_QUEUE`] messages, [`BFT_PER_PEER_QUEUED`] per peer, drained into `tx`
    pub fn spawn(tx: Bft) -> Self {
        let this = Self::unpumped(BFT_QUEUE, BFT_PER_PEER_QUEUED);
        this.pump(tx);
        this
    }

    fn pump(&self, tx: Bft) {
        let shared = self.shared.clone();
        let run = move || 'run: loop {
            let mut next = {
                let mut q = shared.queue.lock().unwrap_or_else(|e| e.into_inner());
                loop {
                    if let Some(x) = q.pop() {
                        break x;
                    }
                    if shared.closed.load(Ordering::Relaxed) {
                        break 'run;
                    }
                    q = shared
                        .ready
                        .wait_timeout(q, Duration::from_secs(1))
                        .unwrap_or_else(|e| e.into_inner())
                        .0;
                }
            };
            loop {
                match tx.try_send(next) {
                    Ok(()) => break,
                    // the producer is behind: wait for room, unless the node is going down
                    Err(std::sync::mpsc::TrySendError::Full(back)) => {
                        if shared.closed.load(Ordering::Relaxed) {
                            break 'run;
                        }
                        next = back;
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(std::sync::mpsc::TrySendError::Disconnected(_)) => break 'run,
                }
            }
        };
        if let Err(e) = std::thread::Builder::new()
            .name("bft-intake".into())
            .spawn(run)
        {
            eprintln!("chain: BFT intake thread did not start: {e}");
        }
    }

    /// queue one message of `peer`, in the `ahead` lane when it needs a block past the head. False when it was
    /// refused (the peer's share or the lane is full and the peer holds the most); true when it was queued,
    /// possibly in place of a flooder's oldest.
    pub fn offer(&self, peer: PeerId, m: BftMessage, ahead: bool) -> bool {
        let out = self
            .shared
            .queue
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(peer, m, ahead);
        if out != Pushed::Refused {
            self.shared.ready.notify_one();
        }
        out != Pushed::Refused
    }
}

impl Drop for BftIntake {
    fn drop(&mut self) {
        self.shared.closed.store(true, Ordering::Relaxed);
        self.shared.ready.notify_all();
    }
}

/// How many epochs past the local head the block a BFT message needs may lie for the message to be queued.
/// Within this window a message can be judged once the node imports up to it; past it, the relay could only
/// forget it again. Senders are not scored: an honest peer that is ahead of a syncing node sends such messages.
/// Only blocks are counted, not rounds: a round advances with no new block while timeouts end a stalled round,
/// so a round window would refuse honest timeouts. A message with a far round whose gap block the node holds is
/// judged by the machine like any other.
const BFT_AHEAD_EPOCHS: u64 = 2;

/// The block the node must hold to judge `m`: the gap block of a vote or a timeout (its masternode set), the
/// QC block of a SyncInfo. The TC of a SyncInfo is left to the machine on purpose: a near-head QC with a far TC
/// gap is queued and judged, and the machine drops a TC gap that does not match and judges the message on its QC.
fn bft_needs(m: &BftMessage) -> u64 {
    match m {
        BftMessage::Vote(v) => v.gap_number,
        BftMessage::Timeout(t) => t.gap_number,
        BftMessage::SyncInfo(s) => s.highest_quorum_cert.proposed_block_info.number,
    }
}

/// True when `m` needs a block more than [`BFT_AHEAD_EPOCHS`] epochs of `epoch` blocks past `head`: such a
/// message is dropped before the intake queue, so it takes no queue slot and no consensus step.
fn bft_far_ahead(m: &BftMessage, head: u64, epoch: u64) -> bool {
    bft_needs(m) > head.saturating_add(epoch.max(1).saturating_mul(BFT_AHEAD_EPOCHS))
}

/// True when `m` needs a block past `head` ([`bft_needs`]): the relay cannot judge it until that block is
/// imported, so it waits in the `ahead` lane of the intake, behind every message whose block is at or below
/// the head.
fn bft_past_head(m: &BftMessage, head: u64) -> bool {
    bft_needs(m) > head
}

/// hand one BFT message to the intake queue, in the `ahead` lane when it needs a block past `head`
/// ([`bft_past_head`]). A refused message is dropped, as xOneGo's per-peer BFT queues do (`eth/xdpos2_bft.go`
/// `enqueueMessage`: "queue full ..., dropped"); the sender relays it again or a SyncInfo carries its
/// certificate. Returns false when it was dropped.
fn forward_bft(q: &BftIntake, peer: PeerId, m: BftMessage, head: u64, dropped: &mut u64) -> bool {
    let ahead = bft_past_head(&m, head);
    if q.offer(peer, m, ahead) {
        return true;
    }
    *dropped += 1;
    if dropped.is_power_of_two() {
        eprintln!(
            "chain: BFT queue to the producer refused a message ({BFT_QUEUE} queued at most, {BFT_PER_PEER_QUEUED} per peer); {dropped} message(s) dropped so far"
        );
    }
    false
}

/// One block's receipts as eth/69+ carries them: each item is the network list
/// `[txType, status or post-state, cumulativeGasUsed, logs]` (no bloom). A typed
/// consensus receipt is therefore not wrapped as an RLP string. Hive GetLargeReceipts
/// (and geth-XDC on the XDC wire) hash this form, not [`Receipt::encode_consensus`].
#[cfg(test)]
pub(crate) fn receipts_wire(receipts: &[alloy_primitives::Bytes]) -> Raw {
    let items: Vec<Raw> = receipts.iter().map(receipt_item).collect();
    Raw(alloy_rlp::encode(&items).into())
}

/// One receipt as its network item.
fn receipt_item(r: &alloy_primitives::Bytes) -> Raw {
    Raw(xone_consensus::verify::Receipt::decode(r)
        .map(|rec| rec.encode_network().into())
        .unwrap_or_else(|_| to_wire(r).0))
}

pub(crate) fn to_body(b: BlockBody) -> (Body, usize) {
    let n = b.transactions.len();
    (
        Body {
            transactions: b.transactions.iter().map(from_wire).collect(),
            uncles: b.uncles,
            withdrawals: b.withdrawals.map(|w| w.into_iter().map(|r| r.0).collect()),
            epoch_proof: b.epoch_proof.map(|r| r.0),
        },
        n,
    )
}

/// permanently invalid transactions (bad signature, undecodable, under intrinsic gas, ...)
/// a peer may send before it is set aside for [`BAN`]. A refusal that depends on the state
/// (balance, nonce, price, a full pool) is never counted.
const BAD_TXS_LIMIT: u32 = 32;

impl Follower {
    /// Charges peers for permanent refusals of frame transactions that waited out a block import
    /// (`PoolShared::take_deferred_frame_charges`).
    fn charge_deferred_frame_refusals(&mut self) {
        for (peer, bad) in self.pool.take_deferred_frame_charges() {
            self.charge_bad_txs(peer, bad);
        }
    }

    fn charge_bad_txs(&mut self, p: PeerId, bad: usize) {
        if bad == 0 {
            return;
        }
        if self.bad_txs.len() > 4096 {
            self.bad_txs.clear();
        }
        let n = self.bad_txs.entry(p).or_default();
        *n = n.saturating_add(u32::try_from(bad).unwrap_or(u32::MAX));
        if *n >= BAD_TXS_LIMIT {
            self.bad_txs.remove(&p);
            self.set_aside(p, "sent invalid transactions", BAN);
        }
    }

    /// a number proven by a header we hold or a linked batch.
    fn mark_verified(&mut self, n: u64) {
        self.mark.verified(n);
        self.publish_mark();
    }

    fn far_behind(&self, linked: u64) -> bool {
        let (head, at) = {
            let h = self.core.hist.read();
            let t = &h.tip().header;
            (t.number, t.timestamp)
        };
        let window = self
            .core
            .spec
            .xdpos
            .period
            .max(1)
            .saturating_mul(SYNCING_BEHIND_PERIODS);
        linked > head && at.saturating_add(window) < (self.clock)()
    }

    /// the top of a linked header run `peer` served: proven while the peer stays, dropped with it.
    fn mark_linked(&mut self, peer: PeerId, n: u64) {
        if self.far_behind(n) {
            self.pool.set_syncing(true);
        }
        self.mark.linked(peer, n);
        self.publish_mark();
    }

    /// a number a peer only announced.
    fn mark_claim(&mut self, peer: PeerId, n: u64) {
        let head = self.core.head().0;
        self.mark.claim(peer, n, head);
        self.publish_mark();
    }

    fn drop_claim(&mut self, peer: &PeerId) {
        self.mark.drop_claim(peer);
        self.publish_mark();
    }

    /// The top of a live body batch counts as proven until the batch ends, whoever serves it (its header
    /// peer may leave while others serve the bodies).
    fn publish_mark(&self) {
        let batch = self
            .batch
            .as_ref()
            .and_then(|b| b.headers.last())
            .map_or(0, |h| h.number);
        self.progress
            .highest
            .store(self.mark.value().max(batch), Ordering::Relaxed);
        self.progress
            .proven
            .store(self.mark.proven().max(batch), Ordering::Relaxed);
    }

    /// An import error is the peer's fault unless the block is only early: a timestamp ahead of our clock
    /// passes later, and geth queues such a block instead of punishing its sender (see [`Self::park_early`]).
    /// So does a missing WP v0.6 consensus sidecar. An error of this node only rests the peer.
    fn blame(&mut self, p: PeerId, why: &str, fault: Fault) {
        match fault {
            Fault::Sender => self.ban(p, why),
            Fault::Local => {
                eprintln!(
                    "chain: block not imported, not the fault of {}: {why}",
                    short(&p)
                );
                self.rest(p);
            }
            _ => eprintln!(
                "chain: block from {} is only early, not imported yet: {why}",
                short(&p)
            ),
        }
    }

    /// [`Self::blame`] for a block a peer sent as `NewBlock`. An XDPoSChain peer relays a block
    /// after its header check and before its import, so a block whose header and body are correct
    /// and whose execution failed is not the fault of that sender. The invalid-block record keeps
    /// only execution failures, and refuses the same block, or a descendant, from any peer without
    /// running it again. A bad header, seal or body commitment is not recorded and is still blamed.
    fn blame_relayed(&mut self, p: PeerId, hash: B256, why: &str, fault: Fault) {
        if fault == Fault::Sender && self.failed_execution(hash) {
            eprintln!(
                "chain: block {hash} from {} failed execution, not the fault of its sender: {why}",
                short(&p)
            );
            return;
        }
        self.blame(p, why, fault);
    }

    fn failed_execution(&self, hash: B256) -> bool {
        self.core
            .chain
            .bad_blocks()
            .iter()
            .any(|(h, _, _)| *h == hash)
    }

    /// Keeps blocks that were refused only for a timestamp ahead of our clock; [`Self::import_parked`] imports
    /// each once the clock reaches it. Nobody is blamed for them.
    /// `relayed`: the blocks came as `NewBlock`, not in an answer to a request of ours.
    fn park_early(&mut self, blocks: Vec<(Header, Body, PeerId)>, relayed: bool) {
        let at = (self.clock)();
        for (header, body, peer) in blocks {
            let (number, time) = (header.number, header.timestamp);
            let sibling = self.core.hist.read().is_head_sibling(&header);
            let head = self.core.head().0.saturating_sub(u64::from(sibling));
            if self.future.park(
                at,
                head,
                Parked {
                    header,
                    body,
                    peer,
                    relayed,
                },
            ) {
                eprintln!(
                    "chain: block {number} from {} parked until its time {time}",
                    short(&peer)
                );
            }
        }
    }

    /// Imports the parked blocks whose time has come, once each. One that no longer extends our head is left
    /// to the normal sync; one that fails now is judged like any other.
    async fn import_parked(&mut self) {
        let at = (self.clock)();
        let head = self.core.head().0;
        for p in self.future.take_due(at, head.saturating_sub(1)) {
            let (head, tip) = self.core.head();
            if self.core.hist.read().is_head_sibling(&p.header) {
                self.import_due_sibling(p).await;
                continue;
            }
            if p.header.number != head + 1
                || p.header.parent_hash != tip
                || !self.may_import(&p.header)
            {
                continue;
            }
            let hash = p.header.hash();
            if let Err(e) = self.import(vec![(p.header, p.body)]).await {
                if p.relayed {
                    self.blame_relayed(p.peer, hash, &e.0, e.1);
                } else {
                    self.blame(p.peer, &e.0, e.1);
                }
            }
        }
        self.adopt_due_branches().await;
    }

    #[cfg(feature = "pq-devnet")]
    fn rest_unknown(&mut self, p: PeerId, why: &str) {
        let rest = self.sidecar_wait.rest_after_failure(p);
        self.set_aside(p, why, rest);
    }

    fn ban(&mut self, p: PeerId, why: &str) {
        self.set_aside(p, why, BAN);
    }

    fn set_aside(&mut self, p: PeerId, why: &str, d: Duration) {
        eprintln!(
            "chain: setting peer {} aside for {} s: {why}",
            short(&p),
            d.as_secs()
        );
        // a shorter set-aside never cuts a longer one short
        let until = Instant::now() + d;
        let t = self.banned.entry(p).or_insert(until);
        *t = (*t).max(until);
        self.drop_claim(&p);
        self.ann.release(&p);
        if self.inflights.remove(&p).is_some() {
            if let Some(b) = self.batch.as_mut() {
                b.release(&p);
            }
        }
    }

    /// `p` is set aside now: nothing is asked of it, and its transactions, announcements and
    /// `NewBlock` are not read until the set-aside ends.
    fn is_aside(&self, p: &PeerId) -> bool {
        self.banned.get(p).is_some_and(|t| *t > Instant::now())
    }

    /// Polls `p` after the others (`best()`); it keeps its claims, wants and body work.
    fn rest(&mut self, p: PeerId) {
        let now = Instant::now();
        self.rested.retain(|_, u| *u > now);
        self.rested.insert(p, now + NOT_YET);
    }

    /// Immediate subprotocol disconnect (Hive blob-violation tests wait only 100 ms).
    fn drop_protocol(&mut self, p: PeerId, why: &str) {
        eprintln!("chain: disconnecting peer {}: {why}", short(&p));
        self.forget_announced(&p);
        self.known.remove(&p);
        self.drop_claim(&p);
        // hashes announced only by this peer are left; GetCells is retried from others
        if self.inflights.remove(&p).is_some() {
            if let Some(b) = self.batch.as_mut() {
                b.release(&p);
            }
        }
        if !self
            .peers
            .disconnect(&p, DisconnectReason::SubprotocolError)
        {
            eprintln!(
                "chain: disconnect of {} was not queued (peer already gone)",
                short(&p)
            );
        }
    }

    /// Drop the announcements and the open transaction requests of a peer that went.
    fn forget_announced(&mut self, peer: &PeerId) {
        self.ann.forget(peer);
        self.avail.forget_peer(peer);
        self.tx_reqs.forget(peer);
        self.pending_cell_replies.forget(peer);
    }

    /// EIP-8077: the `(account nonce, pending nonce)` of the announced sources of one request whose
    /// nonce may be judged (types 0x00-0x04). The announced metadata is untrusted and its sources are
    /// chosen by the peer: a request has at most 256 of them, read under one
    /// head state; empty unless the announcement carried sources and nonces.
    fn announce_nonce_window(&self, take: &[(B256, Meta)]) -> HashMap<Address, (u64, u64)> {
        let mut who: Vec<Address> = take
            .iter()
            .filter(|(_, m)| xone_builder::txpool::announce::compares_account_nonce(m.typ))
            .filter_map(|(_, m)| m.origin.map(|(s, _)| s))
            .collect();
        if who.is_empty() {
            return HashMap::new();
        }
        who.sort_unstable();
        who.dedup();
        self.pool.nonce_window(&who)
    }

    /// EIP-8077 fetch scheduling for an announced hash: skip it when its nonce is below the account
    /// nonce of its source or far above the pending nonce
    /// ([`xone_builder::txpool::announce::skip`]; never for a frame transaction). A hash without
    /// a source, nonce or read nonce window is fetched.
    fn announce_wanted(window: &HashMap<Address, (u64, u64)>, m: &Meta) -> bool {
        let Some((source, nonce)) = m.origin else {
            return true;
        };
        let Some(&(account, pending)) = window.get(&source) else {
            return true;
        };
        xone_builder::txpool::announce::skip(m.typ, nonce, account, pending).is_none()
    }

    /// eth/72: count `peer` as a full-availability announcer of the type-3 hashes it announced
    /// with every column, and ask the cells of delivered transactions that were waiting for it.
    fn note_availability(&mut self, peer: PeerId, ann: &xone_net::eth::NewPooledHashes) {
        let Some(mask) = ann.mask else { return };
        if self.known.get(&peer).map_or(0, |p| p.version) < 72 {
            return;
        }
        let blob: Vec<B256> = ann
            .hashes
            .iter()
            .enumerate()
            .filter(|(i, _)| ann.types.get(*i) == Some(&0x03))
            .map(|(_, h)| *h)
            .collect();
        if blob.is_empty() {
            return;
        }
        let ready = self
            .avail
            .announced(peer, &blob, &mask, Instant::now().into_std());
        self.send_cell_fetches(ready);
    }

    /// Send `GetCells` for each `(peer, mask)` group.
    fn send_cell_fetches(&mut self, fetches: Vec<super::custody::Delta<PeerId>>) {
        for d in fetches {
            if self.known.get(&d.peer).map_or(0, |p| p.version) < 72 {
                continue;
            }
            let (_, id) = self.rid(&d.peer);
            self.tx_reqs
                .sent_cells(d.peer, id, d.hashes.clone(), d.mask, Instant::now());
            let _ = self.peers.send(
                &d.peer,
                Message::GetCells {
                    id,
                    hashes: d.hashes,
                    mask: d.mask,
                },
            );
        }
    }

    fn announced_mismatch(announced: Option<&(u8, u64)>, typ: u8, sizes: &[u64]) -> bool {
        let Some(&(want_typ, want_size)) = announced else {
            return false;
        };
        if typ != want_typ {
            return true;
        }
        // geth allows 8 bytes of RLP vs consensus size wiggle. Drop only when
        // none of the size candidates (wire, consensus, geth Size()) is inside.
        sizes.iter().all(|n| n.abs_diff(want_size) > 8)
    }

    /// geth `Transaction.Size()` for a typed delivery: type byte + canonical
    /// payload, plus `rlp.ListSize` of the sidecar tail when one is present.
    fn geth_tx_size(cons: &[u8]) -> u64 {
        let Some((&ty, rest)) = cons.split_first() else {
            return 0;
        };
        if ty >= 0xc0 {
            return cons.len() as u64;
        }
        if !xone_executor::tx::is_blob_type(ty) {
            return cons.len() as u64;
        }
        let mut buf = rest;
        let Ok(outer) = alloy_rlp::Header::decode(&mut buf) else {
            return cons.len() as u64;
        };
        if !outer.list {
            return cons.len() as u64;
        }
        let mut peek = buf;
        let Ok(first) = alloy_rlp::Header::decode(&mut peek) else {
            return cons.len() as u64;
        };
        if !first.list {
            return cons.len() as u64;
        }
        let first_len = (buf.len() - peek.len()) + first.payload_length;
        let Some(tail) = buf.get(first_len..) else {
            return cons.len() as u64;
        };
        let mut hdr = Vec::new();
        alloy_rlp::Header {
            list: true,
            payload_length: tail.len(),
        }
        .encode(&mut hdr);
        // 1 (type) + canonical payload item + ListSize(sidecar)
        (1 + first_len + hdr.len() + tail.len()) as u64
    }

    fn tx_hash_candidates(cons: &[u8], wire: &[u8]) -> Vec<B256> {
        let mut out = Vec::with_capacity(3);
        if let Ok(c) = xone_executor::tx::consensus_encoding(cons) {
            out.push(xone_executor::tx::tx_hash(&c));
        }
        out.push(keccak256(cons));
        if wire != cons {
            out.push(keccak256(wire));
        }
        out
    }

    fn announced_meta(
        &self,
        peer: PeerId,
        cons: &[u8],
        wire: &[u8],
        id: Option<u64>,
        index: usize,
    ) -> Option<(u8, u64)> {
        Self::tx_hash_candidates(cons, wire)
            .iter()
            .find_map(|h| self.ann.meta_of(&peer, h))
            .or_else(|| {
                self.ann
                    .meta_of(&peer, self.ann.asked_at(&peer, id, index)?)
            })
            .map(|m| (m.typ, m.size))
    }

    /// The EIP-8077 `(source, nonce)` `peer` announced for the delivered `cons`, if it announced
    /// one on the devnet version. Looked up by hash only: the index fallback of
    /// [`Self::announced_meta`] could pair a delivery with another transaction's source.
    fn announced_origin(&self, peer: PeerId, cons: &[u8], wire: &[u8]) -> Option<(Address, u64)> {
        Self::tx_hash_candidates(cons, wire)
            .iter()
            .find_map(|h| self.ann.meta_of(&peer, h)?.origin)
    }

    fn remember_blob_sidecar(&mut self, peer: PeerId, cons: &[u8], wire: &[u8]) {
        xone_evm::kzg::warmup();
        let Some((_, commitments, proofs)) = xone_executor::tx::blob_sidecar(cons) else {
            return;
        };
        if commitments.is_empty() || proofs.is_empty() {
            return;
        }
        for h in Self::tx_hash_candidates(cons, wire) {
            self.blob_sidecars
                .insert(h, (commitments.clone(), proofs.clone()), peer);
        }
    }

    /// Frame transactions (type 6) to skip without a penalty: the chain schedules Bogota but the
    /// pool head is still before it, as on a node that syncs from a genesis before the fork while
    /// its peers, already at Bogota, gossip them. They are not a protocol violation there, and the
    /// pool could not decode them yet. A chain without Bogota still disconnects the sender.
    fn skip_frame_txs(&self) -> bool {
        !self.pool.frame_txs_on() && self.pool.frame_txs_scheduled()
    }

    fn on_pooled(&mut self, peer: PeerId, id: Option<u64>, raws: &[Raw]) {
        // Check announcement metadata for the whole batch before any KZG work
        // so a size/type violation disconnects before Hive's ~2s read deadline.
        let skip_frames = self.skip_frame_txs();
        for (i, r) in raws.iter().enumerate() {
            let cons = from_wire(r);
            let typ = match cons.first() {
                Some(&b) if b < 0xc0 => b,
                _ => 0,
            };
            if typ == 6 && skip_frames {
                continue;
            }
            if typ == 6 && !self.pool.frame_txs_on() {
                // a chain without Bogota: type 6 is unknown, a client without EIP-8141 cannot decode it
                self.drop_protocol(peer, "frame transaction before Bogota");
                return;
            }
            let meta = self.announced_meta(peer, &cons, &r.0, id, i);
            // Compare only geth Size() with an 8-byte wiggle. Wire and consensus
            // lengths can sit within 8 bytes of a Size()+10 announcement and
            // would hide the violation.
            if Self::announced_mismatch(meta.as_ref(), typ, &[Self::geth_tx_size(&cons)]) {
                self.drop_protocol(peer, "announced transaction type or size mismatch");
                return;
            }
            // EIP-8077: a delivered source or nonce unlike the announced one is a protocol
            // violation of the announcer, handled as a wrong type or size
            if let Some(announced) = self.announced_origin(peer, &cons, &r.0) {
                let fetched = self.pool.announced_origin(&cons);
                if fetched
                    .is_some_and(|f| xone_builder::txpool::announce::origin_mismatch(announced, f))
                {
                    self.drop_protocol(peer, "announced transaction sender or nonce mismatch");
                    return;
                }
            }
        }
        let version = self.known.get(&peer).map(|p| p.version).unwrap_or(0);
        let profile = self.pool.frame_profile();
        for r in raws {
            let cons = from_wire(r);
            if skip_frames && cons.first() == Some(&6) {
                continue;
            }
            if cons
                .first()
                .copied()
                .is_some_and(xone_executor::tx::is_blob_type)
            {
                if let Err(e) = xone_executor::tx::check_blob_delivery_in(&cons, version, profile) {
                    self.drop_protocol(peer, &format!("blob delivery: {e}"));
                    return;
                }
                if self.pool.check_basics(&cons).is_ok() {
                    self.remember_blob_sidecar(peer, &cons, &r.0);
                }
            }
        }
        self.flush_pending_cells();
        self.on_txs(peer, raws);
    }

    /// A `Cells` reply of `peer` to a `GetCells` of `asked`; entries for other hashes, or a
    /// second entry for one hash, are dropped.
    fn on_cells(
        &mut self,
        peer: PeerId,
        hashes: &[B256],
        cells: &Raw,
        mask: [u8; 16],
        asked: &[B256],
    ) {
        let per_tx = match decode_cells(cells, hashes.len()) {
            Ok(p) => p,
            Err(why) => {
                self.drop_protocol(peer, &format!("blob delivery: {why}"));
                return;
            }
        };
        let mut asked: HashSet<B256> = asked.iter().copied().collect();
        let max_cells = custody_indices(&mask).len() * MAX_CELL_BLOBS;
        for (hash, delivered) in hashes.iter().zip(per_tx.iter()) {
            if !asked.remove(hash) {
                continue;
            }
            if self.blob_sidecars.contains_key(hash) {
                if !self.verify_cell_delivery(peer, hash, delivered, mask) {
                    return;
                }
            } else if delivered.len() <= max_cells {
                self.pending_cell_replies.push(PendingCell {
                    peer,
                    hash: *hash,
                    cells: delivered.clone(),
                    mask,
                    at: Instant::now(),
                });
            }
        }
    }

    fn verify_cell_delivery(
        &mut self,
        peer: PeerId,
        hash: &B256,
        delivered: &[Bytes],
        mask: [u8; 16],
    ) -> bool {
        let indices = custody_indices(&mask);
        let Some((commitments, proofs)) = self.blob_sidecars.get(hash) else {
            return true;
        };
        if indices.is_empty() && !delivered.is_empty() {
            self.drop_protocol(
                peer,
                "blob delivery: cells delivered with empty custody mask",
            );
            return false;
        }
        let cells: Vec<Vec<u8>> = delivered.iter().map(|c| c.to_vec()).collect();
        // mainnet eth/72 peers answer multi-blob requests in index-major order
        let blobs = commitments.len();
        match xone_evm::kzg::verify_cells_any_order(&cells, commitments, proofs, &indices) {
            Ok(order) => {
                let index_major = order == xone_evm::kzg::CellOrder::IndexMajor;
                if index_major {
                    tracing::debug!(target: "xone_net::peer", "peer {peer}: cells of {hash} in index-major order");
                }
                // the verified cells are held per column
                super::custody::held().record(*hash, peer, &mask, blobs, delivered, index_major);
                self.blob_sidecars
                    .confirm(hash, peer, u128::from_le_bytes(mask));
                true
            }
            Err(e) => {
                // the proofs are not checked when they arrive without blobs, so a cell
                // that fails may be the fault of the peer that delivered the proofs
                match self
                    .blob_sidecars
                    .dispute(hash, peer, u128::from_le_bytes(mask))
                {
                    Some(blamed) => {
                        self.drop_protocol(blamed, &format!("blob delivery: invalid cells: {e}"));
                        blamed != peer
                    }
                    None => {
                        tracing::debug!(target: "xone_net::peer", "peer {peer}: cells of {hash} fail another peer's proofs: {e}");
                        true
                    }
                }
            }
        }
    }

    fn flush_pending_cells(&mut self) {
        let pending = self.pending_cell_replies.take(Instant::now());
        for c in pending {
            if self.blob_sidecars.contains_key(&c.hash) {
                if !self.verify_cell_delivery(c.peer, &c.hash, &c.cells, c.mask) {
                    return;
                }
            } else {
                self.pending_cell_replies.push(c);
            }
        }
    }

    /// a grown custody set fetches the new columns of the held transactions (the delta)
    /// from a peer that served them; columns a contraction dropped are pruned two slots later.
    fn custody_tick(&mut self, now: Instant) {
        self.pending_cell_replies.expire(now);
        let deltas = {
            let mut h = super::custody::held();
            let t = now.into_std();
            let d = h.on_custody(super::custody::current(), t);
            h.prune(t);
            d
        };
        for d in deltas {
            let v = self.known.get(&d.peer).map(|p| p.version).unwrap_or(0);
            if v < 72 {
                continue;
            }
            let (_, id) = self.rid(&d.peer);
            self.tx_reqs
                .sent_cells(d.peer, id, d.hashes.clone(), d.mask, now);
            let _ = self.peers.send(
                &d.peer,
                Message::GetCells {
                    id,
                    hashes: d.hashes,
                    mask: d.mask,
                },
            );
        }
    }

    fn on_txs(&mut self, peer: PeerId, raws: &[Raw]) {
        if raws.is_empty() || self.is_aside(&peer) {
            return;
        }
        let version = self.known.get(&peer).map(|p| p.version).unwrap_or(0);
        let profile = self.pool.frame_profile();
        let frames_on = self.pool.frame_txs_on();
        let kept: Vec<Raw>;
        let raws = if self.skip_frame_txs() && raws.iter().any(|r| from_wire(r).first() == Some(&6))
        {
            kept = raws
                .iter()
                .filter(|r| from_wire(r).first() != Some(&6))
                .cloned()
                .collect();
            if kept.is_empty() {
                return;
            }
            &kept[..]
        } else {
            raws
        };
        for r in raws {
            let cons = from_wire(r);
            if cons.first() == Some(&6) && !frames_on {
                // a chain without Bogota: type 6 is unknown, a client without EIP-8141 cannot decode it
                self.drop_protocol(peer, "frame transaction before Bogota");
                return;
            }
            if cons
                .first()
                .copied()
                .is_some_and(xone_executor::tx::is_blob_type)
            {
                if let Err(e) = xone_executor::tx::check_blob_delivery_in(&cons, version, profile) {
                    self.drop_protocol(peer, &format!("blob delivery: {e}"));
                    return;
                }
            }
        }
        // Fetch cells even before the intake gate opens: Hive testers announce
        // blob txs and wait for GetCells with no timeout.
        let mut cell_hashes = Vec::new();
        for r in raws {
            if is_blob_tx(&r.0) {
                let cons = from_wire(r);
                let h = match xone_executor::tx::consensus_encoding(&cons) {
                    Ok(c) => keccak256(&c),
                    Err(_) => keccak256(&cons),
                };
                cell_hashes.push(h);
            }
        }
        // GetCells exists only from eth/72; an older peer delivers the whole sidecar and reads
        // code 0x14 as another message (or a snap one) and disconnects.
        if !cell_hashes.is_empty() && version >= 72 {
            // EIP-8070: provider or sampler is picked per transaction. A sampler's partial fetch
            // waits for two full-availability announcers (Hive `BlobTxAvailabilityFailure`).
            let custody = super::custody::current();
            let now = Instant::now().into_std();
            let mut ready = Vec::new();
            for h in cell_hashes {
                let (roll, extra) = super::custody::rolls();
                let mask = super::custody::fetch_mask(&custody, roll, extra);
                if let Some(d) = self.avail.delivered(peer, h, mask, now) {
                    ready.push(d);
                }
            }
            self.send_cell_fetches(super::custody::merge_fetches(ready));
        }
        if self.txs.admit() {
            let taken = ingress_filter(
                self.ingress,
                self.peers.is_trusted(&peer),
                !self.core.spec.ethereum_rules,
                raws.to_vec(),
            );
            if !taken.is_empty() {
                let hashes: Vec<_> = taken
                    .iter()
                    .map(|r| alloy_primitives::keccak256(&r.0))
                    .collect();
                // known before admission, so the broadcast it starts skips the sender; first sender
                // only of what the pool took, or refused junk would evict honest peers' credit
                self.pool.gossip_known(&peer, &hashes, false);
                let ip = self.peers.remote_ip(&peer);
                let (bad, admitted) = self.pool.add_wire(&peer, ip, &taken);
                self.pool.gossip_known(&peer, &admitted, true);
                self.charge_bad_txs(peer, bad);
            }
        }
    }

    /// The peer to poll: not banned, a rested one only when no other is left (it is still polled then, as
    /// before , so a validator with few peers keeps polling every tick).
    /// The peer to poll for headers: not set aside and with no request open.
    fn best(&self) -> Option<PeerId> {
        let t = Instant::now();
        self.known
            .iter()
            .filter(|(id, _)| {
                !self.inflights.contains_key(*id) && self.banned.get(*id).is_none_or(|u| *u <= t)
            })
            .max_by_key(|(id, p)| {
                let fresh = self.rested.get(*id).is_none_or(|u| *u <= t);
                (fresh, p.rank, p.cap.bps as u64, **id)
            })
            .map(|(id, _)| *id)
    }

    fn rid(&mut self, peer: &PeerId) -> (u64, Option<u64>) {
        self.next_id += 1;
        let v = self.known.get(peer).map_or(100, |p| p.version);
        // public eth/66–72 and XDC eth/101 put a request id first.
        let id = (xone_net::eth::framing(v) == Framing::RequestId).then_some(self.next_id);
        (self.next_id, id)
    }

    fn cap(&self, peer: &PeerId) -> PeerCap {
        self.known.get(peer).map(|p| p.cap).unwrap_or_default()
    }

    fn record_ok(&mut self, peer: PeerId, bytes: usize, sent: Instant) {
        if let Some(p) = self.known.get_mut(&peer) {
            p.cap.record(bytes, sent.elapsed());
        }
        // positive reputation: a non-empty answer to our request keeps the peer's slot
        if bytes > 0 {
            self.peers.credit(&peer);
        }
    }

    /// An import holds the follower: answers that came meanwhile wait in the queue, so no open request is
    /// timed out for the time it took. Each deadline moves by that time only: a reset to a full
    /// [`REQUEST_TIMEOUT`] on every `NewBlock` import would keep a silent peer's request open for ever.
    fn extend_deadlines(&mut self, since: Instant) {
        let d = since.elapsed();
        for i in self.inflights.values_mut() {
            i.deadline += d;
        }
        self.ann.delay(d);
    }

    fn record_timeout(&mut self, peer: PeerId) {
        if let Some(p) = self.known.get_mut(&peer) {
            p.cap.timeout();
        }
    }

    fn header_bytes(headers: &[Header]) -> usize {
        headers.iter().map(alloy_rlp::Encodable::length).sum()
    }

    fn body_bytes(bodies: &[BlockBody]) -> usize {
        bodies.iter().map(alloy_rlp::Encodable::length).sum()
    }

    /// the halt is reached; no more headers are asked.
    fn halted(&self) -> bool {
        let g = self.core.hist.read();
        self.halt.done(g.tip_number(), g.tip().header.timestamp)
    }

    /// Whether the canonical head is already under PoS (Engine API / `EngineSyncService`),
    /// where autonomous devp2p branch pulling and `adopt()` must never override the CL.
    fn is_pos_head(&self) -> bool {
        let spec = &self.core.spec;
        if !spec.ethereum_rules {
            return false;
        }
        let g = self.core.hist.read();
        let tip = g.tip();
        spec.is_post_merge(tip.header.number, tip.header.difficulty)
            || spec.is_shanghai_at(tip.header.number, tip.header.timestamp)
            || spec
                .eip7910
                .as_ref()
                .and_then(|e| e.terminal_total_difficulty)
                .is_some_and(|ttd| g.td >= ttd)
    }

    /// Whether `h` may be imported now: the import gate (disk guard, `admin_pauseBlockProcessing`) is open,
    /// `--synctarget` is not held and `--halt.block` / `--halt.time` allow it. Every import path checks it
    /// (the two sibling paths did not).
    fn may_import(&self, h: &Header) -> bool {
        may_import(&self.gate, &self.core, self.stop_at, &self.halt, h)
    }

    /// A follower of `core` with no peers, for tests.
    #[cfg(test)]
    fn for_test(core: Arc<Core>) -> Self {
        let (peers, _) = Peers::new(
            xone_net::peers::Config::new("test", 1, core.genesis),
            secp256k1::SecretKey::from_secret_bytes([7u8; 32]).unwrap_or_else(|e| panic!("{e}")),
        );
        let pool = Arc::new(PoolShared::new(core.clone()).unwrap_or_else(|e| panic!("{e}")));
        Self {
            snap: mpsc::channel(1).0,
            core,
            peers,
            pool,
            progress: Arc::default(),
            known: HashMap::new(),
            banned: HashMap::new(),
            rested: HashMap::new(),
            started: Instant::now(),
            bad_txs: HashMap::new(),
            next_id: 0,
            avail: super::custody::Availability::default(),
            ann: Announced::default(),
            blob_sidecars: BlobSidecars::default(),
            #[cfg(feature = "pq-devnet")]
            pq: None,
            #[cfg(feature = "pq-devnet")]
            pq_p0_sampled_head: None,
            #[cfg(feature = "pq-devnet")]
            pq_streamed_head: None,
            #[cfg(feature = "pq-devnet")]
            pq_epoch_keys_root_cache: std::collections::BTreeMap::new(),
            #[cfg(feature = "pq-devnet")]
            pq_epoch_roster_size_cache: std::collections::BTreeMap::new(),
            #[cfg(feature = "pq-devnet")]
            pq_hist: None,
            #[cfg(feature = "pq-devnet")]
            pq_hist_next: 0,
            #[cfg(feature = "pq-devnet")]
            pq_hist_committed: std::collections::BTreeMap::new(),
            #[cfg(feature = "pq-devnet")]
            pq_hist_v06_hash: std::collections::BTreeMap::new(),
            #[cfg(feature = "pq-devnet")]
            pq_hist_tried: std::collections::BTreeSet::new(),
            #[cfg(feature = "pq-devnet")]
            pq_hist_cov_epoch: 0,
            #[cfg(feature = "pq-devnet")]
            pq_hist_reads: 0,
            #[cfg(feature = "pq-devnet")]
            epoch_prover: None,
            #[cfg(feature = "pq-devnet")]
            epoch_attestation_signer: None,
            #[cfg(feature = "pq-devnet")]
            epoch_attestations: Default::default(),
            #[cfg(feature = "pq-devnet")]
            epoch_attested: std::collections::BTreeSet::new(),
            #[cfg(feature = "pq-devnet")]
            epoch_proved_or_queued: std::collections::BTreeSet::new(),
            #[cfg(feature = "pq-devnet")]
            pq_sync_refs: std::collections::VecDeque::new(),
            #[cfg(feature = "pq-devnet")]
            pq_fetched_certs: std::collections::BTreeMap::new(),
            #[cfg(feature = "pq-devnet")]
            pq_fetched_cert_order: std::collections::VecDeque::new(),
            pending_cell_replies: PendingCellReplies::default(),
            tx_reqs: TxRequests::default(),
            inflights: HashMap::new(),
            batch: None,
            bft: None,
            gate: Default::default(),
            stop_at: None,
            halt: Default::default(),
            txs: TxIntake::default(),
            ingress: Default::default(),
            wants: BlockWants::default(),
            mark: Mark::default(),
            bft_dropped: 0,
            bft_ahead: 0,
            bft_rate: BftRate::default(),
            #[cfg(feature = "pq-devnet")]
            tc_rate: BftRate::default(),
            #[cfg(feature = "pq-devnet")]
            att_failed: BftRate::default(),
            deferred: Vec::new(),
            sibling_asks: Default::default(),
            sibling_relays: Default::default(),
            future: FutureQueue::default(),
            #[cfg(feature = "pq-devnet")]
            sidecar_wait: SidecarWait::default(),
            clock: now,
        }
    }

    /// Starts a poll at the best peer when nothing is in flight.
    fn kick(&mut self) {
        if self.is_pos_head() {
            return;
        }
        if self.gate.stopped()
            || crate::syncstop::reached(&self.core, self.stop_at)
            || self.halted()
        {
            return;
        }
        if self.batch.is_some() {
            self.dispatch_bodies();
            return;
        }
        // an open by-hash ask for a block a vote named does not hold the header poll: a peer
        // that names a new unknown block in each round would otherwise starve it. Nor does a peer's fork
        // search (its pages or its branch bodies): a peer that feeds pages below our rising head would
        // hold it as long as it answers
        let (_, head) = self.core.head();
        let held = {
            let h = self.core.hist.read();
            self.inflights.values().any(|i| match i.stage {
                Stage::Headers(x) => x == head || h.number_of(x).is_some(),
                Stage::Fork(_) | Stage::Branch(..) => false,
                Stage::Bodies(_) | Stage::Sibling(_) => true,
                #[cfg(feature = "pq-devnet")]
                Stage::ProofHeaders(_) | Stage::ProofBody(_) => true,
            })
        };
        if held {
            return;
        }
        if let Some(w) = self.take_deferred() {
            eprintln!(
                "chain: Stage::Sibling: asking {} for block {} {}, named by its vote while a request was open",
                short(&w.peer),
                w.number,
                w.hash
            );
            self.sibling_asks.admit(&w, Instant::now());
            self.ask(w.peer, Origin::Hash(w.hash), Stage::Headers(w.hash));
            return;
        }
        let Some(peer) = self.best() else { return };
        // geth only fetches when the peer is ahead. A disconnect of an earlier
        // Hive peer used to kick() a caught-up peer and send GetBlockHeaders
        // from our head, which panics the tester's GetHeaders at the chain tip
        // (InvalidTxs).
        if self.core.spec.ethereum_rules && self.known.get(&peer).is_some_and(|p| p.head == head) {
            return;
        }
        self.ask(peer, Origin::Hash(head), Stage::Headers(head));
    }

    /// A deferred sibling want whose peer is still connected and not set aside and whose block is still missing.
    fn take_deferred(&mut self) -> Option<Want> {
        use xone_sync::chain::ChainRead;
        // a want of a peer with an open request waits for it: the peer answers one request at a time
        while let Some(i) = self
            .deferred
            .iter()
            .position(|w| !self.inflights.contains_key(&w.peer))
        {
            let w = self.deferred.remove(i);
            let live = self.known.contains_key(&w.peer)
                && self
                    .banned
                    .get(&w.peer)
                    .is_none_or(|t| *t <= Instant::now());
            if live && self.core.chain.reader().header(w.hash).is_none() {
                return Some(w);
            }
        }
        None
    }

    /// The lowest block a branch switch may start above: the committed block (V2), or `BATCH` below the head
    /// where nothing is committed (V1 has no finality; geth takes the newer branch there as well).
    fn fork_floor(&self, head: u64) -> u64 {
        self.core
            .chain
            .committed()
            .map_or(head.saturating_sub(BATCH), |c| c.number)
    }

    /// Headers from `origin`, sized from this peer's measured capacity.
    fn ask(&mut self, peer: PeerId, origin: Origin, stage: Stage) {
        // one request per peer, none to a peer set aside (a vote names its sender as the source)
        if self.inflights.contains_key(&peer)
            || self.banned.get(&peer).is_some_and(|t| *t > Instant::now())
        {
            return;
        }
        let (id, wire) = self.rid(&peer);
        let amount = self.cap(&peer).header_amount();
        let msg = Message::GetBlockHeaders {
            id: wire,
            query: GetHeaders {
                origin,
                amount,
                skip: 0,
                reverse: false,
            },
        };
        if self.peers.send(&peer, msg).is_ok() {
            let now = Instant::now();
            self.inflights.insert(
                peer,
                Inflight {
                    peer,
                    id,
                    stage,
                    deadline: now + REQUEST_TIMEOUT,
                    sent: now,
                },
            );
        }
    }

    /// The answer to `Stage::Fork`: the peer's chain from our committed block, one page at a time. A branch that
    /// leaves ours above it and ends above our head is fetched and adopted (`Core::adopt`).
    fn on_fork_headers(&mut self, peer: PeerId, headers: Vec<Header>) {
        let mut joined = Vec::new();
        if let Some(i) = self.inflights.remove(&peer) {
            self.record_ok(peer, Self::header_bytes(&headers), i.sent);
            if let Stage::Fork(j) = i.stage {
                joined = j;
            }
        }
        // a next page starts with the last header joined so far, and must add to it. The page is asked by number,
        // so an honest peer that reorged between the two pages answers from another block: that is lag, not a
        // fault. The joined pages are dropped and the peer rested; the next poll starts the search again
        if let Some(last) = joined.last() {
            if headers.first().map(Header::hash) != Some(last.hash()) {
                return self.rest(peer);
            }
            if headers.len() < 2 {
                return self.rest(peer);
            }
            joined.extend(headers.into_iter().skip(1));
        } else {
            joined = headers;
        }
        let headers = joined;
        let (number, _) = self.core.head();
        let at = {
            let h = self.core.hist.read();
            branch_start(&headers, |n| h.hash_at(n), number)
        };
        let at = match at {
            Ok(at) => at,
            // our own chain echoed back up to our head, or a sibling of our head, is only lag: the
            // peer is only rested. A run that does not pass our head (the committed block lags the head by more
            // than a page, or the branch is longer than a page) is joined with the next page, asked from its
            // last header
            Err(why) if fork_lag(why) => {
                let last = headers[headers.len() - 1].number;
                let all_ours = why == "no branch: every header is ours";
                if last < number || (last == number && !all_ours && headers.len() > 1) {
                    return self.ask(peer, Origin::Number(last), Stage::Fork(headers));
                }
                return self.rest(peer);
            }
            Err(why) => return self.ban(peer, why),
        };
        if self.future.holds_branch(&peer, &headers[at..])
            || self.future.failed_lately(&headers[at])
        {
            return self.rest(peer);
        }
        self.ask_branch(peer, headers[at..].to_vec(), Vec::new());
    }

    /// The bodies of `branch` after the `got` ones already received.
    fn ask_branch(&mut self, peer: PeerId, branch: Vec<Header>, got: Vec<BlockBody>) {
        let (number, _) = self.core.head();
        let rest = &branch[got.len()..];
        // at least up to the first block above our head: fewer is not a longer chain and cannot be adopted
        let above = rest
            .iter()
            .position(|h| h.number > number)
            .map_or(rest.len(), |i| i + 1);
        let n = self
            .cap(&peer)
            .body_count(rest.len())
            .max(above)
            .min(MAX_SERVE);
        let (id, wire) = self.rid(&peer);
        let msg = Message::GetBlockBodies {
            id: wire,
            hashes: rest.iter().take(n).map(Header::hash).collect(),
        };
        if self.peers.send(&peer, msg).is_ok() {
            let now = Instant::now();
            self.inflights.insert(
                peer,
                Inflight {
                    peer,
                    id,
                    stage: Stage::Branch(branch, got),
                    deadline: now + REQUEST_TIMEOUT,
                    sent: now,
                },
            );
        }
    }

    /// The body of a sibling of our head, from the peer that voted for it.
    fn ask_sibling_body(&mut self, peer: PeerId, header: Header) {
        let (id, wire) = self.rid(&peer);
        let msg = Message::GetBlockBodies {
            id: wire,
            hashes: vec![header.hash()],
        };
        if self.peers.send(&peer, msg).is_ok() {
            let now = Instant::now();
            self.inflights.insert(
                peer,
                Inflight {
                    peer,
                    id,
                    stage: Stage::Sibling(Box::new(header)),
                    deadline: now + REQUEST_TIMEOUT,
                    sent: now,
                },
            );
        }
    }

    /// The bodies of a branch, after the `got` ones of earlier answers: adopted in one step once they reach
    /// above our head, the rest asked while the peer still sends some, or the peer is set aside.
    async fn on_branch_bodies(
        &mut self,
        peer: PeerId,
        mut headers: Vec<Header>,
        mut got: Vec<BlockBody>,
        bodies: Vec<BlockBody>,
    ) {
        if self.is_pos_head() {
            return;
        }
        let fresh = !bodies.is_empty();
        // each body is checked against its header before it is held, and the held bytes are capped
        let at = got.len().min(headers.len());
        if let Some(i) = headers[at..]
            .iter()
            .zip(&bodies)
            .position(|(h, b)| !body_matches(h, b))
        {
            return self.ban(
                peer,
                &format!("body {} of its branch does not match its header", at + i),
            );
        }
        got.extend(bodies);
        got.truncate(headers.len());
        // one budget for the bodies of every branch held, not one per peer: fork searches do not
        // hold the header poll, so every peer can be fetching a branch at once (this one's inflight
        // is already taken out). The budget is first come: a peer that holds most of it and stalls
        // delays other peers' branches until REQUEST_TIMEOUT releases its inflight and bans it.
        let held: usize = self
            .inflights
            .values()
            .filter_map(|i| match &i.stage {
                Stage::Branch(_, g) => Some(Self::body_bytes(g)),
                _ => None,
            })
            .sum::<usize>()
            + self.future.branch_bytes();
        if held + Self::body_bytes(&got) > BRANCH_BYTES {
            return self.set_aside(peer, "a branch over the byte cap", NOT_YET);
        }
        if self.gate.stopped() {
            return;
        }
        // a peer may answer part of a request (a count or a byte limit): a branch deeper than one answer is
        // joined over several requests while each answer adds bodies; a part that does not reach above our head
        // is not a fault
        let reached = got
            .len()
            .checked_sub(1)
            .is_some_and(|i| headers[i].number > self.core.head().0);
        if !reached {
            if fresh && got.len() < headers.len() {
                return self.ask_branch(peer, headers, got);
            }
            return self.set_aside(peer, "answered part of a branch", NOT_YET);
        }
        // a header batch of another peer (polled while this search was open) imports on our chain: a switch
        // now would fail its blocks and blame their senders. The peer is only rested; a later poll searches again
        if self.batch.is_some() {
            return self.rest(peer);
        }
        headers.truncate(got.len());
        let blocks = headers
            .into_iter()
            .zip(got)
            .map(|(h, b)| (h, to_body(b).0))
            .collect();
        self.adopt_branch(peer, blocks).await;
    }

    async fn adopt_branch(&mut self, peer: PeerId, mut blocks: Vec<(Header, Body)>) {
        // the branch of another peer, adopted since this one was cut, may have unwound the block it starts on:
        // the peer is only rested. Blocks it made ours are skipped at adopt
        let stale = {
            let h = self.core.hist.read();
            blocks
                .iter()
                .map(|(x, _)| x)
                .find(|x| h.hash_at(x.number) != Some(x.hash()))
                .is_none_or(|x| {
                    x.number
                        .checked_sub(1)
                        .is_none_or(|n| h.hash_at(n) != Some(x.parent_hash))
                })
        };
        if stale {
            return self.rest(peer);
        }
        // nothing past the halt
        if let Some(i) = blocks
            .iter()
            .position(|(h, _)| !self.halt.allows(h.number, h.timestamp))
        {
            blocks.truncate(i);
            if blocks.is_empty() {
                return;
            }
        }
        // `--synctarget`: a branch is adopted up to the target only, and not at all once it is held
        if let Some(t) = self.stop_at {
            if crate::syncstop::reached(&self.core, Some(t)) {
                return;
            }
            if let Some(i) = blocks.iter().position(|(h, _)| h.hash() == t) {
                blocks.truncate(i + 1);
            }
        }
        #[cfg(feature = "pq-devnet")]
        let epoch_len = self.pq.as_ref().map_or(1, |pq| pq.epoch_len().max(1));
        #[cfg(feature = "pq-devnet")]
        let (waiting, proofs) = match self.check_v06_branch_blocks(&blocks) {
            Ok(checks) => checks,
            Err((why, Fault::Early)) => {
                for (h, _) in &blocks {
                    if self.pq_lacks_sidecar(h) {
                        self.sidecar_wait.ask_branch(peer, h.hash());
                    }
                    self.pq_note_v06_block(&peer, h, false);
                }
                return self.set_aside(
                    peer,
                    &format!("branch waits for its sidecar: {why}"),
                    NOT_YET,
                );
            }
            Err((why, Fault::Unknown | Fault::Local)) => return self.rest_unknown(peer, &why),
            Err((why, Fault::Sender)) => {
                return self.ban(peer, &format!("branch not adopted: {why}"))
            }
        };
        let at = (self.clock)();
        let next = match self.split_early(peer, &mut blocks, at) {
            Ok(next) => next,
            Err(()) => return,
        };
        let hashes: Vec<_> = blocks.iter().map(|(h, _)| (h.number, h.hash())).collect();
        let before = self.core.head();
        let core = self.core.clone();
        let t0 = Instant::now();
        #[cfg(not(feature = "pq-devnet"))]
        let done =
            tokio::task::spawn_blocking(move || (core.adopt(blocks, at), None::<Fault>)).await;
        #[cfg(feature = "pq-devnet")]
        let done = tokio::task::spawn_blocking(move || {
            let refused = std::cell::Cell::new(None);
            let check = |h: &Header| {
                let mut r = match waiting.get(&h.hash()) {
                    Some(raw) => check_v06_sidecar(&core, h, &[], Some(raw)).map(|_| ()),
                    None => Ok(()),
                };
                if r.is_ok() {
                    if let Some(ep) = proofs.get(&h.hash()) {
                        r = check_branch_epoch_proof(&core, epoch_len, h, ep);
                    }
                }
                r.map_err(|(why, fault)| {
                    refused.set(Some(fault));
                    why
                })
            };
            let r = core.adopt_checked(blocks, at, &check);
            (r, refused.get())
        })
        .await;
        self.extend_deadlines(t0);
        let moved = self.core.head() != before;
        if moved {
            let (h, view) = {
                let g = self.core.hist.read();
                let tip = g.tip();
                ((tip.hash, g.td), (tip.header.number, tip.header.timestamp))
            };
            self.peers.set_head(h.0, h.1);
            self.peers.set_earliest(self.core.served_from());
            self.peers.set_head_view(view.0, view.1);
            self.progress.confirmed.store(false, Ordering::Relaxed);
        }
        match done {
            Ok((Ok((dropped, added)), _)) => {
                eprintln!(
                    "chain: adopted the branch of peer {}: {dropped} block(s) of ours dropped, {added} imported, head {}",
                    short(&peer),
                    self.core.head().0
                );
                if let Some(next) = next {
                    self.park_next(peer, next, false);
                }
                self.kick();
            }
            #[cfg(feature = "pq-devnet")]
            Ok((Err(e), Some(Fault::Unknown))) => self.rest_unknown(peer, &e.to_string()),
            Ok((Err(e), Some(_))) => self.ban(peer, &format!("branch not adopted: {e}")),
            Ok((Err(e), None)) => {
                self.note_failed(&e, &hashes);
                self.refuse(peer, "branch not adopted", &e, &hashes);
            }
            Err(e) => {
                eprintln!("chain: the switch to a branch stopped: {e}");
                self.rest(peer);
            }
        }
    }

    fn matches(&self, peer: &PeerId, id: Option<u64>) -> bool {
        self.inflights
            .get(peer)
            .is_some_and(|i| reply_matches(self.known.get(peer).map(|p| p.version), i.id, id))
    }

    /// Idle, not-banned peers, highest TD rank then measured throughput first.
    fn idle_peers(&self) -> Vec<PeerId> {
        let t = Instant::now();
        let mut v: Vec<_> = self
            .known
            .iter()
            .filter(|(id, _)| {
                !self.inflights.contains_key(*id) && self.banned.get(*id).is_none_or(|u| *u <= t)
            })
            .map(|(id, p)| (*id, p.rank, p.cap.bps as u64))
            .collect();
        v.sort_by_key(|x| (x.1, x.2));
        v.reverse();
        v.into_iter().map(|x| x.0).collect()
    }

    /// Ask every idle peer for a disjoint body range of the current batch.
    fn dispatch_bodies(&mut self) {
        let Some(batch) = self.batch.as_ref() else {
            return;
        };
        if batch.done() {
            return;
        }
        let inflight = self
            .inflights
            .values()
            .filter(|i| matches!(i.stage, Stage::Bodies(_)))
            .count();
        let mut left = MAX_BODY_PEERS.saturating_sub(inflight);
        for peer in self.idle_peers() {
            if left == 0 {
                break;
            }
            if self.ask_bodies(peer) {
                left -= 1;
            } else if self.batch.as_ref().is_none_or(|b| !b.has_run()) {
                break;
            }
        }
    }

    /// Asks `peer` for the next unfilled, unreserved run of the batch; `false` when nothing was sent.
    fn ask_bodies(&mut self, peer: PeerId) -> bool {
        let n = self.cap(&peer).body_count(usize::MAX);
        let Some((start, headers)) = self.batch.as_mut().and_then(|b| b.take_run(peer, n)) else {
            return false;
        };
        let (id, wire) = self.rid(&peer);
        let msg = Message::GetBlockBodies {
            id: wire,
            hashes: headers.iter().map(Header::hash).collect(),
        };
        if self.peers.send(&peer, msg).is_ok() {
            let now = Instant::now();
            self.inflights.insert(
                peer,
                Inflight {
                    peer,
                    id,
                    stage: Stage::Bodies(start),
                    deadline: now + REQUEST_TIMEOUT,
                    sent: now,
                },
            );
            return true;
        }
        if let Some(b) = self.batch.as_mut() {
            b.release(&peer);
        }
        false
    }

    /// Import every contiguous filled prefix; a late range cannot jump ahead of a hole.
    async fn import_ready(&mut self, peer: PeerId) {
        let at = (self.clock)();
        #[cfg(feature = "pq-devnet")]
        let stop = self.pq_batch_stop();
        #[cfg(not(feature = "pq-devnet"))]
        let stop = usize::MAX;
        let Some(batch) = self.batch.as_mut() else {
            return;
        };
        let (number, _) = self.core.head();
        while batch.next < batch.headers.len() && batch.headers[batch.next].number <= number {
            batch.next += 1;
        }
        let mut blocks = Vec::new();
        let mut senders = Vec::new();
        // blocks dated ahead of our clock, to park if the import stops on one of them
        let mut early = Vec::new();
        while batch.next < batch.headers.len().min(stop) {
            let Some(b) = batch.got[batch.next].take() else {
                break;
            };
            let h = batch.headers[batch.next].clone();
            let from = batch.from[batch.next].unwrap_or(peer);
            senders.push((h.number, from));
            batch.next += 1;
            let body = to_body(b).0;
            if h.timestamp > at {
                early.push((h.clone(), body.clone(), from));
            }
            blocks.push((h, body));
        }
        let last = batch.headers.last().map(Header::hash);
        let done = batch.done();
        #[cfg(feature = "pq-devnet")]
        let supplier = batch.supplier;
        if done {
            self.batch = None;
        }
        if !blocks.is_empty() {
            if let Err(e) = self.import(blocks).await {
                #[cfg(feature = "pq-devnet")]
                if e.1 == Fault::Unknown {
                    self.batch = None;
                    self.rest_unknown(supplier, &e.0);
                    self.publish_mark();
                    return;
                }
                if e.1 != Fault::Sender {
                    self.park_early(early, false);
                }
                // the sender of the first block above the head is the one whose body failed
                let (head, _) = self.core.head();
                let culprit = senders
                    .iter()
                    .find(|(n, _)| *n > head)
                    .map_or(peer, |(_, p)| *p);
                self.blame(culprit, &e.0, e.1);
                self.batch = None;
                self.publish_mark();
                return;
            }
            #[cfg(feature = "pq-devnet")]
            if done {
                self.sidecar_wait.failed.remove(&supplier);
            }
        }
        if done {
            // after the import, so the head has passed the batch before `proven` lets go of it
            self.publish_mark();
            if let Some(h) = last {
                if let Some(p) = self.idle_peers().into_iter().next() {
                    self.ask(p, Origin::Hash(h), Stage::Headers(h));
                }
            }
        } else {
            self.dispatch_bodies();
        }
        self.kick();
    }

    /// Record the block-body epoch proofs of newly imported v0.6 blocks and prune the sidecars
    /// they release.
    #[cfg(feature = "pq-devnet")]
    fn pq_record_v06_commits(
        &mut self,
        proofs: &[(u64, Option<xone_net::pq_sidecar::BlockEpochProof>)],
    ) {
        if proofs.is_empty() {
            return;
        }
        // A pending reorg drops every commit above its fork, so apply it before recording the
        // replacement branch. `pq_advance_head` applies it when no v0.6 block follows the unwind.
        if let Some(pq) = self.pq.as_mut() {
            if let Some(fork_block) = self.core.v06.take_reorg_fork() {
                pq.on_reorg_v06(fork_block);
            }
        }
        for (num, ep) in proofs {
            if let Some(proof) = ep.as_ref() {
                self.core
                    .v06
                    .record_committed_proof(proof.epoch, *num, proof.proof_hash());
            }
            if let Some(pq) = self.pq.as_mut() {
                pq.on_committed_block_v06(*num, ep.as_ref());
            }
        }
        self.pq_prune_final_proved();
    }

    /// Non-archive nodes drop the sidecars of epochs whose proof sits in a final block (at or
    /// below the XDPoS committed block); archive nodes keep them.
    #[cfg(feature = "pq-devnet")]
    fn pq_prune_final_proved(&mut self) {
        let Some(finalized) = self.core.chain.committed().map(|l| l.number) else {
            return;
        };
        if let Some(pq) = self.pq.as_mut() {
            let pruned = pq.prune_final_proved(finalized);
            if pruned > 0 {
                tracing::debug!(
                    target: "pq_gossip",
                    finalized,
                    pruned,
                    "pruned WP v0.6 sidecars of epochs with a final epoch proof"
                );
            }
        }
    }

    async fn import(&mut self, mut blocks: Vec<(Header, Body)>) -> Result<usize, (String, Fault)> {
        let mut total = 0;
        loop {
            let (n, tail) = self.import_part(blocks).await?;
            total += n;
            if tail.is_empty() {
                return Ok(total);
            }
            blocks = tail;
        }
    }

    /// Make sure the roots of the epoch that a block-body epoch proof proves are recorded before the
    /// proof is checked: after a restart, or in a sync batch, the epoch can be on the chain without
    /// its roots. `false` when the epoch ends below the block but is not on the chain yet (it ends
    /// inside the batch): the caller imports the blocks before this one first.
    #[cfg(feature = "pq-devnet")]
    fn pq_body_proof_roots(
        &mut self,
        h: &Header,
        ep: &xone_net::pq_sidecar::BlockEpochProof,
    ) -> bool {
        let Some(pq) = self.pq.as_ref() else {
            return true;
        };
        let epoch_len = pq.epoch_len().max(1);
        let end = ep
            .epoch
            .saturating_add(1)
            .saturating_mul(epoch_len)
            .saturating_sub(1);
        // An epoch that has not ended at this block, or one with roots: the proof check decides.
        if end >= h.number || pq.epoch_view().get(ep.epoch).is_some() {
            return true;
        }
        if self.core.canonical_hash(end).is_none() {
            return false;
        }
        self.pq_record_completed_epoch(ep.epoch);
        true
    }

    /// Import `blocks` up to the first block whose body proof needs an epoch that ends earlier in
    /// the same batch; returns the number imported and the blocks left for the next part.
    async fn import_part(
        &mut self,
        blocks: Vec<(Header, Body)>,
    ) -> Result<(usize, Vec<(Header, Body)>), (String, Fault)> {
        #[cfg(feature = "pq-devnet")]
        let mut blocks = blocks;
        #[cfg(feature = "pq-devnet")]
        let mut tail = Vec::new();
        let core = self.core.clone();
        let gate = self.gate.clone();
        let stop_at = self.stop_at;
        let halt = self.halt.clone();
        // WP v0.6: capture block numbers and optional BlockBody epoch proofs before moving blocks
        // into the blocking import task so we can verify (with pool-hit skip) and index/prune on commit.
        #[cfg(feature = "pq-devnet")]
        let v06_proofs: Vec<(u64, B256, Option<xone_net::pq_sidecar::BlockEpochProof>)> = {
            let mut list = Vec::new();
            let mut cut = None;
            for (i, (h, b)) in blocks.iter().enumerate() {
                if !self.may_import(h) {
                    break;
                }
                if !self.core.spec.pq_v06_sidecar_block.is_active(h.number) {
                    continue;
                }
                if h.extra_fields_v3().is_ok() {
                    // a sidecar that is held is checked even in a proven epoch
                    let proven =
                        self.sidecar_wait.proven.contains(&h.hash()) && self.pq_lacks_sidecar(h);
                    let raw = if proven {
                        None
                    } else {
                        Some(self.v06_sidecar(h)?)
                    };
                    if !check_v06_sidecar(
                        &self.core,
                        h,
                        &blocks[..i],
                        raw.as_ref().map(|r| &r[..]),
                    )? {
                        cut = Some(i);
                        break;
                    }
                }
                let ep = match b.epoch_proof.as_ref() {
                    Some(raw) => {
                        let ep = xone_net::pq_sidecar::BlockEpochProof::decode_body_item(raw)
                            .map_err(|e| (format!("block {}: {e}", h.number), Fault::Sender))?;
                        if !self.pq_body_proof_roots(h, &ep) && i > 0 {
                            cut = Some(i);
                            break;
                        }
                        if let Some(pq) = self.pq.as_ref() {
                            pq.verify_or_skip_body_epoch_proof(&ep)
                                .map_err(|e| (format!("block {}: {e}", h.number), Fault::Sender))?;
                        }
                        Some(ep)
                    }
                    None => None,
                };
                list.push((h.number, h.hash(), ep));
            }
            if let Some(i) = cut {
                tail = blocks.split_off(i);
            }
            list
        };
        let txs: usize = blocks.iter().map(|(_, b)| b.transactions.len()).sum();
        let at = (self.clock)();
        let t0 = Instant::now();
        let s0 = xone_sync::timing::get();
        let pool = self.pool.clone();
        let (imported_count, failed, err) = tokio::task::spawn_blocking(move || {
            // gossiped frame transactions wait while the import runs
            let _importing = pool.block_import_guard();
            let now = at;
            let mut kept = Vec::new();
            for (h, b) in blocks {
                if !may_import(&gate, &core, stop_at, &halt, &h) {
                    break;
                }
                if core.hist.read().number_of(h.hash()) == Some(h.number) {
                    continue;
                }
                kept.push((h, b));
            }
            let attempted: Vec<(u64, B256)> =
                kept.iter().map(|(h, _)| (h.number, h.hash())).collect();
            match core.import_run(kept, now) {
                Ok(n) => (n, None, None),
                Err(e) => {
                    let hist = core.hist.read();
                    let imported = |b: &&(u64, B256)| hist.number_of(b.1) == Some(b.0);
                    let count = attempted.iter().filter(imported).count();
                    let failed = attempted.iter().find(|b| !imported(b)).map(|b| b.1);
                    drop(hist);
                    let fault = import_fault(&core, &e, &attempted);
                    (count, failed, Some((e.to_string(), fault)))
                }
            }
        })
        .await
        .map_err(|e| (e.to_string(), Fault::Sender))?;
        self.extend_deadlines(t0);
        let (head, _) = self.core.head();
        // A batch can stop early or fail after some of its blocks are on the chain,
        // so the canonical chain decides which proofs are committed.
        #[cfg(feature = "pq-devnet")]
        {
            let committed: Vec<_> = v06_proofs
                .into_iter()
                .filter(|(n, hash, _)| self.core.canonical_hash(*n) == Some(*hash))
                .map(|(n, _, ep)| (n, ep))
                .collect();
            self.pq_record_v06_commits(&committed);
            self.pq_share_imported_sidecars();
        }
        if imported_count > 0 {
            let (h, td, view) = {
                let g = self.core.hist.read();
                let tip = g.tip();
                (tip.hash, g.td, (tip.header.number, tip.header.timestamp))
            };
            self.peers.set_head(h, td);
            self.peers.set_earliest(self.core.served_from());
            self.peers.set_head_view(view.0, view.1);
            self.progress.confirmed.store(false, Ordering::Relaxed);
            eprintln!(
                "chain: imported {} blocks ({txs} transactions) in {} ms, head {head} ({})",
                imported_count,
                t0.elapsed().as_millis(),
                xone_sync::timing::get().since(&s0)
            );
        }
        if let Some(e) = err {
            if e.1 == Fault::Local {
                if let Some(hash) = failed {
                    self.future.delay(hash, Instant::now());
                }
            }
            return Err(e);
        }
        // The rest of a cut batch follows only a part that reached the chain in full.
        #[cfg(feature = "pq-devnet")]
        if let Some(prev) = tail
            .first()
            .map(|(h, _)| (h.number.wrapping_sub(1), h.parent_hash))
        {
            if self.core.canonical_hash(prev.0) != Some(prev.1) {
                tail.clear();
            }
            return Ok((imported_count, tail));
        }
        Ok((imported_count, Vec::new()))
    }

    async fn on_headers(&mut self, peer: PeerId, origin: B256, headers: Vec<Header>) {
        if let Some(i) = self.inflights.remove(&peer) {
            self.record_ok(peer, Self::header_bytes(&headers), i.sent);
        }
        // no request asks more than this: a longer run is not an answer to ours
        if headers.len() as u64 > MAX_HEADERS_SERVE {
            return self.ban(peer, "answered more headers than asked");
        }
        let (number, head) = self.core.head();
        if let Some(first) = headers.first() {
            if first.hash() == origin
                && first.number == number
                && self.core.hist.read().is_head_sibling(first)
            {
                return self.ask_sibling_body(peer, first.clone());
            }
        }
        match headers.first().map(Header::hash) {
            None if origin != head && self.sibling_asks.holds(origin) => {
                return self.ask_another_for_sibling(origin);
            }
            None => {
                // not yet there, or our head is a block of ours that the network left (sealed, then the
                // round timed out and the next leader built on the block below it): ask from the committed
                // block for its branch; an answer that is all ours is the "not yet" case: the peer is only rested
                // (polled after the others, `best()`), it keeps its claims, its deferred wants and its body work
                let floor = self.fork_floor(number);
                if origin == head && floor < number {
                    return self.ask(peer, Origin::Number(floor), Stage::Fork(Vec::new()));
                }
                return self.set_aside(peer, "does not know our head yet", NOT_YET);
            }
            Some(h) if h != origin => return self.ban(peer, "answered from another block"),
            _ => {}
        }
        // a by-hash ask (a block a vote named) answered from a block off our chain: what follows it does
        // not extend ours, and the peer answered what we asked
        if origin != head && self.core.hist.read().number_of(origin).is_none() {
            return;
        }
        let all = &headers[1..];
        // a `NewBlock` may have moved the head while the request travelled
        let rest = &all[all.iter().take_while(|h| h.number <= number).count()..];
        if rest.is_empty() {
            if !all.is_empty() || origin != head {
                return;
            }
            // an empty continuation proves "caught up" only from a peer that advertises our head or a block
            // we already hold (its last announcement is older than a block another peer gave us first: geth
            // announces each block once, `eth/handler_eth.go`)
            let holds = |h: B256| h == head || self.core.hist.read().number_of(h).is_some();
            if self.known.get(&peer).is_none_or(|p| !holds(p.head)) {
                // it announced a head we do not have and serves nothing above ours: not imported yet, or
                // our head is a side block of its chain (a V1 fork of two sealers at one height); its
                // chain from below tells which
                let floor = self.fork_floor(number);
                if floor < number {
                    self.ask(peer, Origin::Number(floor), Stage::Fork(Vec::new()));
                } else {
                    self.set_aside(peer, "advertises a head it does not serve yet", NOT_YET);
                }
                return;
            }
            self.progress.confirmed.store(true, Ordering::Relaxed);
            self.pool.set_syncing(false);
            self.mark_verified(number);
            if self.txs.open() {
                eprintln!(
                    "chain: initial sync done at block {number}: taking transactions from peers ({} message(s) dropped before)",
                    self.txs.dropped
                );
            }
            return;
        }
        let linked = headers
            .windows(2)
            .all(|w| w[1].parent_hash == w[0].hash() && w[1].number == w[0].number + 1);
        if !linked {
            self.ban(peer, "headers do not link");
            return;
        }
        let top = rest[rest.len() - 1].number;
        if self.future.delayed(&rest[0], Instant::now()) {
            self.mark_linked(peer, top);
            return self.rest(peer);
        }
        self.batch = Some(BodyBatch::new(rest.to_vec(), peer));
        self.mark_linked(peer, top);
        self.dispatch_bodies();
    }

    async fn on_bodies(&mut self, peer: PeerId, bodies: Vec<BlockBody>) {
        match self.inflights.remove(&peer) {
            Some(Inflight {
                stage: Stage::Bodies(start),
                sent,
                ..
            }) => {
                self.record_ok(peer, Self::body_bytes(&bodies), sent);
                if bodies.is_empty() {
                    // the headers are not executed yet: a peer that does not hold their bodies may only be
                    // behind (pruned, anchored); the peer that sent them is at fault on its own empty answer.
                    // Once every peer asked has none, the supplier is judged on its own answer: while it
                    // serves a range it is waited for, an idle supplier is asked, and a supplier that is gone,
                    // set aside (it timed out) or cannot be asked loses the batch
                    let mut forged = None;
                    let mut judge = None;
                    if let Some(b) = self.batch.as_mut() {
                        b.release(&peer);
                        b.empty += 1;
                        if peer == b.supplier {
                            forged = Some(peer);
                        } else if b.empty >= MAX_BODY_PEERS && b.reserved_of(&b.supplier).is_none()
                        {
                            judge = Some(b.supplier);
                        }
                    }
                    if forged != Some(peer) {
                        self.set_aside(peer, "does not hold the batch bodies", NOT_YET);
                    }
                    if let Some(s) = judge {
                        let gone = !self.known.contains_key(&s)
                            || self.banned.get(&s).is_some_and(|t| *t > Instant::now());
                        if gone || (!self.inflights.contains_key(&s) && !self.ask_bodies(s)) {
                            forged = Some(s);
                        }
                    }
                    if let Some(s) = forged {
                        self.batch = None;
                        self.ban(s, "no peer holds the bodies of its headers");
                    }
                    self.kick();
                    return;
                }
                let mut bad = None;
                if let Some(b) = self.batch.as_mut() {
                    let end = b.reserved_of(&peer).map_or(start, |(_, e)| e);
                    b.release(&peer);
                    b.empty = 0;
                    bad = b.fill(peer, start, end, bodies).err();
                }
                if let Some(i) = bad {
                    self.ban(
                        peer,
                        &format!("body {i} of the batch does not match its header"),
                    );
                }
                self.import_ready(peer).await;
            }
            Some(Inflight {
                stage: Stage::Branch(h, got),
                sent,
                ..
            }) => {
                self.record_ok(peer, Self::body_bytes(&bodies), sent);
                self.on_branch_bodies(peer, h, got, bodies).await;
            }
            Some(Inflight {
                stage: Stage::Sibling(h),
                sent,
                ..
            }) => {
                self.record_ok(peer, Self::body_bytes(&bodies), sent);
                if !self.may_import(&h) {
                    return;
                }
                if bodies.is_empty() {
                    return self.ask_another_for_sibling(h.hash());
                }
                if let Some(b) = bodies.into_iter().next() {
                    #[cfg(feature = "pq-devnet")]
                    let wire_body = b.clone();
                    let body = to_body(b).0;
                    #[cfg(feature = "pq-devnet")]
                    if let Err((why, fault)) =
                        self.check_v06_branch_blocks(&[(h.as_ref().clone(), body.clone())])
                    {
                        if fault == Fault::Unknown {
                            return self.rest_unknown(peer, &why);
                        }
                        if fault == Fault::Early {
                            if !body_matches(&h, &wire_body) {
                                return self.ban(peer, "a sibling body that is not its header's");
                            }
                            let hash = h.hash();
                            let td = self.core.hist.read().td;
                            let nb = Box::new(xone_net::eth::NewBlock {
                                block: xone_net::eth::Block {
                                    header: (*h).clone(),
                                    transactions: wire_body.transactions,
                                    uncles: wire_body.uncles,
                                    withdrawals: wire_body.withdrawals,
                                    epoch_proof: wire_body.epoch_proof,
                                },
                                td,
                            });
                            self.sidecar_wait.hold(hash, peer, nb);
                            self.pq_note_v06_block(&peer, &h, false);
                            return;
                        }
                        return self.ban(peer, &why);
                    }
                    self.import_sibling(peer, *h, body).await;
                }
            }
            #[cfg(feature = "pq-devnet")]
            Some(Inflight {
                stage: Stage::ProofBody(hash),
                sent,
                ..
            }) => {
                self.record_ok(peer, Self::body_bytes(&bodies), sent);
                self.on_proof_body(peer, hash, bodies);
            }
            _ => {}
        }
    }

    /// The answer to a [`Stage::ProofHeaders`] ask: the headers after the end of the batch and of
    /// what the proof search holds, up to 4 epochs after the stopped block's epoch. They must start
    /// at the block asked for and link; the next tick looks for the committing block in them.
    #[cfg(feature = "pq-devnet")]
    fn on_proof_headers(&mut self, peer: PeerId, origin: B256, headers: Vec<Header>) {
        if let Some(i) = self.inflights.remove(&peer) {
            self.record_ok(peer, Self::header_bytes(&headers), i.sent);
        }
        if headers.len() as u64 > MAX_HEADERS_SERVE {
            return self.ban(peer, "answered more headers than asked");
        }
        let Some(first) = headers.first() else {
            // nothing after the end: it is asked again, until the search runs out of time
            return;
        };
        if first.hash() != origin {
            return self.ban(peer, "answered from another block");
        }
        let (Some(t), Some(b)) = (self.sidecar_wait.tail.as_mut(), self.batch.as_ref()) else {
            return;
        };
        let end = t.headers.last().or(b.headers.last());
        if end.map(Header::hash) != Some(origin) {
            return;
        }
        let linked = headers
            .windows(2)
            .all(|w| w[1].number == w[0].number + 1 && w[1].parent_hash == w[0].hash());
        if !linked || end.is_some_and(|e| first.number != e.number) {
            return self.ban(peer, "headers that do not link");
        }
        for h in headers.into_iter().skip(1) {
            if t.headers.last().is_some_and(|l| l.number > t.until) {
                break;
            }
            t.headers.push(h);
        }
    }

    /// The body of a block of the proof search that commits to an epoch proof: it must be its
    /// header's, or the peer is at fault.
    #[cfg(feature = "pq-devnet")]
    fn on_proof_body(&mut self, peer: PeerId, hash: B256, bodies: Vec<BlockBody>) {
        let header = self.sidecar_wait.tail.as_ref().and_then(|t| {
            (t.headers
                .iter()
                .chain(self.batch.iter().flat_map(|b| &b.headers)))
            .find(|h| h.hash() == hash)
            .cloned()
        });
        let (Some(header), Some(body)) = (header, bodies.into_iter().next()) else {
            return self.set_aside(peer, "does not hold the body of a block it sent", NOT_YET);
        };
        if !body_matches(&header, &body) {
            return self.ban(peer, "a proof block body that is not its header's");
        }
        if let Some(t) = self.sidecar_wait.tail.as_mut() {
            t.bodies.insert(hash, body);
        }
    }

    /// Asks `peer` for the body of the block `hash` of the proof search.
    #[cfg(feature = "pq-devnet")]
    fn ask_proof_body(&mut self, peer: PeerId, hash: B256) {
        if self.inflights.contains_key(&peer)
            || self.banned.get(&peer).is_some_and(|t| *t > Instant::now())
        {
            return;
        }
        let (id, wire) = self.rid(&peer);
        let msg = Message::GetBlockBodies {
            id: wire,
            hashes: vec![hash],
        };
        if self.peers.send(&peer, msg).is_ok() {
            let now = Instant::now();
            self.inflights.insert(
                peer,
                Inflight {
                    peer,
                    id,
                    stage: Stage::ProofBody(hash),
                    deadline: now + REQUEST_TIMEOUT,
                    sent: now,
                },
            );
        }
    }

    /// One debug event (off by default) for every announcement or delivery, with the peer and the clock.
    /// The `--debug.logslowblock` line is still written when that flag is set.
    fn log_receive(
        &self,
        how: &'static str,
        number: u64,
        hash: alloy_primitives::B256,
        peer: &PeerId,
    ) {
        // the first arrival of a block above the head, for `xone_head_block_received_timestamp_seconds`;
        // blocks at or below the head are not remembered, so old announcements take no room
        if number > self.core.head().0 {
            self.core
                .import_tallies
                .seen(hash, crate::observe::metrics::unix_ms());
        }
        tracing::debug!(
            target: "chain",
            how,
            number,
            %hash,
            peer = %short(peer),
            mono_ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX),
            "received"
        );
        if let Some(l) = slow::receive_line(
            self.core.slow_block,
            how,
            number,
            &hash.to_string(),
            &short(peer),
            self.started.elapsed(),
            SystemTime::now(),
        ) {
            eprintln!("{l}");
        }
    }

    /// a vote named a block we do not hold. Treat the sending peer as having
    /// announced that head and poll for the headers that follow ours, so the block is
    /// fetched from that peer instead of waiting for a later NewBlock.
    fn on_vote_block(&mut self, w: Want) {
        self.log_receive("BftVoteBlock", w.number, w.hash, &w.peer);
        if self.core.hist.read().number_of(w.hash).is_some() {
            return;
        }
        if let Some(p) = self.known.get_mut(&w.peer) {
            p.head = w.hash;
        }
        self.mark_claim(w.peer, w.number);
        self.progress.confirmed.store(false, Ordering::Relaxed);
        if is_sibling_vote(self.core.head().0, w.number) {
            // asked once: a block we hold as a side block (a push, an earlier fetch) or that a peer is already
            // bringing is not asked again for each vote that names it
            use xone_sync::chain::ChainRead;
            let asked = self.inflights.values().any(|i| match &i.stage {
                Stage::Headers(h) => *h == w.hash,
                Stage::Sibling(h) => h.hash() == w.hash,
                _ => false,
            });
            if !asked
                && self.core.chain.reader().header(w.hash).is_none()
                && self.inflights.contains_key(&w.peer)
            {
                // the peer answers one request at a time: `kick` asks for the sibling once the open request is
                // done (a vote that came while the connect-time header request was open was lost before)
                if self.deferred.len() < DEFERRED_WANTS
                    && !self.deferred.iter().any(|d| d.hash == w.hash)
                {
                    self.deferred.push(w);
                }
            } else if !asked
                && self.core.chain.reader().header(w.hash).is_none()
                && self.sibling_asks.admit(&w, Instant::now())
            {
                eprintln!(
                    "chain: Stage::Sibling: vote of {} names block {} {}, a sibling of our head; asking it by hash",
                    short(&w.peer),
                    w.number,
                    w.hash
                );
                self.ask(w.peer, Origin::Hash(w.hash), Stage::Headers(w.hash));
            }
        }
        self.kick();
    }

    fn drain_wants(&mut self) {
        for w in self.wants.take() {
            self.on_vote_block(w);
        }
    }

    async fn on_new_block(&mut self, peer: PeerId, nb: Box<xone_net::eth::NewBlock>) {
        if self.is_aside(&peer) {
            return;
        }
        self.log_receive(
            "NewBlock",
            nb.block.header.number,
            nb.block.header.hash(),
            &peer,
        );
        let rank = u64::try_from(nb.td).unwrap_or(u64::MAX);
        let h = nb.block.header;
        if let Some(p) = self.known.get_mut(&peer) {
            p.rank = p.rank.max(rank);
            p.head = h.hash();
            p.shown = p.head;
        }
        self.mark_claim(peer, h.number);
        if self.is_pos_head() {
            return;
        }
        let (number, head) = self.core.head();
        // a V2 sibling of the head (geth `handler_eth.go`, `keepsV2Head`): executed on the head's parent and stored
        // beside the head; the producer votes on it ([`Core::take_siblings`])
        if h.number == number && self.core.hist.read().is_head_sibling(&h) {
            if !self.may_import(&h) {
                return;
            }
            // kept for its sidecar: it comes back here once that is stored
            #[cfg(feature = "pq-devnet")]
            if self.sidecar_wait.block(h.hash()).is_some() {
                return;
            }
            let body = Body {
                transactions: nb.block.transactions.iter().map(from_wire).collect(),
                uncles: nb.block.uncles,
                withdrawals: nb
                    .block
                    .withdrawals
                    .map(|w| w.into_iter().map(|r| r.0).collect()),
                epoch_proof: nb.block.epoch_proof.map(|r| r.0),
            };
            #[cfg(feature = "pq-devnet")]
            if let Err((why, fault)) = self.check_v06_branch_blocks(&[(h.clone(), body.clone())]) {
                if fault == Fault::Early {
                    self.pq_note_v06_block(&peer, &h, true);
                    return self.set_aside(
                        peer,
                        &format!("sibling waits for its sidecar: {why}"),
                        NOT_YET,
                    );
                }
                return self.blame(peer, &why, fault);
            }
            let block = [(h.number, h.hash())];
            if let Some(Err(e)) = self.store_sibling(peer, h, body, true).await {
                let fault = import_fault(&self.core, &e, &block);
                self.blame_relayed(peer, block[0].1, &e.to_string(), fault);
            }
            return;
        }
        if h.number <= number {
            return;
        }
        if h.parent_hash == head && h.number == number + 1 {
            let hash = h.hash();
            // kept for its sidecar: it comes back here once that is stored
            #[cfg(feature = "pq-devnet")]
            if self.sidecar_wait.block(hash).is_some() {
                return;
            }
            let relay = (!self.core.spec.ethereum_rules).then(|| xone_net::eth::Block {
                header: h.clone(),
                transactions: nb.block.transactions.clone(),
                uncles: nb.block.uncles.clone(),
                withdrawals: nb.block.withdrawals.clone(),
                epoch_proof: nb.block.epoch_proof.clone(),
            });
            let body = Body {
                transactions: nb.block.transactions.iter().map(from_wire).collect(),
                uncles: nb.block.uncles,
                withdrawals: nb
                    .block
                    .withdrawals
                    .map(|w| w.into_iter().map(|r| r.0).collect()),
                epoch_proof: nb.block.epoch_proof.map(|r| r.0),
            };
            // a block dated ahead of our clock is kept for a retry when the import refuses it for that alone
            let spare = (h.timestamp > (self.clock)()).then(|| (h.clone(), body.clone(), peer));
            if let Err(e) = self.import(vec![(h, body)]).await {
                if let Some(s) = spare.filter(|_| e.1 != Fault::Sender) {
                    self.park_early(vec![s], true);
                }
                self.blame_relayed(peer, hash, &e.0, e.1);
                return;
            }
            // canonical `BroadcastBlock(block, true)` (`eth/fetcher/block_fetcher.go`, `eth/handler.go`): a
            // block that extends the head goes on whole to every peer that has not shown it
            if let Some(block) = relay.filter(|_| self.core.head().1 == hash) {
                let td = self.core.hist.read().td;
                let msg = Message::NewBlock(Box::new(xone_net::eth::NewBlock { block, td }));
                for p in relay_targets(&self.known, &peer, hash) {
                    let _ = self.peers.send(&p, msg.clone());
                }
            }
            return;
        }
        self.progress.confirmed.store(false, Ordering::Relaxed);
        self.kick();
    }

    /// Route a 0xe9 announcement or 0xeb body through the announce-and-fetch state, send the
    /// fetches it asks for, score a peer that served an invalid or unasked body, and hand a fetched
    /// vote or timeout to the consensus driver once, on the same path as a full one: the driver
    /// verifies it (hybrid where its epoch requires) before it counts or is relayed. Ignored
    /// before announce-and-fetch is on (`pq_advance_head`).
    #[cfg(feature = "pq-devnet")]
    fn pq_on_vote_gossip(&mut self, peer: &PeerId, code: u64, body: &[u8]) {
        if !self.peers.pq_announce_fetch() {
            return;
        }
        let Some(pq) = self.pq.as_mut() else {
            return;
        };
        let actions = pq.on_vote_gossip(peer, code, body);
        if let Some(offence) = actions.offence {
            self.peers.report(peer, offence);
        }
        for (to, code, body) in actions.send {
            let msg = Message::Opaque {
                code,
                item: xone_net::eth::Raw(body.into()),
            };
            let _ = self.peers.send(&to, msg);
        }
        let Some((bft_code, full)) = actions.deliver else {
            return;
        };
        if !self.peers.remember_bft_body(bft_code, &full) {
            return;
        }
        let Ok(m) = xone_net::eth::BftMessage::decode_body(bft_code, &full) else {
            return;
        };
        if let Some(tx) = &self.bft {
            let head = self.core.head().0;
            if !bft_far_ahead(&m, head, self.core.spec.xdpos.epoch)
                && self.bft_rate.allow(*peer, Instant::now())
            {
                forward_bft(tx, *peer, m, head, &mut self.bft_dropped);
            }
        }
    }

    /// Send the PQ gossip answers, disconnect peers that served a bad epoch proof, and cache any
    /// accepted peer epoch proof (`NodePqGossip::on_message_with` already cancels local prover work
    /// immediately upon accepting a `0xe8` proof).
    #[cfg(feature = "pq-devnet")]
    fn pq_apply(&mut self, actions: super::pq_gossip::PqActions) {
        if let Some(epoch) = actions.accepted_proof_epoch {
            if let Some(proof) = self.pq.as_ref().and_then(|pq| pq.pooled_proof(epoch)) {
                cache_pq_epoch_proof(&self.core, &proof);
                self.core
                    .v06
                    .note_verified_proof(epoch, proof.proof.clone());
                if let Some(pq) = self.pq.as_mut() {
                    pq.note_known_proof(&proof);
                }
            }
        }
        for (peer, code, body) in actions.send {
            let msg = Message::Opaque {
                code,
                item: xone_net::eth::Raw(body.into()),
            };
            let sent = self.peers.send(&peer, msg).is_ok();
            super::pq_gossip::count_epoch_proof_send(code, sent);
        }
        for peer in actions.disconnect {
            self.peers
                .disconnect(&peer, DisconnectReason::SubprotocolError);
        }
    }

    /// The WP v0.6 consensus checks of the head-extension path ([`Self::import_part`]) for blocks
    /// that arrive on the branch or sibling paths: the QC and seal signatures of the consensus
    /// sidecar, and a block-body epoch proof when the body carries one. Returns the sidecars of the
    /// blocks whose registry keys are fixed by a gap block of `blocks` itself: they are checked in
    /// [`Core::adopt_checked`], once that gap block is on the chain. The epoch proof is checked only
    /// when the roots of its epoch are recorded, as the head path does once those roots are on the chain.
    #[cfg(feature = "pq-devnet")]
    fn check_v06_branch_blocks(
        &mut self,
        blocks: &[(Header, Body)],
    ) -> Result<V06BranchChecks, (String, Fault)> {
        // a prefix that is already ours is skipped at adopt, and its sidecar may be pruned
        let ours = {
            let hist = self.core.hist.read();
            blocks
                .iter()
                .take_while(|(x, _)| hist.hash_at(x.number) == Some(x.hash()))
                .count()
        };
        let blocks = &blocks[ours..];
        let mut waiting = HashMap::new();
        let mut proofs = HashMap::new();
        let first = blocks.first().map_or(0, |(h, _)| h.number);
        let epoch_len = self.pq.as_ref().map_or(1, |pq| pq.epoch_len().max(1));
        for (i, (h, b)) in blocks.iter().enumerate() {
            if !self.core.spec.pq_v06_sidecar_block.is_active(h.number) {
                continue;
            }
            if h.extra_fields_v3().is_ok() {
                if self.pq_lacks_sidecar(h) {
                    // chunks that came before the block complete its sidecar
                    self.pq_use_early_chunks(h);
                }
                let raw = self.v06_sidecar(h)?;
                if !check_v06_sidecar(&self.core, h, &blocks[..i], Some(&raw[..]))? {
                    waiting.insert(h.hash(), raw);
                }
            }
            if let Some(raw) = b.epoch_proof.as_ref() {
                let ep = xone_net::pq_sidecar::BlockEpochProof::decode_body_item(raw)
                    .map_err(|e| (format!("block {}: {e}", h.number), Fault::Sender))?;
                // An epoch that ends on the branch has roots only on the branch: the recorded ones, if
                // any, are of the chain that the adoption drops. The check runs in the adoption, once
                // the last block of the epoch is on the chain ([`Core::adopt_checked`]).
                let end = ep
                    .epoch
                    .saturating_add(1)
                    .saturating_mul(epoch_len)
                    .saturating_sub(1);
                if self.pq.is_some() && end >= first {
                    proofs.insert(h.hash(), ep);
                    continue;
                }
                self.pq_body_proof_roots(h, &ep);
                let roots_known = self
                    .pq
                    .as_ref()
                    .is_some_and(|pq| pq.epoch_view().get(ep.epoch).is_some());
                if roots_known {
                    if let Some(pq) = self.pq.as_ref() {
                        pq.verify_or_skip_body_epoch_proof(&ep)
                            .map_err(|e| (format!("block {}: {e}", h.number), Fault::Sender))?;
                    }
                }
            }
        }
        Ok((waiting, proofs))
    }

    #[cfg(feature = "pq-devnet")]
    fn v06_sidecar(&self, header: &Header) -> Result<Bytes, (String, Fault)> {
        let epoch = header.number / self.core.spec.xdpos.epoch.max(1);
        let hash = header.hash();
        let fault = if self.pq_lacks_sidecar(header) {
            Fault::Early
        } else {
            Fault::Sender
        };
        self.pq
            .as_ref()
            .and_then(|pq| pq.gossip().sidecars().get(epoch, hash))
            .ok_or_else(|| {
                let n = header.number;
                (
                    format!("block {n}: missing WP v0.6 consensus sidecar for {hash}"),
                    fault,
                )
            })
    }

    /// Drain locally assembled WP v0.6 `ConsensusSidecarPayload` entries from `Core.v06` and
    /// originate them as `0xe5` (`SidecarChunk`) frames to connected PQ peers.
    #[cfg(feature = "pq-devnet")]
    fn pq_drain_local_sidecars(&mut self) -> usize {
        use xone_net::pq_sidecar::{SidecarChunk, MAX_SIDECAR_CHUNK_BYTES};

        if self.pq.is_none() {
            return 0;
        }
        let pending = self.core.v06.drain_local_sidecars();
        let mut originated = 0usize;
        for (epoch, sidecar) in pending {
            let encoded = match sidecar.encode() {
                Ok(encoded) => encoded,
                Err(error) => {
                    tracing::error!(
                        target: "pq_gossip",
                        epoch,
                        block_hash = %sidecar.block_hash,
                        qc_sigs = sidecar.qc_sigs.len(),
                        %error,
                        "a local consensus sidecar cannot be encoded and is not sent"
                    );
                    continue;
                }
            };
            let parts: Vec<&[u8]> = encoded.chunks(MAX_SIDECAR_CHUNK_BYTES).collect();
            let Ok(chunk_count) = u16::try_from(parts.len()) else {
                continue;
            };
            if chunk_count == 0 {
                continue;
            }
            let mut ok = true;
            for (idx, part) in parts.into_iter().enumerate() {
                let Ok(chunk_index) = u16::try_from(idx) else {
                    ok = false;
                    break;
                };
                let chunk = SidecarChunk {
                    epoch,
                    block_hash: sidecar.block_hash,
                    scheme_id: 1,
                    chunk_index,
                    chunk_count,
                    payload: alloy_primitives::Bytes::copy_from_slice(part),
                };
                if let Some(pq) = self.pq.as_mut() {
                    match pq.originate_sidecar(&chunk) {
                        Ok(actions) => self.pq_apply(actions),
                        Err(e) => {
                            tracing::debug!(
                                target: "pq_gossip",
                                epoch,
                                block_hash = %sidecar.block_hash,
                                error = %e,
                                "failed to originate WP v0.6 consensus sidecar over 0xe5"
                            );
                            ok = false;
                            break;
                        }
                    }
                }
            }
            if ok {
                // a peer that missed the push asks for it over 0xec
                self.peers
                    .cache_pq_sidecar(epoch, sidecar.block_hash, 1, encoded);
                originated += 1;
            }
        }
        originated
    }

    /// Remember a received hash-referenced `SyncInfoRef` until its certificates are fetched.
    #[cfg(feature = "pq-devnet")]
    fn pq_remember_sync_ref(&mut self, peer: PeerId, info: xone_primitives::SyncInfoRef) {
        if self.pq.is_none() {
            return;
        }
        keep_sync_ref(&mut self.pq_sync_refs, peer, info);
        self.pq_try_apply_sync_refs();
    }

    /// Masternodes, timeout keys, candidate count, certificate threshold and registry epoch index
    /// of a TC's epoch.
    #[cfg(feature = "pq-devnet")]
    /// Timeout-committee facts for a TC of `round` with `gap_number`, from the follower's history:
    /// the masternodes of the epoch switch at or before `round`, the gap snapshot candidates, the
    /// timeout keys of `gap_number`, and the certificate threshold.
    #[cfg(feature = "pq-devnet")]
    fn pq_tc_committee(&self, round: u64, gap_number: u64) -> Option<TcCommittee> {
        use xone_primitives::pq_registry::Role;
        let h = self.core.hist.read();
        let w = h
            .switches
            .iter()
            .rev()
            .find(|w| w.round <= round)
            .or_else(|| h.switches.last())?;
        let masternodes = h.switch_masternodes(w);
        let keys = h.pq_keys(Role::Timeout, gap_number)?.clone();
        // without them no signature is checked, so a failure would say nothing about the sender
        let candidates = h.pool(w.number).ok()?.candidates.len();
        if masternodes.is_empty() || candidates == 0 {
            return None;
        }
        let threshold = self
            .core
            .spec
            .xdpos
            .v2
            .as_ref()
            .and_then(|v| v.config_at_round(round))
            .map(|c| c.cert_threshold)?;
        let index = xone_primitives::pq_registry::epoch_index(w.number, self.core.spec.xdpos.epoch);
        Some((masternodes, keys, candidates, threshold, index))
    }

    /// The verdict on a certificate of `round` and `gap` whose signatures do not verify. While the
    /// switch block of its epoch is not imported, the masternodes used are those of an older epoch.
    #[cfg(feature = "pq-devnet")]
    fn pq_judge_failed_cert(&self, round: u64, gap: u64) -> Judged {
        let x = &self.core.spec.xdpos;
        let h = self.core.hist.read();
        let own = h.switches.iter().rev().find(|w| w.round <= round);
        let own_gap = own.and_then(|w| {
            xone_consensus::v2::gap_snapshot::gap_number(w.number, x.epoch, x.gap).ok()
        });
        if own_gap.is_some_and(|own| own >= gap) {
            Judged::Invalid
        } else {
            Judged::Unknown
        }
    }

    /// Verify an inbound ephemeral TC sidecar cryptographically. One that was verified before is not
    /// checked again (`xone-net` matched its hash to its signatures), and one over the peer's
    /// [`TC_CHECKS_PER_PEER_SEC`] is not checked at all.
    #[cfg(feature = "pq-devnet")]
    fn pq_on_tc_sidecar(&mut self, peer: PeerId, body: &[u8]) -> Judged {
        let Ok(tc) = xone_net::pq_sidecar::TcSidecarPayload::decode(body) else {
            return Judged::Invalid;
        };
        let (round, gap, tc_hash) = (tc.round, tc.gap_number, tc.tc_hash);
        let cert = xone_primitives::TimeoutCert {
            round,
            signatures: tc.tc_sigs,
            gap_number: gap,
        };
        let known = |pq: &super::pq_gossip::NodePqGossip| pq.has_verified_tc(round, tc_hash);
        if self.pq.as_ref().is_some_and(known) {
            if xone_primitives::compute_tc_sigs_root(round, gap, &cert.signatures) != tc_hash {
                return Judged::Invalid;
            }
            self.pq_hold_sidecar_tc(cert);
            return Judged::Valid;
        }
        let committee = self.pq_tc_committee(round, gap);
        let now = Instant::now();
        if committee.is_some() && !self.tc_rate.allow_up_to(TC_CHECKS_PER_PEER_SEC, peer, now) {
            return Judged::Unknown;
        }
        let on_failure = match committee {
            Some(_) => self.pq_judge_failed_cert(round, gap),
            None => Judged::Unknown,
        };
        let spec = self.core.spec.clone();
        let Some(pq) = self.pq.as_mut() else {
            return Judged::Unknown;
        };
        let taken = pq.on_ephemeral_tc_sidecar(body, |round, gap, bitmap, sigs| {
            let Some((masternodes, keys, candidates, threshold, epoch_index)) = &committee else {
                // fail closed: without the epoch's timeout keys nothing is verified
                return false;
            };
            let ctx = super::pq_gossip::TcSidecarVerifyCtx {
                spec: &spec,
                keys,
                masternodes,
                snapshot_candidates: *candidates,
                threshold: *threshold,
                epoch_index: *epoch_index,
            };
            super::pq_gossip::verify_tc_sidecar_sigs(&ctx, round, gap, bitmap, sigs)
        });
        match taken {
            Ok(_) => {
                self.pq_hold_sidecar_tc(cert);
                Judged::Valid
            }
            Err(xone_net::pq_sidecar::TcSidecarError::VerificationFailed) => on_failure,
            // its bitmap, count or commitment is wrong, whatever the keys are
            Err(_) => Judged::Invalid,
        }
    }

    /// After the WP v0.6 sidecar fork, hold the TC of a verified TC sidecar under its certificate
    /// hash, so a `SyncInfoRef` naming that hash resolves without a fetch. It sits only in the
    /// bounded in-memory certificate cache, like a fetched TC: never in `SidecarStore`, never in
    /// an epoch proof. Before the fork the sidecar is verified and dropped, as before.
    #[cfg(feature = "pq-devnet")]
    fn pq_hold_sidecar_tc(&mut self, tc: xone_primitives::TimeoutCert) {
        if !self.peers.pq_v06_sync_info() {
            return;
        }
        let key = (
            xone_net::pq_sidecar::CertKind::Tc,
            xone_primitives::timeout_cert_hash(&tc),
        );
        self.pq_remember_fetched_cert(key, alloy_rlp::encode(&tc).into());
        self.pq_try_apply_sync_refs();
    }

    /// The certificate held for `(kind, hash)`: fetched, from a TC sidecar, or cached for
    /// serving. The zero hash names the blank certificate (empty bytes).
    #[cfg(feature = "pq-devnet")]
    fn pq_held_cert(
        &self,
        kind: xone_net::pq_sidecar::CertKind,
        hash: B256,
    ) -> Option<alloy_primitives::Bytes> {
        if hash.is_zero() {
            return Some(alloy_primitives::Bytes::new());
        }
        self.pq_fetched_certs
            .get(&(kind, hash))
            .cloned()
            .or_else(|| self.peers.pq_cached_cert(kind, hash))
    }

    /// Handle a hash-validated `CertByHashMsg` response: decode the QC or TC, verify it
    /// cryptographically, cache it for `GetCertByHash` serving, and apply it to pending
    /// `SyncInfoRef` messages. A certificate that does not verify is never cached; it disconnects
    /// the peer unless this node cannot judge it yet.
    #[cfg(feature = "pq-devnet")]
    fn pq_on_cert_response(&mut self, peer: &PeerId, body: &[u8]) {
        use alloy_rlp::Decodable;
        use xone_net::pq_sidecar::CertKind;
        let Ok(msg) = xone_net::pq_sidecar::CertByHashMsg::decode(body) else {
            return;
        };
        let Some(payload) = msg.payload else {
            return;
        };
        let mut raw = payload.as_ref();
        let judged = match msg.kind {
            CertKind::Qc => match <xone_primitives::QuorumCert as Decodable>::decode(&mut raw) {
                Ok(qc) if raw.is_empty() => self.pq_verify_fetched_qc(&qc),
                _ => Judged::Invalid,
            },
            CertKind::Tc => match <xone_primitives::TimeoutCert as Decodable>::decode(&mut raw) {
                Ok(tc) if raw.is_empty() => self.pq_verify_fetched_tc(&tc),
                _ => Judged::Invalid,
            },
        };
        if judged != Judged::Valid {
            tracing::debug!(target: "chain", peer = %short(peer), kind = ?msg.kind, ?judged, "fetched SyncInfo certificate refused");
            if judged == Judged::Invalid {
                self.peers
                    .disconnect(peer, xone_net::rlpx::DisconnectReason::SubprotocolError);
            }
            return;
        }
        self.peers
            .cache_cert_for_sync_info(msg.kind, msg.cert_hash, payload.clone());
        self.pq_remember_fetched_cert((msg.kind, msg.cert_hash), payload);
        self.pq_try_apply_sync_refs();
    }

    /// Keep a fetched certificate, evicting the oldest inserted entry first (FIFO) once 64 are
    /// held. A certificate already held is refreshed in place and keeps its position.
    #[cfg(feature = "pq-devnet")]
    fn pq_remember_fetched_cert(
        &mut self,
        key: (xone_net::pq_sidecar::CertKind, B256),
        payload: alloy_primitives::Bytes,
    ) {
        if let Some(existing) = self.pq_fetched_certs.get_mut(&key) {
            *existing = payload;
            return;
        }
        while self.pq_fetched_certs.len() >= 64
            || self
                .pq_fetched_certs
                .values()
                .map(|b| b.len())
                .sum::<usize>()
                + payload.len()
                > xone_net::pq_sidecar::MAX_CERT_CACHE_BYTES
        {
            let Some(oldest) = self.pq_fetched_cert_order.pop_front() else {
                break;
            };
            self.pq_fetched_certs.remove(&oldest);
        }
        self.pq_fetched_cert_order.push_back(key);
        self.pq_fetched_certs.insert(key, payload);
    }

    /// Cryptographic check of a QC fetched by hash against the vote keys and masternodes of its
    /// epoch, as consensus checks a `QuorumCert` (`hybrid::verify_qc`). The blank bootstrap QC
    /// (all zero, no signature) passes unverified. [`Judged::Unknown`] when the epoch's vote keys, the
    /// masternodes or the V2 config cannot be resolved.
    #[cfg(feature = "pq-devnet")]
    fn pq_verify_fetched_qc(&self, qc: &xone_primitives::QuorumCert) -> Judged {
        use xone_consensus::v2::hybrid::Family;
        use xone_primitives::pq_registry::Role;
        let info = &qc.proposed_block_info;
        if qc.signatures.is_empty()
            && qc.gap_number == 0
            && info.hash.is_zero()
            && info.round == 0
            && info.number == 0
        {
            return Judged::Valid;
        }
        let (masternodes, keys, epoch_index) = {
            let h = self.core.hist.read();
            let Some(w) = h
                .switches
                .iter()
                .rev()
                .find(|w| w.round <= info.round)
                .or_else(|| h.switches.last())
            else {
                return Judged::Unknown;
            };
            let Some(keys) = h.pq_keys(Role::Vote, qc.gap_number) else {
                return Judged::Unknown;
            };
            let index =
                xone_primitives::pq_registry::epoch_index(w.number, self.core.spec.xdpos.epoch);
            (h.switch_masternodes(w), keys.clone(), index)
        };
        if masternodes.is_empty() {
            return Judged::Unknown;
        }
        let Some(threshold) = self
            .core
            .spec
            .xdpos
            .v2
            .as_ref()
            .and_then(|v| v.config_at_round(info.round))
            .map(|c| c.cert_threshold)
        else {
            return Judged::Unknown;
        };
        let family = Family::of_epoch(&self.core.spec, epoch_index);
        let ok = xone_consensus::v2::hybrid::verify_qc(
            &self.core.spec,
            family,
            &keys,
            qc,
            &masternodes,
            threshold,
        )
        .is_ok();
        if ok {
            Judged::Valid
        } else {
            self.pq_judge_failed_cert(info.round, qc.gap_number)
        }
    }

    /// Cryptographic check of a TC fetched by hash against its epoch's timeout keys.
    #[cfg(feature = "pq-devnet")]
    fn pq_verify_fetched_tc(&self, tc: &xone_primitives::TimeoutCert) -> Judged {
        use xone_consensus::v2::hybrid::Family;
        if xone_consensus::v2::cert::is_blank_tc(tc) {
            return Judged::Valid;
        }
        let Some((masternodes, keys, candidates, threshold, epoch_index)) =
            self.pq_tc_committee(tc.round, tc.gap_number)
        else {
            return Judged::Unknown;
        };
        let ctx = xone_consensus::v2::cert::TcContext {
            snapshot_candidates: candidates,
            masternodes: &masternodes,
            threshold,
        };
        let family = Family::of_epoch(&self.core.spec, epoch_index);
        if xone_consensus::v2::hybrid::verify_tc(&self.core.spec, family, &keys, tc, &ctx).is_ok() {
            Judged::Valid
        } else {
            self.pq_judge_failed_cert(tc.round, tc.gap_number)
        }
    }

    /// Rebuild every pending `SyncInfoRef` whose QC and TC are now held, and hand the full
    /// `SyncInfo` to the BFT intake, where it is verified like any inline `SyncInfo`.
    #[cfg(feature = "pq-devnet")]
    fn pq_try_apply_sync_refs(&mut self) {
        use alloy_rlp::Decodable;
        use xone_net::pq_sidecar::CertKind;
        let pending = std::mem::take(&mut self.pq_sync_refs);
        for (peer, r) in pending {
            let (Some(qc_bytes), Some(tc_bytes)) = (
                self.pq_held_cert(CertKind::Qc, r.highest_qc_hash),
                self.pq_held_cert(CertKind::Tc, r.highest_tc_hash),
            ) else {
                self.pq_sync_refs.push_back((peer, r));
                continue;
            };
            let Ok(qc) = <xone_primitives::QuorumCert as Decodable>::decode(&mut qc_bytes.as_ref())
            else {
                continue;
            };
            let tc = if tc_bytes.is_empty() {
                xone_primitives::TimeoutCert {
                    round: 0,
                    signatures: Vec::new(),
                    gap_number: 0,
                }
            } else {
                match <xone_primitives::TimeoutCert as Decodable>::decode(&mut tc_bytes.as_ref()) {
                    Ok(tc) => tc,
                    Err(_) => continue,
                }
            };
            let m = BftMessage::SyncInfo(xone_primitives::SyncInfo {
                highest_quorum_cert: qc,
                highest_timeout_cert: tc,
            });
            if let Some(tx) = &self.bft {
                let head = self.core.head().0;
                if !bft_far_ahead(&m, head, self.core.spec.xdpos.epoch) {
                    forward_bft(tx, peer, m, head, &mut self.bft_dropped);
                }
            }
        }
    }

    /// Note a v0.6 block received from `from`: when its consensus sidecar is not held complete,
    /// `SidecarAvailability` requests it over `0xec` and tracks timeout, fallback and withholding.
    /// `announced` is true for a block `from` sent (`NewBlock`), false for a body it served in sync.
    #[cfg(feature = "pq-devnet")]
    fn pq_note_v06_block(
        &mut self,
        from: &PeerId,
        header: &xone_primitives::Header,
        announced: bool,
    ) {
        if self.pq.is_none() || !self.core.spec.pq_v06_sidecar_block.is_active(header.number) {
            return;
        }
        let Ok(extra) = header.extra_fields_v3() else {
            return;
        };
        let epoch = header.number / self.core.spec.xdpos.epoch.max(1);
        let hash = header.hash();
        let check = self.pq_sidecar_check(epoch, hash, header, &extra);
        let actions = self
            .peers
            .on_pq_v06_block(epoch, hash, from, announced, check);
        self.pq_report_sidecar_actions(&actions);
    }

    /// Whether `header` is a WP v0.6 block whose consensus sidecar is not stored.
    #[cfg(feature = "pq-devnet")]
    fn pq_lacks_sidecar(&self, header: &Header) -> bool {
        let epoch = header.number / self.core.spec.xdpos.epoch.max(1);
        self.core.spec.pq_v06_sidecar_block.is_active(header.number)
            && header.extra_fields_v3().is_ok()
            && self.pq.as_ref().is_some_and(|pq| {
                let hash = header.hash();
                pq.gossip().sidecars().get(epoch, hash).is_none()
            })
    }

    /// Serve a retained sidecar of any block whose header is known, imported or still waiting to
    /// be (the tip of a halted round and its siblings included), once it matches the commitment
    /// in that header. 5150 halted at the epoch-switch block 92,891 because the tip was not served.
    #[cfg(feature = "pq-devnet")]
    fn pq_serve_retained_sidecar(&self, request: xone_net::peers::RetainedSidecarRequest) {
        let Some(pq) = &self.pq else {
            return;
        };
        self.peers.answer_retained_sidecar(request, |epoch, hash| {
            let spec = &self.core.spec;
            let header = self
                .core
                .chain
                .reader()
                .header(hash)
                .or_else(|| self.pq_awaited_header(hash));
            let served = header
                .filter(|h| {
                    spec.pq_v06_sidecar_block.is_active(h.number)
                        && h.number / spec.xdpos.epoch.max(1) == epoch
                })
                .and_then(|header| {
                    let extra = header.extra_fields_v3().ok()?;
                    let (scheme, payload) = pq.gossip().sidecars().get_with_scheme(epoch, hash)?;
                    sidecar_matches(&header, &extra, &payload).then_some((scheme, payload))
                });
            if served.is_none() {
                tracing::debug!(target: "pq_gossip", epoch, %hash, "0xec: no verified sidecar held");
            }
            served
        });
    }

    /// A `NewBlock` arrived. One that extends our head and lacks its sidecar is kept, chunks that
    /// came before it are used, and a sidecar still missing is asked for. A body that is not the
    /// header's is refused first, so that it cannot take the place of the right copy.
    #[cfg(feature = "pq-devnet")]
    fn pq_await_sidecar(&mut self, peer: &PeerId, nb: &xone_net::eth::NewBlock) {
        let h = &nb.block.header;
        let (number, head) = self.core.head();
        {
            let hist = self.core.hist.read();
            self.sidecar_wait.blocks.retain(|b| {
                let bh = &b.2.block.header;
                bh.number > number || (bh.number == number && hist.is_head_sibling(bh))
            });
        }
        let extends = h.parent_hash == head && h.number == number + 1;
        let sibling = h.number == number && self.core.hist.read().is_head_sibling(h);
        let hold = (extends || sibling)
            && !self.is_aside(peer)
            && self.may_import(h)
            && self.pq_lacks_sidecar(h);
        if hold {
            let body = BlockBody {
                transactions: nb.block.transactions.clone(),
                uncles: nb.block.uncles.clone(),
                withdrawals: nb.block.withdrawals.clone(),
                epoch_proof: nb.block.epoch_proof.clone(),
            };
            if !body_matches(h, &body) {
                self.ban(*peer, "a NewBlock body that is not its header's");
                return;
            }
            let hash = h.hash();
            self.sidecar_wait.hold(hash, *peer, Box::new(nb.clone()));
            if self.pq_use_early_chunks(h) {
                self.sidecar_wait.take(hash);
            }
        }
        self.pq_note_v06_block(peer, h, true);
    }

    /// The header of a block that is not imported and waits for its sidecar.
    #[cfg(feature = "pq-devnet")]
    fn pq_awaited_header(&self, hash: B256) -> Option<Header> {
        if let Some(nb) = self.sidecar_wait.block(hash) {
            return Some(nb.block.header.clone());
        }
        let b = self.batch.as_ref()?;
        let window = b.headers.iter().skip(b.next).take(SIDECAR_BATCH);
        window.into_iter().find(|h| h.hash() == hash).cloned()
    }

    /// Feeds the chunks that came before `header`; `true` once its sidecar is stored.
    #[cfg(feature = "pq-devnet")]
    fn pq_use_early_chunks(&mut self, header: &Header) -> bool {
        let hash = header.hash();
        let (ours, rest): (std::collections::VecDeque<_>, _) =
            std::mem::take(&mut self.sidecar_wait.early)
                .into_iter()
                .partition(|e| e.1 == hash);
        self.sidecar_wait.early = rest;
        ours.iter()
            .any(|(peer, _, frame)| self.pq_take_awaited_chunk(peer, frame, header))
    }

    /// Stores one chunk for a block that waits for it; `true` once the sidecar is complete and is
    /// the one the header commits to. The signatures are not verified yet, so it is served and
    /// relayed only after the import ([`Self::pq_share_imported_sidecars`]).
    #[cfg(feature = "pq-devnet")]
    fn pq_take_awaited_chunk(&mut self, peer: &PeerId, frame: &[u8], header: &Header) -> bool {
        use xone_net::pq_sidecar::SidecarChunk;
        use xone_net::pq_sidecar_avail::SidecarCheck;
        let epoch = header.number / self.core.spec.xdpos.epoch.max(1);
        let (Ok(chunk), Ok(extra)) = (SidecarChunk::decode(frame), header.extra_fields_v3()) else {
            return false;
        };
        let hash = chunk.block_hash;
        if chunk.epoch != epoch || hash != header.hash() {
            return false;
        }
        let Some(pq) = self.pq.as_mut() else {
            return false;
        };
        let scheme_id = chunk.scheme_id;
        if let Some(Err(
            err @ (xone_net::pq_sidecar::SidecarError::BudgetExceeded
            | xone_net::pq_sidecar::SidecarError::StoreFull),
        )) = pq.gossip_mut().store_awaited_sidecar(peer, chunk)
        {
            tracing::warn!(
                target: "chain",
                peer = %peer,
                epoch,
                block = %hash,
                error = %err,
                "WP v0.6 awaited sidecar rejected by sidecar store"
            );
        }
        let store = pq.gossip_mut().sidecars_mut();
        let settled = store.settle(epoch, hash, |raw| sidecar_matches(header, &extra, raw));
        let Some(ok) = settled else {
            return false;
        };
        if ok {
            if let Some(payload) = store
                .get(epoch, hash)
                .and_then(|raw| xone_net::pq_sidecar::ConsensusSidecarPayload::decode(&raw).ok())
            {
                self.core.v06.record_settled_qc_sigs(hash, payload.qc_sigs);
            }
        }
        let check = if ok {
            SidecarCheck::Valid
        } else {
            SidecarCheck::Invalid
        };
        let actions = self.peers.on_pq_sidecar_complete(hash, check, Some(peer));
        self.pq_report_sidecar_actions(&actions);
        let ready = &mut self.sidecar_wait.ready;
        if ok && !ready.iter().any(|r| r.2 == hash) {
            if ready.len() >= SIDECAR_READY {
                ready.pop_front();
            }
            ready.push_back((*peer, header.number, hash, scheme_id));
        }
        ok
    }

    /// Relays the awaited sidecars whose blocks are imported now, and serves them over 0xec.
    #[cfg(feature = "pq-devnet")]
    fn pq_share_imported_sidecars(&mut self) {
        let head = self.core.head().0;
        for (from, number, hash, scheme_id) in std::mem::take(&mut self.sidecar_wait.ready) {
            if number > head {
                self.sidecar_wait
                    .ready
                    .push_back((from, number, hash, scheme_id));
                continue;
            }
            let canonical = self.core.canonical_hash(number) == Some(hash);
            let head_sibling = !canonical
                && number == head
                && self
                    .core
                    .chain
                    .reader()
                    .header(hash)
                    .is_some_and(|h| self.core.hist.read().is_head_sibling(&h));
            if !canonical && !head_sibling {
                continue;
            }
            let epoch = number / self.core.spec.xdpos.epoch.max(1);
            let Some(pq) = self.pq.as_mut() else {
                return;
            };
            let Some(p) = pq.gossip().sidecars().get(epoch, hash) else {
                continue;
            };
            let chunks = xone_net::pq_sidecar_avail::chunk_sidecar(epoch, hash, scheme_id, &p)
                .unwrap_or_default();
            let send = pq.gossip_mut().relay_sidecar(&from, &chunks);
            self.pq_apply(super::pq_gossip::PqActions {
                send,
                ..Default::default()
            });
            self.peers.cache_pq_sidecar(epoch, hash, scheme_id, p);
        }
    }

    /// Takes a 0xe5 chunk of a block we have not imported: `false` when it is anything else. One
    /// that completes the sidecar of a waiting block lets that block be imported; one for a block
    /// not seen yet is kept for a while, since the two arrive in either order.
    #[cfg(feature = "pq-devnet")]
    async fn pq_on_awaited_sidecar(
        &mut self,
        peer: PeerId,
        code: u64,
        frame: &alloy_primitives::Bytes,
    ) -> bool {
        if code != xone_net::pq_sidecar::SIDECAR_CODE || self.pq.is_none() {
            return false;
        }
        let Ok(chunk) = xone_net::pq_sidecar::SidecarChunk::decode(frame) else {
            return false;
        };
        let hash = chunk.block_hash;
        if self.core.chain.reader().header(hash).is_some() {
            return false;
        }
        self.pq_ingest_attestation_sidecar(peer, frame);
        let Some(header) = self.pq_awaited_header(hash) else {
            // a peer set aside (a branch's supplier, or a slow one) still answers the sidecar
            // requests of a branch: its chunks are checked against the header when used
            let asked = self.sidecar_wait.branch.iter().any(|b| b.1 == hash);
            if !self.is_aside(&peer) || asked {
                self.sidecar_wait.keep_early(peer, hash, frame.clone());
            }
            return true;
        };
        if self.pq_take_awaited_chunk(&peer, frame, &header) {
            if let Some((from, nb)) = self.sidecar_wait.take(hash) {
                self.on_new_block(from, nb).await;
            }
            if self.batch.is_some() {
                self.import_ready(peer).await;
            }
        }
        true
    }

    /// The first filled slot of the body batch whose block lacks its sidecar, `usize::MAX` when
    /// none does. The sidecars from there on are asked for, a few at a time.
    #[cfg(feature = "pq-devnet")]
    fn pq_batch_stop(&mut self) -> usize {
        let head = self.core.head().0;
        let (stop, missing) = loop {
            let Some(b) = self.batch.as_ref() else {
                return usize::MAX;
            };
            let lacks = |i: &usize| {
                b.headers[*i].number > head
                    && b.got[*i].is_some()
                    && self.pq_lacks_sidecar(&b.headers[*i])
                    && !self.sidecar_wait.proven.contains(&b.headers[*i].hash())
            };
            let end = (b.next..b.headers.len())
                .find(|&i| b.got[i].is_none())
                .unwrap_or(b.headers.len());
            let Some(stop) = (b.next..end).find(lacks) else {
                if let Some(b) = self.batch.as_mut() {
                    b.stopped = None;
                }
                return usize::MAX;
            };
            let mut missing: Vec<_> = (stop..end.min(stop + SIDECAR_BATCH))
                .filter(lacks)
                .map(|i| (i, b.headers[i].clone(), b.from[i].unwrap_or(b.supplier)))
                .collect();
            missing.retain(|(_, h, _)| !self.pq_use_early_chunks(h));
            // the first one's chunks were here already: look for the next stop
            if missing.first().is_some_and(|m| m.0 == stop) {
                break (stop, missing);
            }
        };
        let Some((_, first, _)) = missing.first() else {
            return stop;
        };
        let (now, hash) = (Instant::now(), first.hash());
        if let Some(b) = self.batch.as_mut() {
            if b.stopped.is_none_or(|s| s.0 != hash) {
                b.stopped = Some((hash, now));
            }
        }
        if self.sidecar_wait.unserved.is_none_or(|s| s.0 != hash) {
            self.sidecar_wait.unserved = Some((hash, now));
        }
        let due = |t: Instant| now.duration_since(t) >= SIDECAR_BATCH_EVERY;
        if self.sidecar_wait.asked.is_none_or(due) {
            self.sidecar_wait.asked = Some(now);
            for (_, h, from) in &missing {
                self.pq_note_v06_block(from, h, false);
            }
        }
        stop
    }

    /// Each second: asks for the next sidecars of a stopped body batch. One that waited too long is
    /// dropped and its supplier set aside, longer each time in a row, so another peer's chain gets a
    /// turn.
    #[cfg(feature = "pq-devnet")]
    async fn pq_batch_sidecar_tick(&mut self) {
        let Some((supplier, Some((_, since)))) =
            self.batch.as_ref().map(|b| (b.supplier, b.stopped))
        else {
            return;
        };
        if since.elapsed() >= SIDECAR_BATCH_WAIT {
            let proof_due = (self.sidecar_wait.unserved)
                .is_some_and(|(_, t)| t.elapsed() >= SIDECAR_PROOF_AFTER);
            if proof_due {
                match self.pq_prove_stopped_epoch() {
                    Err(Unproved::Asked) => return,
                    Ok(line) => {
                        tracing::warn!(target: "chain", "{line}");
                        eprintln!("chain: {line}");
                        self.import_ready(supplier).await;
                        return;
                    }
                    Err(Unproved::Not(why)) => tracing::warn!(
                        target: "chain",
                        "a block without its WP v0.6 sidecar keeps waiting, its epoch proof is not used: {why}"
                    ),
                }
            }
            self.sidecar_wait.tail = None;
            self.batch = None;
            let rest = self.sidecar_wait.rest_after_failure(supplier);
            self.set_aside(supplier, "no peer served a sidecar of its blocks", rest);
            self.publish_mark();
            return;
        }
        self.import_ready(supplier).await;
    }

    /// WP v0.6 rule 5 (`spec/consensus/pq-v06-sidecar-availability.md`, section 6): the block the
    /// body batch stopped at has no sidecar on any peer, so its epoch imports against the committed
    /// Option B proof of that epoch. A later block, at most 4 epochs after the epoch, must commit to
    /// it (non-zero `epochProofHash` equal to keccak256 of the proof in its body; a proof of
    /// another epoch is passed over), and the proof must verify under roots computed here: the
    /// headers root and signer bitmaps of the epoch's blocks (ours below the stop, the batch's from
    /// it), `pqKeysRoot[epoch]` from our state and 2/3+1 of the epoch's masternodes. Then the
    /// epoch's blocks of the batch from the stop on import without their sidecars; the line to log,
    /// else why not. The committing block is looked for in the batch, then in the headers after it
    /// that the batch's supplier is asked for ([`ProofTail`]), page by page, and the body of each
    /// block that commits to a proof; `Unproved::Asked` while that goes on.
    #[cfg(feature = "pq-devnet")]
    fn pq_prove_stopped_epoch(&mut self) -> Result<String, Unproved> {
        use xone_consensus::v2::pq_epoch_prover::{compute_headers_root, supermajority_quorum};
        let no = |why: &str| Unproved::Not(why.to_string());
        let len = self
            .pq
            .as_ref()
            .ok_or(no("no WP v0.6 store"))?
            .epoch_len()
            .max(1);
        let b = self.batch.as_ref().ok_or(no("no body batch"))?;
        let hash = b.stopped.ok_or(no("the batch is not stopped"))?.0;
        let i0 = (b.headers.iter().position(|h| h.hash() == hash)).ok_or(no("no stopped block"))?;
        let h0 = &b.headers[i0];
        let (n0, epoch) = (h0.number, h0.number / len);
        let (first, last) = (epoch * len, epoch * len + len - 1);
        let (head, head_hash) = self.core.head();
        if n0 != head + 1 || h0.parent_hash != head_hash {
            return Err(Unproved::Not(format!(
                "block {n0} does not link to our head"
            )));
        }
        let tail = &mut self.sidecar_wait.tail;
        if tail.as_ref().is_none_or(|t| t.stopped != hash) {
            *tail = Some(ProofTail {
                stopped: hash,
                since: Instant::now(),
                until: last + 4 * len,
                headers: Vec::new(),
                bodies: HashMap::new(),
            });
        }
        let tail = tail.as_ref().ok_or(no("no proof search"))?;
        let mut found = None;
        let mut need = None;
        let mut beyond = false;
        let after = b.headers.iter().zip(&b.got).skip(i0 + 1);
        let fetched = tail.headers.iter().map(|h| (h, None, true));
        for (h, body, past) in after.map(|(h, g)| (h, g.as_ref(), false)).chain(fetched) {
            if h.number <= last {
                continue;
            }
            if h.number > tail.until {
                beyond = true;
                break;
            }
            let Some(c) = h.epoch_proof_hash.filter(|c| !c.is_zero()) else {
                continue;
            };
            let n = h.number;
            let Some(body) = body.or_else(|| tail.bodies.get(&h.hash())) else {
                if !past {
                    // the batch is still fetching it
                    return Err(Unproved::Not(format!(
                        "the body of block {n} is not here yet"
                    )));
                }
                need = Some(Stage::ProofBody(h.hash()));
                break;
            };
            let ep = (body.epoch_proof.as_ref())
                .and_then(|r| xone_net::pq_sidecar::BlockEpochProof::decode_body_item(&r.0).ok())
                .ok_or(Unproved::Not(format!(
                    "block {n} commits to a proof its body lacks"
                )))?;
            if ep.proof_hash() != c {
                return Err(Unproved::Not(format!(
                    "the proof in block {n} is not the one its header commits to"
                )));
            }
            if ep.epoch == epoch {
                found = Some((n, ep));
                break;
            }
        }
        let Some((at, ep)) = found else {
            if beyond || tail.since.elapsed() >= PROOF_SCAN_MAX {
                return Err(Unproved::Not(format!(
                    "no block up to 4 epochs after epoch {epoch} commits to its proof"
                )));
            }
            let end = tail.headers.last().or(b.headers.last()).map(Header::hash);
            let supplier = b.supplier;
            let stage = need.or(end.map(Stage::ProofHeaders));
            match stage {
                Some(Stage::ProofBody(h)) => self.ask_proof_body(supplier, h),
                Some(Stage::ProofHeaders(h)) => {
                    self.ask(supplier, Origin::Hash(h), Stage::ProofHeaders(h))
                }
                _ => {}
            }
            return Err(Unproved::Asked);
        };
        let tail_headers = self
            .sidecar_wait
            .tail
            .as_ref()
            .map_or(&[][..], |t| &t.headers[..]);
        let reader = self.core.chain.reader();
        let headers = (first..=last)
            .map(|n| match n.checked_sub(n0) {
                None => reader.canonical_hash(n).and_then(|x| reader.header(x)),
                Some(i) => {
                    // the batch from the stop, then the headers fetched after it
                    let at = i0 + usize::try_from(i).ok()?;
                    let beyond = at.checked_sub(b.headers.len());
                    let fetched = beyond.and_then(|k| tail_headers.get(k));
                    b.headers.get(at).or(fetched).cloned()
                }
            })
            .collect::<Option<Vec<Header>>>()
            .ok_or(Unproved::Not(format!(
                "a block of epoch {epoch} is not here"
            )))?;
        let hashes: Vec<B256> = headers.iter().map(Header::hash).collect();
        let last_block_hash = *hashes.last().ok_or(no("an empty epoch"))?;
        let headers_root = compute_headers_root(&hashes);
        let pq_keys_root = Self::pq_keys_root_of(&self.core, epoch, head_hash);
        if pq_keys_root.is_zero() {
            return Err(Unproved::Not(format!("no pqKeysRoot of epoch {epoch}")));
        }
        let roster = Self::roster_size_of(&self.core, epoch, len, head_hash, headers.first())
            .ok_or(Unproved::Not(format!(
                "no masternode list of epoch {epoch}"
            )))?;
        let min_quorum = supermajority_quorum(roster);
        let public_inputs_hash = Self::pq_v06_public_inputs(
            &self.core,
            epoch,
            len,
            &hashes,
            headers_root,
            pq_keys_root,
            &|i| headers.get(i).cloned(),
        )
        .map(|v06| v06.public_inputs_hash());
        let roots = super::pq_gossip::EpochRoots {
            last_block_hash,
            headers_root,
            pq_keys_root,
            min_quorum,
            public_inputs_hash,
            stark: self.core.spec.pq_stark_epoch_block.is_active(first),
        };
        if !roots.verify_body_option_b(epoch, &ep.proof_bytes) {
            return Err(Unproved::Not(format!(
                "the proof of epoch {epoch} in block {at} does not verify (quorum {min_quorum} of {roster}, the epoch's headers root and pqKeysRoot)"
            )));
        }
        let from = usize::try_from(n0 - first).unwrap_or(usize::MAX);
        self.sidecar_wait.proven = hashes.into_iter().skip(from).collect();
        self.sidecar_wait.tail = None;
        Ok(format!(
            "EPOCH PROOF IMPORT: no peer served the sidecar of block {n0}; epoch {epoch} (blocks {first}-{last}) is imported from it WITHOUT its sidecars, against the epoch proof committed in block {at} (quorum {min_quorum} of {roster} masternodes, verified over the epoch's headers root and pqKeysRoot)"
        ))
    }

    /// Check of the complete stored sidecar of `(epoch, block_hash)` against its header, or `None`
    /// when no complete sidecar is held.
    #[cfg(feature = "pq-devnet")]
    fn pq_sidecar_check(
        &self,
        epoch: u64,
        block_hash: B256,
        header: &xone_primitives::Header,
        extra: &xone_primitives::ExtraFieldsV3,
    ) -> Option<xone_net::pq_sidecar_avail::SidecarCheck> {
        use xone_net::pq_sidecar_avail::SidecarCheck;
        let store = self.pq.as_ref()?.gossip().sidecars();
        if store.is_retained(epoch, block_hash) {
            return Some(SidecarCheck::Valid);
        }
        let payload = store.get(epoch, block_hash)?;
        Some(if sidecar_matches(header, extra, &payload) {
            SidecarCheck::Valid
        } else {
            SidecarCheck::Invalid
        })
    }

    /// A complete sidecar for `block_hash` is stored: complete any pending availability entry.
    #[cfg(feature = "pq-devnet")]
    fn pq_note_sidecar_complete(&mut self, epoch: u64, block_hash: B256, from: &PeerId) {
        if self.pq.is_none() || self.peers.pq_sidecar_pending_len() == 0 {
            return;
        }
        let Some(header) = self.core.chain.reader().header(block_hash) else {
            return;
        };
        let Ok(extra) = header.extra_fields_v3() else {
            return;
        };
        let Some(check) = self.pq_sidecar_check(epoch, block_hash, &header, &extra) else {
            return;
        };
        let actions = self
            .peers
            .on_pq_sidecar_complete(block_hash, check, Some(from));
        self.pq_report_sidecar_actions(&actions);
    }

    /// Log and count availability outcomes instead of discarding them.
    #[cfg(feature = "pq-devnet")]
    fn pq_report_sidecar_actions(&self, actions: &xone_net::pq_sidecar_avail::AvailActions) {
        for h in &actions.withheld {
            tracing::warn!(target: "chain", block = %h, "WP v0.6 consensus sidecar withheld by peers: block parked, not imported");
        }
        for h in &actions.invalid {
            tracing::warn!(target: "chain", block = %h, "WP v0.6 consensus sidecar does not match its header");
        }
        for h in &actions.available {
            tracing::debug!(target: "chain", block = %h, "WP v0.6 consensus sidecar available");
        }
    }

    /// Whether the follower is currently catching up to peers (suppresses `0xe6..=0xe8` epoch
    /// proof gossip per WP v0.6 section 5.8): more than [`PQ_TIP_LAG`] blocks behind, or not yet
    /// shown to be caught up since its first peer connected. Every import clears
    /// `progress.confirmed` until the next header poll, so that alone does not end the caught-up
    /// state.
    #[cfg(feature = "pq-devnet")]
    fn pq_is_syncing(&self) -> bool {
        let batch_top = (self.batch.as_ref())
            .and_then(|b| b.headers.last())
            .map_or(0, |h| h.number);
        let highest = self
            .progress
            .highest
            .load(Ordering::Relaxed)
            .max(self.core.engine_target())
            .max(batch_top);
        if self.core.head().0.saturating_add(PQ_TIP_LAG) < highest {
            return true;
        }
        let caught_up = self.progress.confirmed.load(Ordering::Relaxed)
            || self.pq.as_ref().is_some_and(|pq| pq.is_caught_up());
        !self.known.is_empty() && !caught_up
    }

    #[cfg(feature = "pq-devnet")]
    fn pq_refresh_syncing(&mut self) {
        let syncing = self.pq_is_syncing();
        let caught_up = !syncing && !self.known.is_empty();
        if let Some(pq) = self.pq.as_mut() {
            pq.set_syncing(syncing);
            pq.set_caught_up(caught_up);
        }
    }

    /// Record a cryptographically verified block-body `EpochProof` discovered during historical
    /// or full sync: marks the epoch committed on chain and caches it for RPC.
    #[cfg(feature = "pq-devnet")]
    fn pq_record_synced_epoch_proof(&mut self, proof: xone_net::pq_epoch_proof::EpochProof) {
        cache_pq_epoch_proof(&self.core, &proof);
        if let Some(pq) = self.pq.as_mut() {
            pq.mark_proof_on_chain(proof.epoch);
        }
    }

    /// Live historical/full sync scan (WP v0.6 sections 5.8 and 8.3), run from
    /// [`Self::pq_advance_head`]. Reads newly canonical synced headers since the last scan,
    /// checks their `epoch_proof_hash` commitments on both sides of `pqV06SidecarBlock` with
    /// [`check_pq_v06_synced_header_commitments`], collects a block-body epoch proof for each
    /// committed header when one is available, verifies collected proofs of finished epochs
    /// against the synced header-hash chain and `PQKeysRoot`, records verified proofs with
    /// [`Self::pq_record_synced_epoch_proof`], and evaluates raw-sidecar coverage
    /// ([`HistoricalEpochSync::verify_epoch_coverage`]) for finished epochs in view.
    ///
    /// Block bodies on the current wire and store layout do not carry the trailing
    /// `rlp([epoch, proof_bytes])` item yet, so a body proof is taken from the local
    /// epoch-proof pool only when its bytes match the header commitment
    /// (`keccak256(proof_bytes) == epoch_proof_hash`). A committed header without a matching
    /// proof stays unverified, and its epoch keeps requiring raw sidecars.
    #[cfg(feature = "pq-devnet")]
    fn pq_historical_sync_scan(&mut self) {
        use super::snapsync::pq_historical::{
            check_pq_v06_synced_header_commitments, HistoricalEpochSync,
        };
        use xone_chainspec::ForkBlock;
        use xone_net::pq_sidecar::{BlockEpochProof, DEFAULT_SIDECAR_RETENTION_EPOCHS};

        /// Most canonical blocks read in one scan.
        const SCAN_BATCH: u64 = 4096;

        if self.pq.is_none() {
            return;
        }
        let spec = self.core.spec.clone();
        if !spec.pq_devnet() {
            return;
        }
        let ForkBlock::At(fork) = spec.pq_v06_sidecar_block else {
            return;
        };
        let Some(epoch_len) = self.pq.as_ref().map(|pq| pq.epoch_len()) else {
            return;
        };
        let head = self.core.head().0;
        if self.pq_hist.is_none() || self.pq_hist_next > head.saturating_add(1) {
            // First scan, or a reorg/set-head moved below the cursor: restart from the fork.
            self.pq_hist = Some(HistoricalEpochSync::with_default_retention(fork));
            self.pq_hist_next = fork;
            self.pq_hist_committed.clear();
            self.pq_hist_v06_hash.clear();
            self.pq_hist_tried.clear();
        }
        // Each step below costs work only for what is new since the last call: this runs on the
        // chain task for every tick, vote and PQ gossip message, so it must not reread the chain.
        let start = self.pq_hist_next.max(fork);
        if start <= head {
            let end = head.min(start.saturating_add(SCAN_BATCH - 1));
            let mut headers = Vec::new();
            {
                let reader = self.core.chain.reader();
                for n in start..=end {
                    self.pq_hist_reads = self.pq_hist_reads.saturating_add(1);
                    let Some(hash) = self.core.canonical_hash(n) else {
                        break;
                    };
                    let Some(h) = reader.header(hash) else {
                        break;
                    };
                    headers.push(h);
                }
            }
            if let Some(last) = headers.last() {
                self.pq_hist_next = last.number.saturating_add(1);
                if let Err(e) = check_pq_v06_synced_header_commitments(&spec, &headers) {
                    tracing::debug!(target: "pq_epoch_prover", error = %e, "synced header epoch proof commitment rejected");
                }
                for h in &headers {
                    if h.number >= fork {
                        if let Some(commit) = h.epoch_proof_hash.filter(|c| !c.is_zero()) {
                            self.pq_hist_committed.insert(h.number, commit);
                        }
                    }
                }
            }
        }

        // Collect body proofs available for committed synced headers. A commitment maps to a
        // known proof by hash (no I/O); only a match reads its header, once: the entry leaves
        // whether the proof is collected or refused, and an unknown one waits for its proof.
        let matched: Vec<(u64, B256, u64)> = match self.pq.as_ref() {
            Some(pq) => self
                .pq_hist_committed
                .iter()
                .filter_map(|(n, c)| Some((*n, *c, pq.known_proof_epoch(*c)?)))
                .collect(),
            None => Vec::new(),
        };
        for (n, commit, epoch) in matched {
            let Some(pooled) = self
                .pq
                .as_ref()
                .and_then(|pq| pq.pooled_proof(epoch))
                .filter(|p| p.proof_hash() == commit)
            else {
                continue;
            };
            self.pq_hist_committed.remove(&n);
            self.pq_hist_reads = self.pq_hist_reads.saturating_add(1);
            let header = self
                .core
                .canonical_hash(n)
                .and_then(|hash| self.core.chain.reader().header(hash));
            let Some(header) = header.filter(|h| h.epoch_proof_hash == Some(commit)) else {
                // A reorg replaced the block.
                continue;
            };
            let body_proof = BlockEpochProof {
                epoch,
                proof_bytes: pooled.proof,
            };
            if let Some(hist) = self.pq_hist.as_mut() {
                if hist.collect_block_proof(&header, &[body_proof]).is_ok() {
                    if let Some(h) = pooled.public_inputs_hash.filter(|h| !h.is_zero()) {
                        self.pq_hist_v06_hash.insert(epoch, h);
                    }
                }
            }
        }

        // Verify collected proofs of finished epochs, each once.
        let head_epoch = head / epoch_len;
        let Some(finished_through) = head_epoch.checked_sub(1) else {
            return;
        };
        let collected = self
            .pq_hist
            .as_ref()
            .map(|h| h.collected_epochs())
            .unwrap_or_default();
        for epoch in collected {
            if epoch > finished_through || self.pq_hist_tried.contains(&epoch) {
                continue;
            }
            let Some(roots) = self.pq.as_ref().and_then(|pq| pq.epoch_view().get(epoch)) else {
                continue;
            };
            self.pq_hist_tried.insert(epoch);
            let start_e = epoch.saturating_mul(epoch_len);
            let end_e = start_e.saturating_add(epoch_len).saturating_sub(1);
            let mut hashes = Vec::new();
            for n in start_e..=end_e {
                self.pq_hist_reads = self.pq_hist_reads.saturating_add(1);
                let Some(h) = self.core.canonical_hash(n) else {
                    break;
                };
                hashes.push(h);
            }
            if u64::try_from(hashes.len()).ok() != Some(epoch_len)
                || hashes.last() != Some(&roots.last_block_hash)
            {
                continue;
            }
            let v06_hash = self.pq_hist_v06_hash.get(&epoch).copied();
            let verified = self.pq_hist.as_mut().map(|h| {
                h.verify_epoch_proof(
                    epoch,
                    &hashes,
                    roots.pq_keys_root,
                    roots.min_quorum,
                    v06_hash,
                )
            });
            match verified {
                Some(Ok(wire)) => self.pq_record_synced_epoch_proof(wire),
                Some(Err(e)) => {
                    tracing::debug!(target: "pq_epoch_prover", epoch, error = %e, "synced epoch proof rejected");
                }
                None => {}
            }
        }

        // Raw-sidecar coverage of the epoch that just finished, once per epoch switch: earlier
        // epochs were checked at their own switch.
        let floor_epoch =
            head_epoch.saturating_sub(DEFAULT_SIDECAR_RETENTION_EPOCHS.saturating_mul(2));
        if self.pq_hist_cov_epoch != head_epoch {
            self.pq_hist_cov_epoch = head_epoch;
            let epoch = finished_through;
            let start_e = epoch.saturating_mul(epoch_len).max(fork);
            let end_e = epoch
                .saturating_add(1)
                .saturating_mul(epoch_len)
                .saturating_sub(1);
            let mut hashes = Vec::new();
            for n in start_e..=end_e {
                self.pq_hist_reads = self.pq_hist_reads.saturating_add(1);
                if let Some(h) = self.core.canonical_hash(n) {
                    hashes.push(h);
                }
            }
            if let (Some(hist), Some(pq)) = (self.pq_hist.as_ref(), self.pq.as_ref()) {
                if !hashes.is_empty()
                    && hist
                        .verify_epoch_coverage(epoch, head_epoch, &hashes, pq.gossip().sidecars())
                        .is_err()
                {
                    tracing::debug!(target: "pq_epoch_prover", epoch, "synced epoch without verified epoch proof or complete raw sidecars");
                }
            }
        }
        // Bound retained state to the epochs in view.
        if let Some(hist) = self.pq_hist.as_mut() {
            hist.forget_below(floor_epoch);
        }
        self.pq_hist_v06_hash = self.pq_hist_v06_hash.split_off(&floor_epoch);
        self.pq_hist_tried = self.pq_hist_tried.split_off(&floor_epoch);
        let keep_from = floor_epoch.saturating_mul(epoch_len);
        self.pq_hist_committed = self.pq_hist_committed.split_off(&keep_from);
    }

    /// Map canonical headers that commit an epoch proof (`epoch_proof_hash`) to proofs this node
    /// knows, and start the `K`-epoch sidecar pruning countdown for each proved epoch.
    #[cfg(feature = "pq-devnet")]
    fn pq_scan_committed_proofs(&mut self, head: u64) {
        let Some(pq) = self.pq.as_mut() else {
            return;
        };
        let reader = self.core.chain.reader();
        let core = &self.core;
        let recorded = pq.scan_committed_proofs(head, |n| {
            let hash = core.canonical_hash(n)?;
            reader.header(hash).and_then(|h| h.epoch_proof_hash)
        });
        if !recorded.is_empty() {
            tracing::debug!(
                target: "pq_epoch_prover",
                ?recorded,
                "recorded committed epoch proofs for sidecar pruning"
            );
        }
    }

    /// Advance PQ gossip to the current head, sync its gossip-suppression state and any pending
    /// reorgs to `NodePqGossip`, drain locally queued WP v0.6 sidecars for `0xe5` broadcast,
    /// record committed epoch roots for `0xe6..=0xe8`, and publish any newly completed Option B
    /// epoch proofs over `0xe6`.
    #[cfg(feature = "pq-devnet")]
    fn pq_advance_head(&mut self) {
        let reorged_proofs = self.core.v06.take_reorged_proofs();
        let (head, head_hash) = self.core.head();
        self.pq_refresh_syncing();
        let reorg_fork = self.core.v06.take_reorg_fork();
        if self.pq.is_none() {
            return;
        }
        // Reorg check: a remembered canonical block that is no longer canonical invalidates
        // pooled epoch proofs, roots, and proof-commit records from that epoch on.
        let reorg_from = {
            let core = &self.core;
            self.pq
                .as_mut()
                .and_then(|pq| pq.observe_canonical(head, head_hash, |n| core.canonical_hash(n)))
        };
        if let Some(from_epoch) = reorg_from {
            let mut cache = self
                .core
                .pq_epoch_proofs
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _ = cache.split_off(&from_epoch);
            drop(cache);
            tracing::info!(
                target: "pq_epoch_prover",
                from_epoch,
                head,
                "canonical chain reorged; invalidated cached epoch proofs from that epoch"
            );
            if let Some(epoch_len) = self.pq.as_ref().map(|pq| pq.epoch_len()) {
                let head_epoch = head / epoch_len.max(1);
                // Re-record committed roots of completed epochs on the new canonical branch.
                for epoch in from_epoch..head_epoch {
                    self.pq_record_completed_epoch(epoch);
                }
            }
        }
        // Record this head's proof commits before `on_head` may prune at an epoch boundary.
        self.pq_scan_committed_proofs(head);
        let completed_epoch = match self.pq.as_mut() {
            Some(pq) => {
                if let Some(fork_block) = reorg_fork {
                    let invalidated = pq.on_reorg_v06(fork_block);
                    if !invalidated.is_empty() {
                        tracing::debug!(
                            target: "pq_gossip",
                            fork_block,
                            invalidated_epochs = invalidated.len(),
                            "synced WP v0.6 reorg to NodePqGossip"
                        );
                    }
                }
                pq.on_head(head)
            }
            None => return,
        };
        // A proof commit becomes final a few blocks after it is imported.
        self.pq_prune_final_proved();
        self.pq_drain_local_sidecars();
        if let Some(pq) = self.pq.as_mut() {
            let reader = self.core.chain.reader();
            pq.retain_imported_sidecars(head_hash, |h| reader.header(h), sidecar_matches);
        }
        if let Some(pq) = self.pq.as_ref() {
            pq.publish_sidecar_gauges();
        }
        self.pq_sample_p0_registration(head, head_hash);
        let v06 = self.core.spec.pq_v06_sidecar_block.is_active(head);
        // announce-and-fetch is a WP v0.6 rule: on from the `pqV06SidecarBlock` row, with the PQ fork
        if let Some(pq) = self.pq.as_ref() {
            self.peers.set_pq_announce_fetch(pq.is_active() && v06);
        }
        self.pq_stream_blocks_to_prover(head);
        self.peers.set_pq_v06_sync_info(v06);
        if let Some(epoch) = completed_epoch {
            self.pq_record_completed_epoch(epoch);
        }
        self.pq_historical_sync_scan();
        if completed_epoch.is_some() {
            let overdue = self
                .pq
                .as_ref()
                .map_or(0, super::pq_gossip::NodePqGossip::unproven_overdue_epochs);
            if overdue > 0 {
                tracing::warn!(
                    target: "pq_epoch_prover",
                    overdue_epochs = overdue,
                    "epochs older than K = 10 have no committed epoch proof; their sidecars are retained"
                );
            }
        }
        let unannounced = match self.epoch_prover.as_ref() {
            Some(prover) => prover.take_unannounced(),
            None => Vec::new(),
        };
        for done in unannounced {
            let wire = {
                let Some(pq) = self.pq.as_ref() else {
                    break;
                };
                let roots = pq.epoch_view().get(done.envelope.epoch);
                let hash = roots.and_then(|r| r.public_inputs_hash);
                let version = match roots {
                    Some(r) => r.circuit_version(pq.epoch_view().circuit_version),
                    None => pq.epoch_view().circuit_version,
                };
                let Some(wire) = super::pq_gossip::envelope_to_wire_proof_checked(
                    &done.envelope,
                    done.last_block_hash,
                    done.headers_root,
                    version,
                    hash,
                ) else {
                    continue;
                };
                wire
            };
            self.pq_publish_proof(wire);
        }
        self.pq_offer_reorged_proofs(head, reorged_proofs);
        // Publish after the scan, pruning, and local proof commits of this head.
        if let Some(pq) = self.pq.as_ref() {
            pq.publish_sidecar_gauges();
        }
    }

    #[cfg(feature = "pq-devnet")]
    fn pq_publish_proof(&mut self, wire: xone_net::pq_epoch_proof::EpochProof) {
        let Some(pq) = self.pq.as_mut() else {
            return;
        };
        cache_pq_epoch_proof(&self.core, &wire);
        self.core
            .v06
            .note_verified_proof(wire.epoch, wire.proof.clone());
        pq.note_known_proof(&wire);
        let (epoch, bytes) = (wire.epoch, wire.proof.len());
        let actions = pq.publish_local_proof(wire);
        tracing::info!(
            target: "pq_epoch_prover",
            epoch,
            bytes,
            peers = actions.send.len(),
            "announced Option B epoch proof over 0xe6"
        );
        self.pq_apply(actions);
    }

    #[cfg(feature = "pq-devnet")]
    fn pq_offer_reorged_proofs(
        &mut self,
        head: u64,
        proofs: std::collections::BTreeMap<u64, Bytes>,
    ) {
        let Some((epoch_len, syncing)) = self
            .pq
            .as_ref()
            .map(|pq| (pq.epoch_len().max(1), pq.is_syncing()))
        else {
            return;
        };
        for (epoch, proof) in proofs {
            if self.core.v06.committed_proof(epoch).is_some() {
                continue;
            }
            if syncing || epoch >= head / epoch_len {
                self.core.v06.set_aside_proofs([(epoch, proof)]);
                continue;
            }
            let known = |pq: &super::pq_gossip::NodePqGossip| pq.epoch_view().get(epoch).is_some();
            if !self.pq.as_ref().is_some_and(known) {
                self.pq_record_completed_epoch(epoch);
            }
            if let Some(wire) = self.pq.as_ref().and_then(|pq| pq.wire_proof(epoch, proof)) {
                self.pq_publish_proof(wire);
            }
        }
    }

    /// Sample the live P0 stake-weighted post-quantum registration of the `0x88` candidates from
    /// the head state, once per new head, for `/metrics`.
    #[cfg(feature = "pq-devnet")]
    fn pq_sample_p0_registration(&mut self, head: u64, hash: B256) {
        use xone_consensus::v2::pq_registry_a1::{read_candidate_record, PQ_REGISTRY_A1_ADDRESS};
        use xone_state::{system_contracts::validator_0x88, StateRead};

        if self.pq_p0_sampled_head == Some(hash) || self.core.head() != (head, hash) {
            return;
        }
        let Some(st) = self.core.owned_state(hash) else {
            return;
        };
        let epoch_len = self.core.spec.xdpos.epoch.max(1);
        let epoch = head / epoch_len;
        let mut registered = 0u64;
        let mut total = 0u64;
        let mut registered_stake = alloy_primitives::U256::ZERO;
        let mut total_stake = alloy_primitives::U256::ZERO;
        for candidate in validator_0x88::candidates(&st) {
            if candidate.is_zero() {
                continue;
            }
            let cap = validator_0x88::candidate_cap(&st, candidate);
            total = total.saturating_add(1);
            total_stake = total_stake.saturating_add(cap);
            let current_owner = validator_0x88::candidate_owner(&st, candidate);
            let record =
                read_candidate_record(candidate, |s| st.storage(PQ_REGISTRY_A1_ADDRESS, s));
            if !record
                .effective_keys_for_owner(epoch, current_owner)
                .is_empty()
            {
                registered = registered.saturating_add(1);
                registered_stake = registered_stake.saturating_add(cap);
            }
        }
        let bps = if total_stake.is_zero() {
            0
        } else {
            u64::try_from(
                registered_stake.saturating_mul(alloy_primitives::U256::from(10_000u64))
                    / total_stake,
            )
            .unwrap_or(10_000)
            .min(10_000)
        };
        super::pq_gossip::record_p0_registration(registered, total, bps);
        self.pq_p0_sampled_head = Some(hash);
    }

    /// Resolve the active validator roster size for `block_epoch` from cached epoch checkpoint
    /// headers (or genesis / state candidates), avoiding the non-checkpoint empty-validators
    /// fallback to 4 on live 108-validator epochs.
    #[cfg(feature = "pq-devnet")]
    fn pq_resolve_epoch_roster_size(
        &mut self,
        block_epoch: u64,
        epoch_len: u64,
        block_hash: B256,
        header: Option<&Header>,
    ) -> usize {
        if let Some(&cached) = self.pq_epoch_roster_size_cache.get(&block_epoch) {
            return cached;
        }
        if let Some(size) =
            Self::roster_size_of(&self.core, block_epoch, epoch_len, block_hash, header)
        {
            self.pq_epoch_roster_size_cache.insert(block_epoch, size);
            while self.pq_epoch_roster_size_cache.len() > 16 {
                if let Some(&oldest) = self.pq_epoch_roster_size_cache.keys().next() {
                    self.pq_epoch_roster_size_cache.remove(&oldest);
                } else {
                    break;
                }
            }
            size
        } else {
            4
        }
    }

    /// The roster size of `block_epoch` read from the chain, uncached.
    #[cfg(feature = "pq-devnet")]
    fn roster_size_of(
        core: &Core,
        block_epoch: u64,
        epoch_len: u64,
        block_hash: B256,
        header: Option<&Header>,
    ) -> Option<usize> {
        let reader = core.chain.reader();
        let epoch_start = block_epoch.saturating_mul(epoch_len);
        let from_checkpoint = reader
            .canonical_hash(epoch_start)
            .and_then(|h| reader.header(h))
            .map(|h| h.validators.len() / 20)
            .filter(|&k| k > 0);
        let from_prev_switch = || {
            epoch_start
                .checked_sub(1)
                .and_then(|n| reader.canonical_hash(n))
                .and_then(|h| reader.header(h))
                .map(|h| h.validators.len() / 20)
                .filter(|&k| k > 0)
        };
        let from_current = || header.map(|h| h.validators.len() / 20).filter(|&k| k > 0);
        let from_genesis = || {
            reader
                .canonical_hash(0)
                .and_then(|h| reader.header(h))
                .map(|h| h.validators.len() / 20)
                .filter(|&k| k > 0)
        };
        let from_state = || {
            core.owned_state(block_hash).and_then(|st| {
                let n = xone_state::system_contracts::validator_0x88::candidates(&st)
                    .into_iter()
                    .filter(|a| !a.is_zero())
                    .count();
                (n > 0).then_some(n)
            })
        };
        from_checkpoint
            .or_else(from_prev_switch)
            .or_else(from_current)
            .or_else(from_genesis)
            .or_else(from_state)
    }

    /// Build a `BlockBatchItem` from canonical header extra fields (`ExtraFieldsV3` signer bitmap),
    /// local `0xe5` sidecar store payload, and the active epoch's validator roster size.
    #[cfg(feature = "pq-devnet")]
    fn pq_build_streamed_block_item(
        block_number: u64,
        block_hash: B256,
        header: Option<&Header>,
        raw_sidecar: Option<&[u8]>,
        roster_size: usize,
    ) -> xone_consensus::v2::pq_epoch_prover::BlockBatchItem {
        use xone_consensus::v2::pq_epoch_prover::{
            supermajority_quorum, BlockBatchItem, V06_SIGNER_BITMAP_BYTES,
        };

        let extra_v3 = header.and_then(|h| h.extra_fields_v3().ok());
        let signer_bitmap = extra_v3
            .as_ref()
            .map(|e| e.quorum_cert.signer_bitmap)
            .unwrap_or([0u8; V06_SIGNER_BITMAP_BYTES]);
        let bitmap_sigs = extra_v3
            .as_ref()
            .map(|e| e.quorum_cert.signer_count())
            .unwrap_or(0);
        let sidecar_payload_hash = raw_sidecar
            .map(alloy_primitives::keccak256)
            .unwrap_or(B256::ZERO);
        let sidecar_sigs = raw_sidecar
            .and_then(|raw| xone_net::pq_sidecar::ConsensusSidecarPayload::decode(raw).ok())
            .map(|p| p.qc_sigs.len())
            .unwrap_or(0);
        let signature_count = if bitmap_sigs > 0 {
            u32::try_from(bitmap_sigs).unwrap_or(u32::MAX)
        } else if sidecar_sigs > 0 {
            u32::try_from(sidecar_sigs).unwrap_or(u32::MAX)
        } else {
            u32::from(supermajority_quorum(roster_size))
        };
        BlockBatchItem {
            block_number,
            block_hash,
            signer_bitmap,
            signature_count,
            sidecar_payload_hash,
        }
    }

    /// Feed newly committed canonical blocks of the active epoch into the streaming
    /// in-epoch batch accumulator (~18 blocks / ~1,300 signatures per batch, WP v0.6 section 5.9).
    /// Detects mid-epoch canonical reorgs, invalidates affected streaming accumulators, and
    /// re-streams the canonical prefix of the current epoch so orphaned hashes never leak into
    /// batches.
    #[cfg(feature = "pq-devnet")]
    fn pq_stream_blocks_to_prover(&mut self, head: u64) {
        let Some(prover) = self.epoch_prover.as_ref().cloned() else {
            return;
        };
        let Some((epoch_len, fork_block, active)) = self
            .pq
            .as_ref()
            .map(|pq| (pq.epoch_len(), pq.fork_block(), pq.is_active()))
        else {
            return;
        };
        if !active {
            return;
        }
        let epoch_len = epoch_len.max(1);
        let start_num = match self.pq_streamed_head {
            Some((prev_num, prev_hash)) => {
                let prev_still_canonical = head >= prev_num
                    && self.core.chain.reader().canonical_hash(prev_num) == Some(prev_hash);
                if prev_still_canonical {
                    if head == prev_num {
                        return;
                    }
                    prev_num.saturating_add(1)
                } else {
                    // Canonical reorg (height rewind or hash mismatch at prev_num): invalidate
                    // every affected epoch so orphaned block hashes cannot pollute leaf batches.
                    let head_epoch = head / epoch_len;
                    let prev_epoch = prev_num / epoch_len;
                    let lo = head_epoch.min(prev_epoch);
                    let hi = head_epoch.max(prev_epoch);
                    for ep in lo..=hi {
                        prover.invalidate_epoch(ep);
                        self.pq_epoch_keys_root_cache.remove(&ep);
                        self.pq_epoch_roster_size_cache.remove(&ep);
                    }
                    self.pq_streamed_head = None;
                    head_epoch.saturating_mul(epoch_len).max(fork_block)
                }
            }
            None => (head / epoch_len).saturating_mul(epoch_len).max(fork_block),
        };
        for n in start_num..=head {
            let Some(block_hash) = self.core.chain.reader().canonical_hash(n) else {
                continue;
            };
            let block_epoch = n / epoch_len;
            let pq_keys_root =
                if let Some(&cached) = self.pq_epoch_keys_root_cache.get(&block_epoch) {
                    cached
                } else {
                    let root = Self::pq_keys_root_of(&self.core, block_epoch, block_hash);
                    if !root.is_zero() {
                        self.pq_epoch_keys_root_cache.insert(block_epoch, root);
                        while self.pq_epoch_keys_root_cache.len() > 16 {
                            if let Some(&oldest) = self.pq_epoch_keys_root_cache.keys().next() {
                                self.pq_epoch_keys_root_cache.remove(&oldest);
                            } else {
                                break;
                            }
                        }
                    }
                    root
                };
            let header = self.core.chain.reader().header(block_hash);
            let roster_size = self.pq_resolve_epoch_roster_size(
                block_epoch,
                epoch_len,
                block_hash,
                header.as_ref(),
            );
            let raw_sidecar = self
                .pq
                .as_ref()
                .and_then(|pq| pq.gossip().sidecars().get(block_epoch, block_hash));
            let item = Self::pq_build_streamed_block_item(
                n,
                block_hash,
                header.as_ref(),
                raw_sidecar.as_deref().map(|b| b.as_ref()),
                roster_size,
            );
            let _ = prover.record_block(block_epoch, pq_keys_root, item);
            self.pq_streamed_head = Some((n, block_hash));
        }
    }

    /// `PQRegistry.pqKeysRoot[epoch]` at block `at`, or at the head when the state of `at` is gone
    /// (`--gcmode full` keeps a window of recent states; a fresh sync or a restart asks for older
    /// epochs). The slot is written once, at the gap block of `epoch - 1`, and never rewritten, so
    /// the head holds the same value (as in the matching xOneGo change). Zero when neither state reads.
    #[cfg(feature = "pq-devnet")]
    fn pq_keys_root_of(core: &Core, epoch: u64, at: B256) -> B256 {
        use xone_consensus::v2::pq_registry_a1::{
            mapping_u64_slot, PQ_REGISTRY_A1_ADDRESS, SLOT_PQ_KEYS_ROOT,
        };
        use xone_state::StateRead;
        let slot = mapping_u64_slot(epoch, SLOT_PQ_KEYS_ROOT);
        let read = |h: B256| {
            let st = core.owned_state(h)?;
            let v = st.storage(PQ_REGISTRY_A1_ADDRESS, slot);
            (!st.read_failed()).then(|| B256::from(v.to_be_bytes::<32>()))
        };
        read(at)
            .or_else(|| {
                let head = core.head().1;
                tracing::debug!(
                    target: "pq_epoch_prover",
                    epoch,
                    %at,
                    %head,
                    "state of the epoch's block is pruned: pqKeysRoot read at the head"
                );
                read(head)
            })
            .unwrap_or(B256::ZERO)
    }

    /// and record it in `NodeEpochView` so `0xe6..=0xe8` relay checks 2..=4 can accept proofs.
    /// The roots of epoch `epoch` read from the canonical chain, with its block hashes; `None`
    /// when the epoch is not complete on the chain or its registry holds no key root.
    #[cfg(feature = "pq-devnet")]
    fn epoch_roots_of(
        core: &Core,
        epoch: u64,
        epoch_len: u64,
        roster: &mut dyn FnMut(B256, Option<&Header>) -> usize,
    ) -> Option<(super::pq_gossip::EpochRoots, Vec<B256>)> {
        use xone_consensus::v2::pq_epoch_prover::{compute_headers_root, supermajority_quorum};

        let start = epoch.saturating_mul(epoch_len);
        let end = start.saturating_add(epoch_len).saturating_sub(1);
        let reader = core.chain.reader();
        let last_block_hash = reader.canonical_hash(end)?;
        let mut hashes = Vec::with_capacity(usize::try_from(epoch_len).unwrap_or(900));
        for n in start..=end {
            hashes.push(reader.canonical_hash(n)?);
        }
        let headers_root = compute_headers_root(&hashes);
        let pq_keys_root = Self::pq_keys_root_of(core, epoch, last_block_hash);
        if pq_keys_root.is_zero() {
            tracing::warn!(
                target: "pq_epoch_prover",
                epoch,
                %last_block_hash,
                "no pqKeysRoot for completed PQ epoch: its roots stay unrecorded"
            );
            return None;
        }
        let last_header = reader.header(last_block_hash);
        let roster_size = roster(last_block_hash, last_header.as_ref());
        let min_quorum = supermajority_quorum(roster_size);
        let public_inputs_hash = Self::pq_v06_public_inputs(
            core,
            epoch,
            epoch_len,
            &hashes,
            headers_root,
            pq_keys_root,
            &|i| reader.header(hashes[i]),
        )
        .map(|v06| v06.public_inputs_hash());
        let roots = super::pq_gossip::EpochRoots {
            last_block_hash,
            headers_root,
            pq_keys_root,
            min_quorum,
            public_inputs_hash,
            stark: core.spec.pq_stark_epoch_block.is_active(start),
        };
        Some((roots, hashes))
    }

    #[cfg(feature = "pq-devnet")]
    fn pq_record_completed_epoch(&mut self, epoch: u64) {
        let Some(epoch_len) = self.pq.as_ref().map(|pq| pq.epoch_len()) else {
            return;
        };
        let core = self.core.clone();
        let Some((roots, hashes)) =
            Self::epoch_roots_of(&core, epoch, epoch_len, &mut |hash, header| {
                self.pq_resolve_epoch_roster_size(epoch, epoch_len, hash, header)
            })
        else {
            return;
        };
        let last_block_hash = roots.last_block_hash;
        let headers_root = roots.headers_root;
        let pq_keys_root = roots.pq_keys_root;
        let min_quorum = roots.min_quorum;
        if let Some(pq) = self.pq.as_mut() {
            if pq.record_committed_epoch(epoch, roots) {
                tracing::debug!(
                    target: "pq_epoch_prover",
                    epoch,
                    %last_block_hash,
                    %headers_root,
                    %pq_keys_root,
                    min_quorum,
                    "recorded committed PQ epoch roots for 0xe6..=0xe8"
                );
            }
        }
        if let Some(signer) = self.epoch_attestation_signer.clone() {
            if !self.epoch_attested.contains(&epoch) {
                self.pq_originate_epoch_attestation(epoch, epoch_len, &roots, &hashes, &signer);
            }
        }
        self.pq_check_waiting_attestations();
        self.pq_try_enqueue_epoch_proof(epoch);
    }

    #[cfg(feature = "pq-devnet")]
    fn pq_active_leaves(
        &self,
        epoch: u64,
        last_block_hash: B256,
    ) -> Vec<xone_consensus::v2::pq_keys_root::ActiveKeyLeaf> {
        use xone_consensus::v2::pq_keys_root::ActiveKeyLeaf;
        use xone_consensus::v2::pq_registry_a1::{read_candidate_record, PQ_REGISTRY_A1_ADDRESS};
        use xone_state::StateRead;

        let Some(st) = self.core.owned_state(last_block_hash) else {
            return Vec::new();
        };
        let mut leaves = Vec::new();
        for candidate in xone_state::system_contracts::validator_0x88::candidates(&st) {
            let current_owner =
                xone_state::system_contracts::validator_0x88::candidate_owner(&st, candidate);
            let record =
                read_candidate_record(candidate, |s| st.storage(PQ_REGISTRY_A1_ADDRESS, s));
            let keys = record.effective_keys_for_owner(epoch, current_owner);
            if let Some(leaf) = ActiveKeyLeaf::from_effective_keys(candidate, &keys) {
                leaves.push(leaf);
            }
        }
        leaves.sort_by_key(|l| l.candidate);
        leaves
    }

    #[cfg(feature = "pq-devnet")]
    fn pq_originate_epoch_attestation(
        &mut self,
        epoch: u64,
        epoch_len: u64,
        roots: &super::pq_gossip::EpochRoots,
        hashes: &[B256],
        signer: &EpochAttestationSigner,
    ) {
        use xone_consensus::v2::pq_epoch_prover::encode_epoch_attestation_sidecar;
        use xone_net::pq_sidecar::SidecarChunk;

        let last_block_hash = roots.last_block_hash;
        let leaves = self.pq_active_leaves(epoch, last_block_hash);
        let Some((seat_idx, leaf)) = leaves
            .iter()
            .enumerate()
            .find(|(_, l)| l.candidate == signer.candidate())
        else {
            return;
        };
        let (digest, _, _) = Self::pq_epoch_digest(epoch, epoch_len, roots);
        let at = self.pq_attestation_leaf(last_block_hash).map(|(_, l)| l);
        let Some(signature) = signer.sign_for_leaf(leaf, epoch, digest, at) else {
            return;
        };
        let payload =
            encode_epoch_attestation_sidecar(epoch, leaf.candidate, leaf.scheme_id, &signature);
        let block_hash = hashes
            .get(seat_idx % hashes.len().max(1))
            .copied()
            .unwrap_or(last_block_hash);
        let chunk = SidecarChunk {
            epoch,
            block_hash,
            scheme_id: leaf.scheme_id,
            chunk_index: 0,
            chunk_count: 1,
            payload: payload.into(),
        };
        if let Some(pq) = self.pq.as_mut() {
            match pq.originate_sidecar(&chunk) {
                Ok(actions) => {
                    self.epoch_attested.insert(epoch);
                    while self.epoch_attested.len() > 64 {
                        if let Some(&oldest) = self.epoch_attested.first() {
                            self.epoch_attested.remove(&oldest);
                        } else {
                            break;
                        }
                    }
                    tracing::info!(
                        target: "pq_epoch_prover",
                        epoch,
                        candidate = %leaf.candidate,
                        peers = actions.send.len(),
                        "originated Option B PQ epoch attestation over 0xe5"
                    );
                    self.pq_apply(actions);
                }
                Err(e) => {
                    tracing::debug!(
                        target: "pq_epoch_prover",
                        epoch,
                        error = %e,
                        "failed to originate Option B PQ epoch attestation sidecar"
                    );
                }
            }
        }
    }

    /// Takes a `0xe5` chunk that carries an epoch attestation, when this node runs the prover. It is
    /// checked against the committed epoch; one for an epoch that is about to be recorded waits.
    #[cfg(feature = "pq-devnet")]
    fn pq_ingest_attestation_sidecar(&mut self, peer: PeerId, raw_body: &[u8]) {
        use xone_consensus::v2::pq_epoch_prover::decode_epoch_attestation_sidecar;
        use xone_net::pq_sidecar::SidecarChunk;

        if self.epoch_prover.is_none() {
            return;
        }
        let Ok(chunk) = SidecarChunk::decode(raw_body) else {
            return;
        };
        let Some((epoch, candidate, scheme_id, signature)) =
            decode_epoch_attestation_sidecar(chunk.payload.as_ref())
        else {
            return;
        };
        if epoch != chunk.epoch
            || scheme_id != chunk.scheme_id
            || self.epoch_proved_or_queued.contains(&epoch)
        {
            return;
        }
        let Some((recorded, epoch_len)) = self
            .pq
            .as_ref()
            .map(|pq| (pq.epoch_view().get(epoch).is_some(), pq.epoch_len()))
        else {
            return;
        };
        let a = super::epoch_attestations::Attestation {
            epoch,
            candidate,
            scheme_id,
            signature,
        };
        if recorded {
            let (max, now) = (ATT_FAILED_PER_PEER_SEC, Instant::now());
            if self.att_failed.is_used_up(max, &peer, now) {
                // it may be valid and come only once: the next second checks it
                self.epoch_attestations.keep_early(peer, a);
            } else if self.pq_check_attestation(peer, a, now) {
                self.pq_try_enqueue_epoch_proof(epoch);
            }
            return;
        }
        // an honest validator signs once the epoch is complete, so it is at most one ahead of us
        let ours = self.core.head().0 / epoch_len.max(1);
        if epoch.abs_diff(ours) <= 1 {
            self.epoch_attestations.keep_early(peer, a);
        }
    }

    /// Checks an attestation of a recorded epoch; `true` when it is now stored. A bad signature counts
    /// against the peer's [`ATT_FAILED_PER_PEER_SEC`].
    #[cfg(feature = "pq-devnet")]
    fn pq_check_attestation(
        &mut self,
        peer: PeerId,
        a: super::epoch_attestations::Attestation,
        now: Instant,
    ) -> bool {
        self.pq_open_epoch_attestations(a.epoch);
        let ok = self.epoch_attestations.add(a);
        if ok == Some(false) {
            self.att_failed
                .allow_up_to(ATT_FAILED_PER_PEER_SEC, peer, now);
        }
        ok == Some(true)
    }

    /// Checks the attestations that wait, once their epoch is recorded and their peer is within its
    /// limit. Runs each second and when an epoch is recorded.
    #[cfg(feature = "pq-devnet")]
    fn pq_check_waiting_attestations(&mut self) {
        let waiting = self.epoch_attestations.take_waiting();
        if waiting.is_empty() {
            return;
        }
        let mut later = std::collections::VecDeque::new();
        let mut grown = std::collections::BTreeSet::new();
        // one clock reading for the whole tick, so a slow tick stays in one window
        let now = Instant::now();
        for (peer, a) in waiting {
            let Some((recorded, epoch_len)) = self
                .pq
                .as_ref()
                .map(|pq| (pq.epoch_view().get(a.epoch).is_some(), pq.epoch_len()))
            else {
                return;
            };
            let ours = self.core.head().0 / epoch_len.max(1);
            if self.epoch_proved_or_queued.contains(&a.epoch)
                || (!recorded && a.epoch.abs_diff(ours) > 1)
            {
                continue;
            }
            let max = ATT_FAILED_PER_PEER_SEC;
            if !recorded || self.att_failed.is_used_up(max, &peer, now) {
                later.push_back((peer, a));
                continue;
            }
            let epoch = a.epoch;
            if self.pq_check_attestation(peer, a, now) {
                grown.insert(epoch);
            }
        }
        self.epoch_attestations.put_back(later);
        for epoch in grown {
            self.pq_try_enqueue_epoch_proof(epoch);
        }
    }

    /// WP v0.6 section 5.3 public inputs of `epoch` from the canonical `hashes` of its blocks, or
    /// `None` before the `pqV06SidecarBlock` row (the whole epoch must be past it, so every block
    /// carries an `ExtraFieldsV3` signer bitmap; epochs before it keep v0.5 proofs).
    ///
    /// Each block contributes the QC signer bitmap of its `ExtraFieldsV3`; a header without one
    /// (block 0) contributes an all-zero bitmap. The key set of epoch `E` is `pqKeysRoot[E]`,
    /// written once at the gap block of `E - 1` (slot 8 is monotonic, so it is never rewritten), so
    /// no key-set change takes effect inside `E`: `next_pq_keys_root` and `key_switch_index` are
    /// `None`, and a different key set at that gap block gives a different `pq_keys_root` and hash.
    #[cfg(feature = "pq-devnet")]
    fn pq_v06_public_inputs(
        core: &Core,
        epoch: u64,
        epoch_len: u64,
        hashes: &[B256],
        headers_root: B256,
        pq_keys_root: B256,
        header: &dyn Fn(usize) -> Option<Header>,
    ) -> Option<xone_consensus::v2::pq_epoch_prover::V06EpochPublicInputs> {
        use xone_consensus::v2::pq_epoch_prover::{V06EpochPublicInputs, V06_SIGNER_BITMAP_BYTES};

        if !core
            .spec
            .pq_v06_sidecar_block
            .is_active(epoch.saturating_mul(epoch_len))
            || u64::try_from(hashes.len()).ok() != Some(epoch_len)
        {
            return None;
        }
        let block_signer_bitmaps = (0..hashes.len())
            .map(|i| {
                header(i)
                    .and_then(|hd| hd.extra_fields_v3().ok())
                    .map_or([0u8; V06_SIGNER_BITMAP_BYTES], |e| {
                        e.quorum_cert.signer_bitmap
                    })
            })
            .collect();
        let v06 = V06EpochPublicInputs {
            epoch,
            last_block_hash: *hashes.last()?,
            headers_root,
            pq_keys_root,
            next_pq_keys_root: None,
            key_switch_index: None,
            block_signer_bitmaps,
        };
        v06.validate().is_ok().then_some(v06)
    }

    /// The digest that the attestations of a committed epoch sign, with its sidecar commitment and
    /// certificate count.
    #[cfg(feature = "pq-devnet")]
    fn pq_epoch_digest(
        epoch: u64,
        epoch_len: u64,
        roots: &super::pq_gossip::EpochRoots,
    ) -> (B256, B256, u32) {
        use xone_consensus::v2::pq_epoch_prover::{
            compute_epoch_sidecar_commitment, epoch_attestation_digest,
            v06_epoch_attestation_digest,
        };
        let count = u32::try_from(epoch_len).unwrap_or(60).max(1);
        let commitment =
            compute_epoch_sidecar_commitment(epoch, roots.last_block_hash, roots.headers_root);
        let digest = epoch_attestation_digest(
            epoch,
            roots.last_block_hash,
            roots.headers_root,
            roots.pq_keys_root,
            B256::ZERO,
            commitment,
            count,
        );
        // From the v0.6 row on, validators sign the section 5.3 public inputs too.
        let digest = match roots.public_inputs_hash {
            Some(h) => v06_epoch_attestation_digest(digest, h),
            None => digest,
        };
        (digest, commitment, count)
    }

    /// Reads the key leaves of a recorded epoch, once per chain, so its attestations can be checked.
    #[cfg(feature = "pq-devnet")]
    fn pq_open_epoch_attestations(&mut self, epoch: u64) {
        let Some((roots, epoch_len)) = self
            .pq
            .as_ref()
            .and_then(|pq| pq.epoch_view().get(epoch).map(|r| (r, pq.epoch_len())))
        else {
            return;
        };
        let last = roots.last_block_hash;
        if self.epoch_attestations.is_open(epoch, last) || !self.epoch_attestations.has_room(epoch)
        {
            return;
        }
        let mut leaves = self.pq_active_leaves(epoch, last);
        if xone_consensus::v2::pq_keys_root::pq_keys_root(&leaves).ok() != Some(roots.pq_keys_root)
        {
            leaves.clear();
        }
        let (digest, _, _) = Self::pq_epoch_digest(epoch, epoch_len, &roots);
        let leansig_leaf = self.pq_attestation_leaf(last).map(|(_, l)| l);
        self.epoch_attestations
            .open(epoch, last, digest, leaves, leansig_leaf);
    }

    /// The V2 round of the epoch's last block `last` and the leanSig epoch-attestation leaf
    /// `1 + 4 * (round - r0) + 3`; `None` without that header or without r0.
    #[cfg(feature = "pq-devnet")]
    fn pq_attestation_leaf(&self, last: B256) -> Option<(u64, u32)> {
        use xone_evm::pq_leansig as ls;
        let round = {
            let h = self.core.hist.read();
            let h = h.header_by_hash(last)?;
            h.extra_fields_v3()
                .map(|e| e.round)
                .or_else(|_| h.extra_fields_v2().map(|e| e.round))
                .ok()?
        };
        let origin = xone_consensus::v2::hybrid::leansig_origin_of(self.core.spec.chain_id)?;
        Some((
            round,
            ls::consensus_leaf(round, origin, ls::MSG_EPOCH_ATTESTATION)?,
        ))
    }

    #[cfg(feature = "pq-devnet")]
    fn pq_try_enqueue_epoch_proof(&mut self, epoch: u64) {
        use xone_consensus::v2::pq_epoch_prover::{EpochProofInput, EpochQuorumAttestation};
        use xone_consensus::v2::pq_keys_root::prove_inclusion;

        if self.epoch_prover.is_none() || self.epoch_proved_or_queued.contains(&epoch) {
            return;
        }
        let Some(prover) = self.epoch_prover.as_ref() else {
            return;
        };
        let Some((roots, epoch_len)) = self
            .pq
            .as_ref()
            .and_then(|pq| pq.epoch_view().get(epoch).map(|r| (r, pq.epoch_len())))
        else {
            return;
        };
        if !self
            .epoch_attestations
            .is_open(epoch, roots.last_block_hash)
        {
            return;
        }
        let Some((leaves, signatures)) = self.epoch_attestations.verified(epoch) else {
            return;
        };
        if signatures.len() < usize::from(roots.min_quorum) {
            return;
        }
        let (_, sidecar_commitment, quorum_cert_count) =
            Self::pq_epoch_digest(epoch, epoch_len, &roots);
        let mut verified = Vec::with_capacity(signatures.len());
        for (&candidate, sig) in signatures {
            let Some(leaf) = leaves.iter().find(|l| l.candidate == candidate) else {
                continue;
            };
            let Ok((_, key_proof)) = prove_inclusion(leaves, candidate) else {
                continue;
            };
            verified.push(EpochQuorumAttestation {
                leaf: leaf.clone(),
                key_proof,
                signature: sig.clone(),
            });
        }
        if verified.len() < usize::from(roots.min_quorum) {
            return;
        }
        // Rebuild the v0.6 public inputs from the canonical chain; a reorg since the epoch was
        // recorded changes the hash, and the job waits for the epoch to be recorded again.
        let v06_public_inputs = match roots.public_inputs_hash {
            None => None,
            Some(h) => {
                let start = epoch.saturating_mul(epoch_len);
                let reader = self.core.chain.reader();
                let hashes: Option<Vec<B256>> = (start..start.saturating_add(epoch_len))
                    .map(|n| reader.canonical_hash(n))
                    .collect();
                let v06 = hashes.and_then(|hashes| {
                    Self::pq_v06_public_inputs(
                        &self.core,
                        epoch,
                        epoch_len,
                        &hashes,
                        roots.headers_root,
                        roots.pq_keys_root,
                        &|i| reader.header(hashes[i]),
                    )
                });
                match v06 {
                    Some(v06) if v06.public_inputs_hash() == h => Some(v06),
                    _ => return,
                }
            }
        };
        let input = EpochProofInput {
            epoch,
            last_block_hash: roots.last_block_hash,
            headers_root: roots.headers_root,
            pq_keys_root: roots.pq_keys_root,
            prev_epoch_proof_hash: B256::ZERO,
            sidecar_commitment,
            quorum_cert_count,
            quorum_threshold: roots.min_quorum,
            attestations: verified,
            v06_public_inputs,
        };
        let att_count = input.attestations.len();
        match prover.commit_epoch(input) {
            Ok(()) => {
                self.epoch_proved_or_queued.insert(epoch);
                while self.epoch_proved_or_queued.len() > 64 {
                    if let Some(&oldest) = self.epoch_proved_or_queued.first() {
                        self.epoch_proved_or_queued.remove(&oldest);
                    } else {
                        break;
                    }
                }
                tracing::info!(
                    target: "pq_epoch_prover",
                    epoch,
                    attestations = att_count,
                    min_quorum = roots.min_quorum,
                    "queued live Option B epoch proof job"
                );
            }
            Err(e) => {
                tracing::debug!(
                    target: "pq_epoch_prover",
                    epoch,
                    error = %e,
                    "skipped Option B epoch proof enqueue"
                );
            }
        }
    }

    async fn on_event(&mut self, ev: Event) {
        self.charge_deferred_frame_refusals();
        match ev {
            #[cfg(feature = "pq-devnet")]
            Event::RetainedSidecarRequest { request, .. } => {
                self.pq_serve_retained_sidecar(request)
            }
            Event::Connected {
                peer,
                version,
                rank,
                head,
                ..
            } => {
                tracing::debug!(
                    target: "chain",
                    %head,
                    rank,
                    peer = %short(&peer),
                    mono_ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    "received Status"
                );
                eprintln!(
                    "chain: peer {} connected, eth/{version}, rank {rank}",
                    short(&peer)
                );
                self.known.insert(
                    peer,
                    Peer {
                        version,
                        rank,
                        head,
                        shown: head,
                        cap: PeerCap::default(),
                    },
                );
                #[cfg(feature = "pq-devnet")]
                {
                    // Refresh the sync state before the new peer can exchange 0xe6..=0xe8.
                    self.pq_refresh_syncing();
                    if let Some(pq) = self.pq.as_mut() {
                        pq.on_connected(peer, version);
                    }
                }
                // geth `syncTransactions`: the new peer is sent the pending pool
                self.pool.sync_new_peer(&peer, version);
                // geth starts a header fetch only when the peer is ahead. Under Ethereum
                // rules a peer that advertised our exact head (eth/69 Status.latestHash)
                // must not get an immediate GetBlockHeaders: that request is wire code 19
                // and races Hive BlockRangeUpdateInvalid / NewPooledTxs.
                // Mark tx intake open the same way an empty continuation would (geth
                // acceptTxs when not syncing). XDC still polls for the caught-up proof.
                let (ours_n, ours) = self.core.head();
                // A fresh XDC chain (head = genesis) has no block above ours for a continuation to prove,
                // so a peer advertising our genesis is the caught-up proof; the first sealer would otherwise
                // wait forever (ops/devnet/gate-d.sh: x never sealed block 1).
                if self.is_pos_head()
                    || (head == ours
                        && (self.core.spec.ethereum_rules
                            || (ours_n == 0
                                && self.inflights.is_empty()
                                && self.batch.is_none()
                                && self.known.values().all(|p| p.head == ours))))
                {
                    let (number, _) = self.core.head();
                    self.progress.confirmed.store(true, Ordering::Relaxed);
                    self.mark_verified(number);
                    let _ = self.txs.open();
                } else {
                    self.kick();
                }
            }
            Event::Disconnected { peer, .. } => {
                #[cfg(feature = "pq-devnet")]
                if let Some(pq) = self.pq.as_mut() {
                    let actions = pq.on_disconnected(&peer);
                    self.pq_apply(actions);
                }
                #[cfg(feature = "pq-devnet")]
                self.pq_sync_refs
                    .retain(|(p, r)| *p != peer || self.peers.pq_cert_wanted(r));
                self.known.remove(&peer);
                self.drop_claim(&peer);
                self.forget_announced(&peer);
                self.fetch_released();
                // the proof was bound to a peer session
                self.progress.confirmed.store(false, Ordering::Relaxed);
                #[cfg(feature = "pq-devnet")]
                // Recompute after the peer left: without peers the caught-up state ends.
                self.pq_refresh_syncing();
                if self.inflights.remove(&peer).is_some() {
                    if let Some(b) = self.batch.as_mut() {
                        b.release(&peer);
                    }
                }
                self.kick();
            }
            Event::Message { peer, msg, .. } => match msg {
                #[cfg(feature = "pq-devnet")]
                Message::Opaque { code, ref item }
                    if matches!(
                        code,
                        xone_net::eth::codes::VOTE_ANNOUNCE | xone_net::eth::codes::VOTE_BODY
                    ) =>
                {
                    self.pq_advance_head();
                    self.pq_on_vote_gossip(&peer, code, &item.0);
                }
                #[cfg(feature = "pq-devnet")]
                Message::Opaque {
                    code: xone_net::eth::codes::SYNC_INFO,
                    ref item,
                } => {
                    let mut slice = item.0.as_ref();
                    if let Ok(info) =
                        <xone_primitives::SyncInfoRef as alloy_rlp::Decodable>::decode(&mut slice)
                    {
                        if slice.is_empty() {
                            self.pq_remember_sync_ref(peer, info);
                            // Fetch by hash only what is not held. A TC that came attached in a
                            // verified TC sidecar is held under its certificate hash
                            // (`pq_hold_sidecar_tc`), so it is not fetched again.
                            use xone_net::pq_sidecar::CertKind;
                            for (kind, hash) in [
                                (CertKind::Qc, info.highest_qc_hash),
                                (CertKind::Tc, info.highest_tc_hash),
                            ] {
                                if self.pq_held_cert(kind, hash).is_none() {
                                    let _ = self.peers.request_missing_cert(&peer, kind, hash);
                                }
                            }
                        }
                    }
                }
                #[cfg(feature = "pq-devnet")]
                Message::Opaque { code, ref item }
                    if xone_net::eth::codes::PQ_WIRE_RESERVED.contains(&code) =>
                {
                    self.pq_advance_head();
                    if code == xone_net::pq_sidecar::SIDECAR_CODE
                        && item.0.starts_with(xone_net::pq_sidecar::TC_SIDECAR_MAGIC)
                    {
                        if self.pq.is_some()
                            && self.pq_on_tc_sidecar(peer, &item.0) == Judged::Invalid
                        {
                            // malformed, or the TC signatures fail cryptographic verification
                            // against the timeout keys and masternodes of the TC's epoch
                            self.peers.disconnect(
                                &peer,
                                xone_net::rlpx::DisconnectReason::SubprotocolError,
                            );
                        }
                    } else if code == xone_net::pq_sidecar::SIDECAR_CODE
                        && item.0.starts_with(xone_net::pq_sidecar::CERT_RESP_MAGIC)
                    {
                        // Hash-validated by CertRefFetcher in peer sessions; never inserted into
                        // SidecarStore. Verify the certificate and apply it to pending SyncInfoRefs.
                        self.pq_on_cert_response(&peer, &item.0);
                    } else if !self.pq_on_awaited_sidecar(peer, code, &item.0).await {
                        let actions = self.pq.as_mut().and_then(|pq| {
                            let reader = self.core.chain.reader();
                            pq.on_message_with(&peer, code, &item.0, |h| reader.header(h).is_some())
                        });
                        if let Some(actions) = actions {
                            self.pq_apply(actions);
                        }
                        if code == xone_net::pq_sidecar::SIDECAR_CODE {
                            if let Ok(chunk) = xone_net::pq_sidecar::SidecarChunk::decode(&item.0) {
                                if let Some(header) =
                                    self.core.chain.reader().header(chunk.block_hash)
                                {
                                    if let Ok(extra) = header.extra_fields_v3() {
                                        if let Some(pq) = self.pq.as_mut() {
                                            let _ = pq.gossip_mut().sidecars_mut().settle(
                                                chunk.epoch,
                                                chunk.block_hash,
                                                |raw| sidecar_matches(&header, &extra, raw),
                                            );
                                        }
                                    }
                                }
                                if let Some(payload) = self.pq.as_ref().and_then(|pq| {
                                    pq.gossip()
                                        .sidecars()
                                        .get_in_memory(chunk.epoch, chunk.block_hash)
                                }) {
                                    if let Ok(decoded) =
                                        xone_net::pq_sidecar::ConsensusSidecarPayload::decode(
                                            &payload,
                                        )
                                    {
                                        self.core.v06.record_settled_qc_sigs(
                                            chunk.block_hash,
                                            decoded.qc_sigs,
                                        );
                                    }
                                    self.peers.cache_pq_sidecar(
                                        chunk.epoch,
                                        chunk.block_hash,
                                        chunk.scheme_id,
                                        payload,
                                    );
                                    self.pq_note_sidecar_complete(
                                        chunk.epoch,
                                        chunk.block_hash,
                                        &peer,
                                    );
                                }
                            }
                        }
                        if code == xone_net::pq_sidecar::SIDECAR_CODE {
                            self.pq_ingest_attestation_sidecar(peer, &item.0);
                        }
                    }
                }
                Message::BlockHeaders { id, headers } if self.matches(&peer, id) => {
                    match self.inflights.get(&peer).map(|i| &i.stage) {
                        Some(Stage::Headers(origin)) => {
                            let origin = *origin;
                            self.on_headers(peer, origin, headers).await;
                        }
                        Some(Stage::Fork(_)) => self.on_fork_headers(peer, headers),
                        #[cfg(feature = "pq-devnet")]
                        Some(Stage::ProofHeaders(origin)) => {
                            let origin = *origin;
                            self.on_proof_headers(peer, origin, headers);
                        }
                        _ => {}
                    }
                }
                Message::BlockBodies { id, bodies } if self.matches(&peer, id) => {
                    if !bodies.is_empty() {
                        self.progress
                            .last_peer_block
                            .store(super::core::now(), Ordering::Relaxed);
                    }
                    self.on_bodies(peer, bodies).await;
                }
                Message::NewBlock(nb) => {
                    self.progress
                        .last_peer_block
                        .store(super::core::now(), Ordering::Relaxed);
                    #[cfg(feature = "pq-devnet")]
                    self.pq_await_sidecar(&peer, &nb);
                    self.on_new_block(peer, nb).await
                }
                // eth/69 BlockRangeUpdate (validated by the session): the peer's latest block
                // raises its rank, as a NewBlock's TD does before eth/69.
                Message::Opaque {
                    code: xone_net::eth::codes::BLOCK_RANGE_UPDATE,
                    item,
                } => {
                    if let Some((_, latest, hash)) = xone_net::eth::block_range(&item.0) {
                        if let Some(p) = self.known.get_mut(&peer) {
                            p.rank = p.rank.max(latest);
                            p.head = hash;
                            p.shown = hash;
                        }
                        if latest > 0 {
                            self.mark_claim(peer, latest);
                        }
                    }
                }
                Message::NewBlockHashes(list) => {
                    // a message holds up to 10 MiB of entries (about 240,000): only the first
                    // `MAX_BLOCK_ANNOUNCES` are read, so one message is a bounded amount of work
                    let list = announces_read(&list);
                    for a in list {
                        self.log_receive("NewBlockHashes", a.number, a.hash, &peer);
                    }
                    if let Some(a) = list.iter().max_by_key(|a| a.number) {
                        let m = a.number;
                        if let Some(p) = self.known.get_mut(&peer) {
                            p.head = a.hash;
                            p.shown = a.hash;
                        }
                        self.mark_claim(peer, m);
                        if m > self.core.head().0 {
                            self.progress.confirmed.store(false, Ordering::Relaxed);
                        }
                    }
                    self.kick();
                }
                Message::Transactions(raws) => {
                    self.on_txs(peer, &raws);
                }
                // only an answer to an open request is taken
                Message::PooledTransactions { id, txs } => {
                    if self
                        .tx_reqs
                        .answer(&peer, TxAsk::Pooled, id, Instant::now())
                    {
                        self.on_pooled_answer(peer, id, &txs);
                    } else {
                        tracing::debug!(target: "chain", "unsolicited PooledTransactions from {} dropped", short(&peer));
                    }
                }
                Message::NewPooledHashes(ann) => {
                    self.on_announce(peer, &ann);
                }
                Message::Cells {
                    id,
                    hashes,
                    cells,
                    mask,
                } => {
                    if let Some(asked) = self.tx_reqs.answer_cells(&peer, id, mask, Instant::now())
                    {
                        self.on_cells(peer, &hashes, &cells, mask, &asked);
                    } else {
                        tracing::debug!(target: "chain", "unsolicited Cells from {} dropped", short(&peer));
                    }
                }
                // geth `Bfter.Vote`/`Timeout`/`SyncInfo` (`eth/bft/handler.go:187-229`): a validator verifies
                // and handles every BFT message of its peers. On an XDPoS V2 chain every node gets them: a node
                // without `--mine` verifies and relays them (`producer::Relay`).
                Message::Bft(m) => {
                    #[cfg(feature = "pq-devnet")]
                    if let Some(pq) = self.pq.as_mut() {
                        pq.on_full_vote(&m.encode_body());
                    }
                    if let Some(tx) = &self.bft {
                        let head = self.core.head().0;
                        if bft_far_ahead(&m, head, self.core.spec.xdpos.epoch) {
                            self.bft_ahead += 1;
                            if self.bft_ahead.is_power_of_two() {
                                tracing::debug!(target: "chain", "BFT message for block {} past head {head} dropped before the queue; {} so far", bft_needs(&m), self.bft_ahead);
                            }
                        } else if self.bft_rate.allow(peer, Instant::now()) {
                            forward_bft(tx, peer, m, head, &mut self.bft_dropped);
                        }
                    }
                }
                Message::Sub { sub, code, body } if sub.is_request(code) => {
                    // a full queue drops the request; the peer times out and asks again
                    let _ = self.snap.try_send((peer, sub, code, body));
                }
                _ => {}
            },
        }
    }

    async fn run(mut self, mut events: Receiver<Event>, mut stop: watch::Receiver<bool>) {
        let mut tick = interval(Duration::from_secs(1));
        loop {
            tokio::select! {
                _ = stop.changed() => break,
                ev = events.recv() => match ev {
                    Some(ev) => {
                        self.on_event(ev).await;
                        self.drain_wants();
                    }
                    None => break,
                },
                _ = tick.tick() => {
                    self.charge_deferred_frame_refusals();
                    self.drain_wants();
                    #[cfg(feature = "pq-devnet")]
                    {
                        self.pq_advance_head();
                        if let Some(pq) = self.pq.as_mut() {
                            let actions = pq.on_tick();
                            let (retry, slow) = pq.on_vote_tick();
                            self.pq_apply(actions);
                            // announced a body and did not serve it in time: a light score, so an
                            // honest peer that is slow once in a while stays
                            for peer in slow {
                                self.peers
                                    .report(&peer, xone_primitives::limits::Offence::Useless);
                            }
                            for (peer, code, body) in retry {
                                let msg = Message::Opaque {
                                    code,
                                    item: xone_net::eth::Raw(body.into()),
                                };
                                let _ = self.peers.send(&peer, msg);
                            }
                        }
                        self.peers.pq_vote_tick();
                        let avail = self.peers.pq_sidecar_tick();
                        self.pq_report_sidecar_actions(&avail);
                        super::pq_gossip::record_sidecar_availability(
                            self.peers.pq_sidecar_avail_stats(),
                            self.sidecar_wait.blocks.len(),
                        );
                        self.pq_batch_sidecar_tick().await;
                        self.pq_check_waiting_attestations();
                        for (kind, hash) in self.peers.pq_cert_fetch_tick() {
                            tracing::debug!(
                                target: "chain",
                                ?kind,
                                %hash,
                                "SyncInfoRef certificate fetch timed out; round-timeout recovery proceeds"
                            );
                            self.pq_sync_refs.retain(|(_, r)| match kind {
                                xone_net::pq_sidecar::CertKind::Qc => r.highest_qc_hash != hash,
                                xone_net::pq_sidecar::CertKind::Tc => r.highest_tc_hash != hash,
                            });
                        }
                    }
                    let now = Instant::now();
                    let expired: Vec<_> = self
                        .inflights
                        .values()
                        .filter(|i| i.deadline <= now)
                        .map(|i| i.peer)
                        .collect();
                    for p in expired {
                        self.record_timeout(p);
                        let sibling = self.sibling_asked_of(&p);
                        self.ban(p, "request timed out");
                        if let Some(hash) = sibling {
                            self.ask_another_for_sibling(hash);
                        }
                    }
                    self.banned.retain(|_, t| *t > now);
                    self.custody_tick(now);
                    self.fetch_tick(now);
                    let fallback = self.avail.expire(now.into_std());
                    self.send_cell_fetches(fallback);
                    self.import_parked().await;
                    // a quiet follower polls once a second: that is how it learns of blocks that no
                    // peer announced, and the empty answer is the caught-up proof
                    self.kick();
                }
            }
        }
    }
}

pub struct ChainService {
    core: Arc<Core>,
    rt: Handle,
    net: NetHandle,
    pool: Arc<PoolShared>,
    pub progress: Arc<Progress>,
    events: Option<Receiver<Event>>,
    bft: Option<BftIntake>,
    stop: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
    gate: crate::diskguard::ImportGate,
    stop_at: Option<B256>,
    halt: Arc<crate::syncstop::Halt>,
    ingress: crate::config::TxIngress,
    /// `--p2p.maxupload`.
    budget: Option<Arc<super::upload_budget::UploadBudget>>,
    /// `--net.serve-cells` / `--net.eth73`.
    serve_cells: bool,
    /// Shared with the producer: votes for a missing block.
    wants: BlockWants,
    /// Option B off-critical-path epoch prover daemon (non-masternode full nodes only).
    #[cfg(feature = "pq-devnet")]
    epoch_prover: Option<Arc<super::pq_epoch_prover::EpochProverDaemon>>,
    /// Validator-side PQ epoch attestation signer (`--mine.pq-key` on validator nodes only).
    #[cfg(feature = "pq-devnet")]
    epoch_attestation_signer: Option<Arc<EpochAttestationSigner>>,
    /// [`crate::config::Config::retain_pq_sidecars`]: keep PQ sidecars across all epochs.
    #[cfg(feature = "pq-devnet")]
    retain_pq_sidecars: bool,
    /// `--pq.sidecar.disk-bytes` and `--pq.sidecar.disk-entries`.
    #[cfg(feature = "pq-devnet")]
    pq_sidecar_disk: (u64, usize),
    #[cfg(feature = "pq-devnet")]
    pq_sidecar_retain_blocks: u64,
    /// The follower, the event pump and the data server are critical workers.
    supervisor: crate::lifecycle::Supervisor,
}

impl ChainService {
    pub fn with_supervisor(mut self, s: crate::lifecycle::Supervisor) -> Self {
        self.supervisor = s;
        self
    }

    #[cfg(feature = "pq-devnet")]
    pub fn with_epoch_prover(
        mut self,
        prover: Option<Arc<super::pq_epoch_prover::EpochProverDaemon>>,
    ) -> Self {
        self.epoch_prover = prover;
        self
    }

    #[cfg(feature = "pq-devnet")]
    pub fn with_epoch_attestation_signer(
        mut self,
        signer: Option<Arc<EpochAttestationSigner>>,
    ) -> Self {
        self.epoch_attestation_signer = signer;
        self
    }

    pub fn with_gate(mut self, gate: crate::diskguard::ImportGate) -> Self {
        self.gate = gate;
        self
    }

    /// `--p2p.maxupload`: the daily budget for bodies, receipts and snap answers.
    pub fn with_upload_budget(mut self, b: Option<super::upload_budget::UploadBudget>) -> Self {
        self.budget = b.map(Arc::new);
        self
    }

    /// `--net.serve-cells` / `--net.eth73`: answer inbound `GetCells` from the held cells.
    pub fn with_serve_cells(mut self, on: bool) -> Self {
        self.serve_cells = on;
        self
    }

    /// `--txpool.ingress`.
    pub fn with_ingress(mut self, ingress: crate::config::TxIngress) -> Self {
        self.ingress = ingress;
        self
    }

    /// `--synctarget`: import nothing above this block.
    pub fn with_stop_at(mut self, target: Option<B256>) -> Self {
        self.stop_at = target;
        self
    }

    /// `--halt.block` / `--halt.time`: import nothing past it.
    pub fn with_halt(mut self, halt: Arc<crate::syncstop::Halt>) -> Self {
        self.halt = halt;
        self
    }

    /// Shared with the producer so a vote for an unknown hash can fetch that block.
    pub fn with_wants(mut self, wants: BlockWants) -> Self {
        self.wants = wants;
        self
    }

    pub fn new(
        core: Arc<Core>,
        rt: Handle,
        net: NetHandle,
        pool: Arc<PoolShared>,
        events: Receiver<Event>,
        bft: Option<BftIntake>,
    ) -> Self {
        let progress = Arc::new(Progress::default());
        let (n, _) = core.head();
        progress.start.store(n, Ordering::Relaxed);
        progress.highest.store(n, Ordering::Relaxed);
        progress.proven.store(n, Ordering::Relaxed);
        #[cfg(feature = "pq-devnet")]
        let retain_pq_sidecars = core.archive;
        Self {
            core,
            rt,
            net,
            pool,
            progress,
            events: Some(events),
            bft,
            stop: watch::channel(false).0,
            task: None,
            gate: Default::default(),
            stop_at: None,
            halt: Default::default(),
            ingress: Default::default(),
            budget: None,
            serve_cells: false,
            wants: BlockWants::default(),
            #[cfg(feature = "pq-devnet")]
            epoch_prover: None,
            #[cfg(feature = "pq-devnet")]
            epoch_attestation_signer: None,
            #[cfg(feature = "pq-devnet")]
            retain_pq_sidecars,
            #[cfg(feature = "pq-devnet")]
            pq_sidecar_disk: (
                xone_net::pq_sidecar::MAX_SIDECAR_DISK_BYTES,
                xone_net::pq_sidecar::MAX_SIDECAR_DISK_ENTRIES,
            ),
            #[cfg(feature = "pq-devnet")]
            pq_sidecar_retain_blocks: 0,
            supervisor: Default::default(),
        }
    }

    /// Set PQ sidecar retention from [`crate::config::Config::retain_pq_sidecars`].
    #[cfg(feature = "pq-devnet")]
    pub fn with_retain_pq_sidecars(mut self, retain: bool) -> Self {
        self.retain_pq_sidecars = retain;
        self
    }

    /// Set `--pq.sidecar.retain-blocks`.
    #[cfg(feature = "pq-devnet")]
    pub fn with_pq_sidecar_retain_blocks(mut self, blocks: u64) -> Self {
        self.pq_sidecar_retain_blocks = blocks;
        self
    }

    /// Set the sidecar disk budget from `--pq.sidecar.disk-bytes` and `--pq.sidecar.disk-entries`.
    #[cfg(feature = "pq-devnet")]
    pub fn with_pq_sidecar_disk(mut self, bytes: u64, entries: usize) -> Self {
        self.pq_sidecar_disk = (bytes, entries);
        self
    }
}

impl Service for ChainService {
    fn name(&self) -> &str {
        "chain"
    }

    fn start(&mut self) -> Result<(), ServiceError> {
        let mut events = self
            .events
            .take()
            .ok_or_else(|| ServiceError("chain service restarted".into()))?;
        let (snap, rx) = mpsc::channel(64);
        let sup = self.supervisor.clone();
        sup.task(
            &self.rt,
            "snap-server",
            SnapServer::new(self.core.clone(), self.net.peers.clone())
                .with_budget(self.budget.clone())
                .run(rx),
        );
        let f = Follower {
            snap,
            core: self.core.clone(),
            peers: self.net.peers.clone(),
            pool: self.pool.clone(),
            progress: self.progress.clone(),
            known: HashMap::new(),
            banned: HashMap::new(),
            rested: HashMap::new(),
            started: Instant::now(),
            bad_txs: HashMap::new(),
            next_id: 0,
            avail: super::custody::Availability::default(),
            ann: Announced::default(),
            blob_sidecars: BlobSidecars::default(),
            pending_cell_replies: PendingCellReplies::default(),
            tx_reqs: TxRequests::default(),
            inflights: HashMap::new(),
            batch: None,
            bft: self.bft.take(),
            #[cfg(feature = "pq-devnet")]
            pq: pq_gossip_for(
                &self.core.spec,
                self.retain_pq_sidecars,
                Some(self.core.dir.as_path()),
                self.pq_sidecar_disk,
            )
            .map(|pq| pq.with_retain_blocks(self.pq_sidecar_retain_blocks))
            .map(|pq| pq.with_epoch_prover(self.epoch_prover.clone()))
            .map(|g| g.with_sig_cache(self.core.v06.sig_cache().clone())),
            #[cfg(feature = "pq-devnet")]
            pq_p0_sampled_head: None,
            #[cfg(feature = "pq-devnet")]
            pq_streamed_head: None,
            #[cfg(feature = "pq-devnet")]
            pq_epoch_keys_root_cache: std::collections::BTreeMap::new(),
            #[cfg(feature = "pq-devnet")]
            pq_epoch_roster_size_cache: std::collections::BTreeMap::new(),
            #[cfg(feature = "pq-devnet")]
            pq_hist: None,
            #[cfg(feature = "pq-devnet")]
            pq_hist_next: 0,
            #[cfg(feature = "pq-devnet")]
            pq_hist_committed: std::collections::BTreeMap::new(),
            #[cfg(feature = "pq-devnet")]
            pq_hist_v06_hash: std::collections::BTreeMap::new(),
            #[cfg(feature = "pq-devnet")]
            pq_hist_tried: std::collections::BTreeSet::new(),
            #[cfg(feature = "pq-devnet")]
            pq_hist_cov_epoch: 0,
            #[cfg(feature = "pq-devnet")]
            pq_hist_reads: 0,
            #[cfg(feature = "pq-devnet")]
            epoch_prover: self.epoch_prover.clone(),
            #[cfg(feature = "pq-devnet")]
            epoch_attestation_signer: self.epoch_attestation_signer.clone(),
            #[cfg(feature = "pq-devnet")]
            epoch_attestations: Default::default(),
            #[cfg(feature = "pq-devnet")]
            epoch_attested: std::collections::BTreeSet::new(),
            #[cfg(feature = "pq-devnet")]
            epoch_proved_or_queued: std::collections::BTreeSet::new(),
            #[cfg(feature = "pq-devnet")]
            pq_sync_refs: std::collections::VecDeque::new(),
            #[cfg(feature = "pq-devnet")]
            pq_fetched_certs: std::collections::BTreeMap::new(),
            #[cfg(feature = "pq-devnet")]
            pq_fetched_cert_order: std::collections::VecDeque::new(),
            gate: self.gate.clone(),
            stop_at: self.stop_at,
            halt: self.halt.clone(),
            txs: TxIntake::default(),
            ingress: self.ingress,
            wants: self.wants.clone(),
            mark: Mark {
                verified: self.progress.proven.load(Ordering::Relaxed),
                claims: HashMap::new(),
                corroborated_claims: HashMap::new(),
                linked: HashMap::new(),
            },
            bft_dropped: 0,
            bft_ahead: 0,
            bft_rate: BftRate::default(),
            #[cfg(feature = "pq-devnet")]
            tc_rate: BftRate::default(),
            #[cfg(feature = "pq-devnet")]
            att_failed: BftRate::default(),
            deferred: Vec::new(),
            sibling_asks: Default::default(),
            sibling_relays: Default::default(),
            future: FutureQueue::default(),
            #[cfg(feature = "pq-devnet")]
            sidecar_wait: SidecarWait::default(),
            clock: now,
        };
        // Data requests are answered by a task of their own; the follower gets the rest.
        let mut server = Server {
            core: self.core.clone(),
            peers: self.net.peers.clone(),
            pool: self.pool.clone(),
            serving: Arc::new(Semaphore::new(SERVING)),
            jobs: ServeJobs::new(SERVING + SERVE_QUEUE),
            budget: self.budget.clone(),
            serve_cells: self.serve_cells,
        };
        let (fwd, rest) = mpsc::channel(1024);
        let senders = self.core.senders.clone();
        sup.task(&self.rt, "peer-events", async move {
            while let Some(ev) = events.recv().await {
                // the senders of a block are recovered as it arrives, while the follower imports the
                // blocks before it (geth `SenderCacher`)
                if let Event::Message { msg, .. } = &ev {
                    let txs: Vec<Bytes> = match msg {
                        Message::BlockBodies { bodies, .. } => bodies
                            .iter()
                            .flat_map(|b| b.transactions.iter().map(from_wire))
                            .collect(),
                        Message::NewBlock(nb) => {
                            nb.block.transactions.iter().map(from_wire).collect()
                        }
                        _ => vec![],
                    };
                    senders.warm(txs);
                }
                match ev {
                    Event::Message { peer, msg, .. } if for_server(&msg) => {
                        server.serve(&peer, &msg)
                    }
                    ev => {
                        if fwd.send(ev).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
        self.task = Some(sup.task(&self.rt, "follower", f.run(rest, self.stop.subscribe())));
        let (n, h) = self.core.head();
        eprintln!("chain: following from block {n} {h}");
        Ok(())
    }

    fn stop(&mut self) {
        self.stop.send_replace(true);
        if let Some(t) = self.task.take() {
            // a block being imported finishes first; the node's own deadline bounds the wait
            let _ = self
                .rt
                .block_on(async { timeout(Duration::from_millis(1500), t).await });
        }
        match self.core.checkpoint() {
            Ok(Some(n)) => eprintln!("chain: state checkpoint of block {n} written"),
            Ok(None) => {}
            Err(e) => eprintln!("chain: no checkpoint written: {e}"),
        }
    }
}

/// The per-transaction cell lists of a `Cells` reply, which is one RLP list of lists. The outer items are
/// counted before anything is allocated: a 10 MiB list of empty lists decodes to about
/// 26 bytes of memory per wire byte, so a count other than `want` is refused unread. Each cell must be a
/// string of [`CELL_BYTES`]: an inner list of empty strings would decode to 32 bytes per wire byte.
///
/// `pub` and hidden only so `tests/cells_alloc.rs` can count the bytes a refusal allocates.
#[doc(hidden)]
pub fn decode_cells(cells: &Raw, want: usize) -> Result<Vec<Vec<Bytes>>, &'static str> {
    const MALFORMED: &str = "malformed cells";
    let mut buf = &cells.0[..];
    let outer = alloy_rlp::Header::decode(&mut buf).map_err(|_| MALFORMED)?;
    if !outer.list {
        return Err(MALFORMED);
    }
    let mut items = buf.get(..outer.payload_length).ok_or(MALFORMED)?;
    let mut n = 0usize;
    while !items.is_empty() {
        let h = alloy_rlp::Header::decode(&mut items).map_err(|_| MALFORMED)?;
        if !h.list {
            return Err(MALFORMED);
        }
        let mut tx_cells = items.get(..h.payload_length).ok_or(MALFORMED)?;
        items = &items[h.payload_length..];
        while !tx_cells.is_empty() {
            let c = alloy_rlp::Header::decode(&mut tx_cells).map_err(|_| MALFORMED)?;
            if c.list || c.payload_length != CELL_BYTES {
                return Err("cell of the wrong size");
            }
            tx_cells = tx_cells.get(c.payload_length..).ok_or(MALFORMED)?;
        }
        n += 1;
        if n > want {
            return Err("cells reply length mismatch");
        }
    }
    if n != want {
        return Err("cells reply length mismatch");
    }
    alloy_rlp::Decodable::decode(&mut &cells.0[..]).map_err(|_| MALFORMED)
}

/// The peers a received block `hash` from `from` is relayed to: every other peer whose last
/// announcement is not that block (a vote for it is no announcement), on a version that carries `NewBlock` (eth/69 to eth/72 dropped it).
fn relay_targets(known: &HashMap<PeerId, Peer>, from: &PeerId, hash: B256) -> Vec<PeerId> {
    known
        .iter()
        .filter(|(id, p)| *id != from && p.shown != hash && !(69..100).contains(&p.version))
        .map(|(id, _)| *id)
        .collect()
}

/// See [`Follower::may_import`]; also called from the blocking import task.
fn may_import(
    gate: &crate::diskguard::ImportGate,
    core: &Core,
    stop_at: Option<B256>,
    halt: &crate::syncstop::Halt,
    h: &Header,
) -> bool {
    !gate.stopped()
        && !crate::syncstop::reached(core, stop_at)
        && halt.allows(h.number, h.timestamp)
}

/// Whether a reply that carries `got` answers the request `want` sent to a peer of `version`: a peer whose framing
/// has request ids (eth/101 and public eth/66 and later, the same rule as `rid`) must echo the id, a bare one
/// (eth/100, or a peer not yet known) must send none.
fn reply_matches(version: Option<u64>, want: u64, got: Option<u64>) -> bool {
    let v = version.unwrap_or(100);
    got == (xone_net::eth::framing(v) == Framing::RequestId).then_some(want)
}

/// Verifies the body epoch proof of block `h` during a branch adoption, against the roots of its epoch
/// read from the chain as it is then: the epoch ends on the branch, and the recorded roots, if any,
/// are of the chain that the adoption drops. The same verdict as [`Follower::import_part`].
#[cfg(feature = "pq-devnet")]
fn check_branch_epoch_proof(
    core: &Core,
    epoch_len: u64,
    h: &Header,
    ep: &xone_net::pq_sidecar::BlockEpochProof,
) -> Result<(), (String, Fault)> {
    let refuse = |e: &str| (format!("block {}: {e}", h.number), Fault::Sender);
    // an epoch that has not ended below this block has no roots yet
    let ended = ep.epoch.saturating_add(1).saturating_mul(epoch_len) <= h.number;
    let roots = ended
        .then(|| {
            Follower::epoch_roots_of(core, ep.epoch, epoch_len, &mut |hash, header| {
                Follower::roster_size_of(core, ep.epoch, epoch_len, hash, header).unwrap_or(4)
            })
        })
        .flatten()
        .ok_or_else(|| refuse("no committed epoch roots for block body epoch proof"))?
        .0;
    if roots.verify_body_option_b(ep.epoch, &ep.proof_bytes) {
        Ok(())
    } else {
        Err(refuse(
            "block body epoch proof failed cryptographic verification",
        ))
    }
}

/// Cryptographically verify a WP v0.6 `ExtraFieldsV3` block's `ConsensusSidecarPayload` `raw`
/// against its header using the shared `PqVerifiedSigCache` before live import. `ahead` holds the
/// blocks of the header's own chain between the history and the header. `false` when a gap block in
/// `ahead` fixes its registry keys: nothing is checked, and the caller imports that block first.
/// `raw` is `None` for a block of an epoch whose committed proof verified and whose sidecar no peer
/// has (section 6, rule 5): the registry keys and the QC gap number are checked, the signatures not.
#[cfg(feature = "pq-devnet")]
fn check_v06_sidecar(
    core: &Core,
    header: &Header,
    ahead: &[(Header, Body)],
    raw: Option<&[u8]>,
) -> Result<bool, (String, Fault)> {
    let n = header.number;
    let refuse = |why: String| (format!("block {n}: {why}"), Fault::Sender);
    let extra = header
        .extra_fields_v3()
        .map_err(|e| refuse(format!("invalid ExtraFieldsV3: {e}")))?;
    let sidecar = raw
        .map(xone_net::pq_sidecar::ConsensusSidecarPayload::decode)
        .transpose()
        .map_err(|e| refuse(format!("malformed WP v0.6 consensus sidecar: {e}")))?;
    let ctx = core
        .hist
        .read()
        .sidecar_ctx(header, ahead)
        .map_err(|e| (format!("block {n}: {e}"), Fault::Unknown))?;
    let ctx = match ctx {
        Some(ctx) => ctx,
        None if ahead.is_empty() => {
            let why = format!("block {n}: the registry keys of its epoch are not known");
            return Err((why, Fault::Unknown));
        }
        None => return Ok(false),
    };
    let info = &extra.quorum_cert.proposed_block_info;
    let gap = extra.quorum_cert.gap_number;
    if gap != ctx.vote_gap {
        return Err(refuse(format!(
            "QC gap number {gap} is not {} of its epoch",
            ctx.vote_gap
        )));
    }
    let Some(sidecar) = sidecar else {
        return Ok(true);
    };
    let qc_msg_hash = xone_consensus::v2::cert::vote_digest(info, gap);
    let proposer = header.coinbase;
    let spec = &core.spec;
    let (vote_keys, seal_keys) = (ctx.keys.vote_keys.as_ref(), ctx.keys.seal_keys.as_ref());
    // The cache is keyed by the signature bytes and message; bind the stage's ECDSA
    // counterpart into the key so a cached post-quantum half never vouches for another
    // ECDSA counterpart.
    let cache_key = |sig: &[u8], ecdsa: Option<&[u8]>| -> Bytes {
        match ecdsa {
            Some(ec) => Bytes::from([sig, ec].concat()),
            None => Bytes::copy_from_slice(sig),
        }
    };
    let cache = core.v06.sig_cache();
    let seal_leansig = xone_consensus::v2::hybrid::seal_lean(
        spec,
        header,
        ctx.parent_switch,
        (ctx.keys.leansig_origin, ctx.keys.leansig_p2_origin),
    );
    xone_net::pq_sidecar::verify_extra_v3_sidecar(
        spec,
        header,
        &extra,
        &sidecar,
        &ctx.masternodes,
        |_, addr, sig, ec| {
            let msg = signer_msg(qc_msg_hash, addr, vote_keys);
            cache.verify_or_cache(&cache_key(sig, ec), msg, || {
                xone_consensus::v2::hybrid::sidecar_qc_signer_ok(
                    spec, vote_keys, info, gap, addr, sig, ec,
                )
            })
        },
        |seal_msg, sig, ec| {
            let msg = signer_msg(*seal_msg, proposer, seal_keys);
            cache.verify_or_cache(&cache_key(sig, ec), msg, || {
                xone_consensus::v2::hybrid::sidecar_seal_signer_ok_lean(
                    spec,
                    seal_keys,
                    seal_msg,
                    (n, extra.round),
                    seal_leansig,
                    proposer,
                    sig,
                    ec,
                )
            })
        },
    )
    .map_err(|e| {
        refuse(format!(
            "WP v0.6 consensus sidecar verification failed: {e}"
        ))
    })?;
    Ok(true)
}

#[cfg(feature = "pq-devnet")]
fn signer_msg(
    msg: B256,
    who: Address,
    keys: Option<&std::collections::BTreeMap<Address, Bytes>>,
) -> B256 {
    let key = keys.and_then(|k| k.get(&who)).map_or(&[][..], |k| &k[..]);
    keccak256([msg.as_slice(), who.as_slice(), key].concat())
}

/// True when the import failed only because the block's timestamp is ahead of our clock.
fn import_fault(core: &Core, e: &super::core::CoreError, blocks: &[(u64, B256)]) -> Fault {
    if is_early(e) {
        Fault::Early
    } else if core.refusal(e, blocks) == super::core::Refusal::Block {
        Fault::Sender
    } else {
        Fault::Local
    }
}

fn is_early(e: &super::core::CoreError) -> bool {
    use super::core::CoreError;
    use xone_consensus::verify::HeaderError;
    use xone_sync::chain::InsertError;
    matches!(
        e,
        CoreError::Insert {
            error: InsertError::Header(HeaderError::FutureBlock { .. }),
            ..
        }
    )
}

#[cfg(test)]
mod tests {
    /// geth #1567 parity: a block a few seconds ahead of our clock is dropped, its sender is not banned;
    /// any other import error still is.
    #[test]
    fn a_future_block_does_not_ban_its_sender() {
        use super::super::core::CoreError;
        use xone_consensus::verify::HeaderError;
        use xone_sync::chain::InsertError;
        let err = |e| CoreError::Insert {
            number: 5,
            error: InsertError::Header(e),
        };
        assert!(is_early(&err(HeaderError::FutureBlock {
            time: 12,
            now: 10
        })));
        assert!(!is_early(&err(HeaderError::InvalidVote)));
        assert!(!is_early(&CoreError::Inconsistent("x".into())));
    }

    use super::*;

    fn pid(b: u8) -> PeerId {
        PeerId::from([b; 64])
    }

    #[test]
    fn audit_a_reply_matches_the_framing_the_request_was_sent_with() {
        // eth/101 and public eth/66+ echo the id; eth/100 and an unknown peer send none
        for v in [101, 72, 69, 68, 66] {
            assert!(reply_matches(Some(v), 7, Some(7)), "eth/{v}");
            assert!(!reply_matches(Some(v), 7, Some(8)), "eth/{v} wrong id");
            assert!(!reply_matches(Some(v), 7, None), "eth/{v} no id");
        }
        for v in [Some(100), None] {
            assert!(reply_matches(v, 7, None));
            assert!(!reply_matches(v, 7, Some(7)));
        }
    }

    /// XDC-INT-03 (the geth bug: a request for block 0 never matched its reply and stayed queued). Here a reply
    /// matches by the request id of its framing, not by the origin number, and an in-flight request ends by its
    /// deadline or its peer leaving; and a request for block 0 is answered like any other.
    #[test]
    fn audit_xdc_int_03_a_request_for_block_zero_is_answered_and_matched_by_id_not_number() {
        let genesis = Header::default();
        let h = |n: u64| (n == 0).then(|| genesis.clone());
        let one = headers_answer(Some(0), 1, 0, false, h);
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].number, 0);
        // reverse from 0 stops after the genesis block
        assert_eq!(headers_answer(Some(0), 5, 0, true, h).len(), 1);
        // a bare (eth/100) reply matches whatever it holds, an id-framed one only its own id
        assert!(reply_matches(Some(100), 0, None));
        assert!(reply_matches(Some(101), 0, Some(0)));
        assert!(!reply_matches(Some(101), 0, None));
    }

    /// Headers carrying a 108-signer hybrid ML-DSA-65 QC (the PQ devnet row) are served
    /// under the byte budget, so a full 192-header request is answered within `MAX_MESSAGE`; the
    /// 192-header count cap itself is unchanged.
    #[test]
    fn hybrid_qc_headers_answer_stays_under_max_message() {
        use xone_primitives::pq_limits::{limits, HYBRID_MLDSA65, OVERHEADS};
        let l = limits(HYBRID_MLDSA65, 108, OVERHEADS);
        let h = |n: u64| {
            Some(Header {
                number: n,
                extra_data: vec![2; l.v2_extra].into(),
                ..Header::default()
            })
        };
        let out = headers_answer(Some(0), MAX_HEADERS_SERVE, 1, false, h);
        let bytes: usize = out.iter().map(alloy_rlp::Encodable::length).sum();
        assert!(!out.is_empty() && (out.len() as u64) < MAX_HEADERS_SERVE);
        assert!(bytes + OVERHEADS.response <= xone_net::eth::codes::MAX_MESSAGE);
        assert_eq!(MAX_HEADERS_SERVE, 192);
    }

    /// one peer hands the producer at most `BFT_PER_PEER_SEC` messages a second, so it
    /// cannot fill the shared channel alone; another peer and the next second are not held back.
    #[test]
    fn one_peer_has_a_bounded_bft_rate() {
        let mut r = BftRate::default();
        let t0 = Instant::now();
        for _ in 0..BFT_PER_PEER_SEC {
            assert!(r.allow(pid(1), t0));
        }
        assert!(!r.allow(pid(1), t0 + Duration::from_millis(900)));
        assert!(r.allow(pid(2), t0));
        assert!(r.allow(pid(1), t0 + Duration::from_secs(1)));
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(32))]
        /// Any bursts of any peers: a peer never gets more than two windows
        /// of messages through in one second (a window edge can add a second window). If
        /// `allow` admits everything, a burst past two windows fails the bound.
        #[test]
        fn bft_admission_is_bounded_per_peer_whatever_the_others_send(
            bursts in proptest::collection::vec(
                (0u8..3, 0u64..400, 1u32..=3 * BFT_PER_PEER_SEC),
                1..8,
            ),
        ) {
            let mut r = BftRate::default();
            let t0 = Instant::now();
            let mut at = 0u64;
            let mut admitted: HashMap<u8, Vec<u64>> = HashMap::new();
            for (peer, gap, n) in bursts {
                at += gap;
                for _ in 0..n {
                    if r.allow(pid(peer), t0 + Duration::from_millis(at)) {
                        admitted.entry(peer).or_default().push(at);
                    }
                }
            }
            for times in admitted.values() {
                for (i, t) in times.iter().enumerate() {
                    let span = times[i..].iter().take_while(|u| **u < t + 1000).count();
                    proptest::prop_assert!(span <= 2 * BFT_PER_PEER_SEC as usize);
                }
            }
        }
    }

    fn timeout_msg(round: u64) -> BftMessage {
        BftMessage::Timeout(xone_primitives::Timeout {
            round,
            signature: Bytes::new(),
            gap_number: 0,
        })
    }

    fn round_of(m: &BftMessage) -> u64 {
        match m {
            BftMessage::Timeout(t) => t.round,
            _ => unreachable!("tests queue timeouts only"),
        }
    }

    #[test]
    fn the_bft_queue_is_bounded_and_counts_drops() {
        // the producer is not reading; ten times the bound is sent, by enough peers that none is at its share
        let q = BftIntake::unpumped(BFT_QUEUE, BFT_QUEUE);
        let mut dropped = 0;
        for _ in 0..10 * BFT_QUEUE {
            forward_bft(&q, pid(9), timeout_msg(1), 0, &mut dropped);
        }
        let g = q.shared.queue.lock().unwrap();
        assert_eq!(g.now.len, BFT_QUEUE);
        assert_eq!(dropped, 9 * BFT_QUEUE as u64);
        drop(g);
        // drained: it takes messages again
        let mut g = q.shared.queue.lock().unwrap();
        assert!(g.pop().is_some());
        drop(g);
        assert!(forward_bft(&q, pid(9), timeout_msg(1), 0, &mut dropped));
    }

    /// A vote or timeout whose gap block, or a SyncInfo whose QC block, lies more than two epochs past the
    /// head is dropped before the queue; up to the window, and anything behind the head, is queued.
    #[test]
    fn a_bft_message_far_past_the_head_is_dropped_before_the_queue() {
        use xone_primitives::{BlockInfo, QuorumCert, SyncInfo, TimeoutCert, Vote};
        let epoch = 900;
        let head = 10_000;
        let edge = head + BFT_AHEAD_EPOCHS * epoch;
        let timeout = |gap| {
            BftMessage::Timeout(xone_primitives::Timeout {
                round: 1,
                signature: Bytes::new(),
                gap_number: gap,
            })
        };
        let info = |number| BlockInfo {
            hash: B256::ZERO,
            round: 1,
            number,
        };
        let vote = |gap| {
            BftMessage::Vote(Vote {
                proposed_block_info: info(head),
                signature: Bytes::new(),
                gap_number: gap,
            })
        };
        let sync = |number| {
            BftMessage::SyncInfo(SyncInfo {
                highest_quorum_cert: QuorumCert {
                    proposed_block_info: info(number),
                    signatures: vec![],
                    gap_number: 0,
                },
                highest_timeout_cert: TimeoutCert {
                    round: 0,
                    signatures: vec![],
                    gap_number: 0,
                },
            })
        };
        for m in [
            timeout(0),
            timeout(head),
            timeout(edge),
            vote(edge),
            sync(edge),
        ] {
            assert!(!bft_far_ahead(&m, head, epoch), "{m:?}");
        }
        for m in [
            timeout(edge + 1),
            vote(edge + 1),
            sync(edge + 1),
            vote(u64::MAX),
        ] {
            assert!(bft_far_ahead(&m, head, epoch), "{m:?}");
        }
        // a vote's own block does not count, only its gap block
        let mut far_block = vote(head);
        if let BftMessage::Vote(v) = &mut far_block {
            v.proposed_block_info.number = u64::MAX;
        }
        assert!(!bft_far_ahead(&far_block, head, epoch));
        // a chain spec with epoch 0 still has a window of two blocks, and the head never overflows
        assert!(!bft_far_ahead(&timeout(head + 2), head, 0));
        assert!(bft_far_ahead(&timeout(head + 3), head, 0));
        assert!(!bft_far_ahead(&timeout(u64::MAX), u64::MAX, epoch));
    }

    /// only a message whose gap block (or QC block) lies past the head goes to the `ahead` lane
    #[test]
    fn only_a_message_that_needs_a_block_past_the_head_goes_to_the_ahead_lane() {
        let timeout = |gap| {
            BftMessage::Timeout(xone_primitives::Timeout {
                round: 1,
                signature: Bytes::new(),
                gap_number: gap,
            })
        };
        let head = 10_000;
        assert!(!bft_past_head(&timeout(0), head));
        assert!(!bft_past_head(&timeout(head), head));
        assert!(bft_past_head(&timeout(head + 1), head));
        assert!(bft_past_head(&timeout(u64::MAX), head));
    }

    /// the follower's hand-off picks the lane: a timeout whose gap block is the head goes to the main lane, one
    /// at head + 1 to the side lane, and the main lane is taken first
    #[test]
    fn forward_bft_puts_a_message_past_the_head_in_the_side_lane() {
        let head = 10_000;
        let timeout = |gap| {
            BftMessage::Timeout(xone_primitives::Timeout {
                round: gap,
                signature: Bytes::new(),
                gap_number: gap,
            })
        };
        let q = BftIntake::unpumped(BFT_QUEUE, BFT_PER_PEER_QUEUED);
        let mut dropped = 0;
        let (at, past) = (timeout(head), timeout(head + 1));
        assert!(forward_bft(&q, pid(1), past, head, &mut dropped));
        assert!(forward_bft(&q, pid(1), at, head, &mut dropped));
        let mut g = q.shared.queue.lock().unwrap();
        assert_eq!((g.now.len, g.ahead.len), (1, 1));
        assert_eq!(round_of(&g.pop().unwrap().1), head);
        assert_eq!(round_of(&g.pop().unwrap().1), head + 1);
        assert!(g.pop().is_none());
        assert_eq!(dropped, 0);
    }

    /// 8 peers flood messages that need a block past the head: they fill only the small `ahead` lane, each
    /// peer within its share there, and a message the node can judge, queued after them, is taken first
    #[test]
    fn messages_past_the_head_wait_in_a_small_lane_behind_the_ones_the_node_can_judge() {
        let mut q = Lanes::new(BFT_QUEUE, BFT_PER_PEER_QUEUED);
        for round in 0..BFT_AHEAD_QUEUE as u64 {
            for f in 1..=8u8 {
                q.push(pid(f), timeout_msg(1_000_000 + round), true);
            }
        }
        assert_eq!(q.ahead.len, BFT_AHEAD_QUEUE);
        assert_eq!(q.now.len, 0);
        for f in 1..=8u8 {
            assert!(q.ahead.queued(&pid(f)) <= BFT_AHEAD_PER_PEER);
        }
        // a flooder's own judgeable message and an honest vote still get in, and come out first
        assert_eq!(q.push(pid(1), timeout_msg(7), false), Pushed::Queued);
        assert_eq!(q.push(pid(100), timeout_msg(8), false), Pushed::Queued);
        let first: Vec<u64> = (0..2).map(|_| round_of(&q.pop().unwrap().1)).collect();
        assert_eq!(first, vec![7, 8]);
        // then the ahead lane drains
        assert_eq!(std::iter::from_fn(|| q.pop()).count(), BFT_AHEAD_QUEUE);
    }

    /// one peer never holds more than its share, however fast it sends
    #[test]
    fn one_peer_cannot_hold_more_than_its_share_of_the_bft_queue() {
        let mut q = FairQueue::new(BFT_QUEUE, BFT_PER_PEER_QUEUED);
        for _ in 0..3 * BFT_PER_PEER_QUEUED {
            q.push(pid(1), timeout_msg(9));
        }
        assert_eq!(q.queued(&pid(1)), BFT_PER_PEER_QUEUED);
        // the rest of the queue is still open to others
        assert_eq!(q.push(pid(2), timeout_msg(1)), Pushed::Queued);
    }

    /// 8 peers send junk until the queue is full, as in a junk flood (unjudgeable messages cost
    /// the same to queue as any other); an honest relay then sends its 108 votes of a round. All
    /// 108 get in, and the producer reaches all of them within one message of every junk peer each, not
    /// after the 4096 queued before them. Before the quota the queue was FIFO and the 108 were
    /// dropped at the full queue.
    #[test]
    fn flooding_peers_cannot_crowd_honest_bft_votes_out_of_the_queue() {
        let mut q = FairQueue::new(BFT_QUEUE, BFT_PER_PEER_QUEUED);
        let flooders: Vec<PeerId> = (1..=8).map(pid).collect();
        // 8 x 512 fills 4096; each flooder is under its own share, so only the queue bound stops it
        for round in 0..BFT_QUEUE / 8 {
            for f in &flooders {
                assert_eq!(
                    q.push(*f, timeout_msg(1_000_000 + round as u64)),
                    Pushed::Queued
                );
            }
        }
        assert_eq!(q.len, BFT_QUEUE);
        let honest = pid(100);
        for round in 0..108u64 {
            assert!(
                q.push(honest, timeout_msg(round)) == Pushed::Evicted,
                "vote {round} must get in by evicting a flooder's oldest"
            );
        }
        // the queue is still bounded, the honest relay holds its 108, the flooders gave them up
        assert_eq!(q.len, BFT_QUEUE);
        assert_eq!(q.queued(&honest), 108);
        let lost: usize = flooders.iter().map(|f| BFT_QUEUE / 8 - q.queued(f)).sum();
        assert_eq!(lost, 108);
        // taken in turn: all 108 honest votes, in order, within 9 x 108 messages
        let mut next_honest = 0u64;
        for _ in 0..9 * 108 {
            let (p, m) = q.pop().unwrap();
            if p == honest {
                assert_eq!(round_of(&m), next_honest);
                next_honest += 1;
            }
        }
        assert_eq!(next_honest, 108);
    }

    /// a flooder that is itself the heaviest peer cannot evict anyone, and cannot evict an honest peer
    /// that holds as much as it does
    #[test]
    fn eviction_takes_from_the_heaviest_peer_only() {
        let mut q = FairQueue::new(4, 4);
        assert_eq!(q.push(pid(1), timeout_msg(1)), Pushed::Queued);
        assert_eq!(q.push(pid(1), timeout_msg(2)), Pushed::Queued);
        assert_eq!(q.push(pid(2), timeout_msg(3)), Pushed::Queued);
        assert_eq!(q.push(pid(2), timeout_msg(4)), Pushed::Queued);
        // full, equal: the newcomer's peer is refused
        assert_eq!(q.push(pid(2), timeout_msg(5)), Pushed::Refused);
        assert_eq!(q.push(pid(1), timeout_msg(5)), Pushed::Refused);
        // a third peer holds nothing: it evicts the oldest of a heaviest peer
        assert_eq!(q.push(pid(3), timeout_msg(6)), Pushed::Evicted);
        assert_eq!(q.len, 4);
        assert_eq!(q.queued(&pid(1)) + q.queued(&pid(2)), 3);
        // a peer with one queued now evicts from the one with two, never from itself
        let heavy = if q.queued(&pid(1)) == 2 {
            pid(1)
        } else {
            pid(2)
        };
        assert_eq!(q.push(pid(3), timeout_msg(7)), Pushed::Evicted);
        assert_eq!(q.queued(&pid(3)), 2);
        assert_eq!(q.queued(&heavy), 1);
    }

    /// the producer takes one message per peer in turn, and each peer's own messages in order
    #[test]
    fn the_bft_queue_is_read_round_robin_and_first_in_first_out_per_peer() {
        let mut q = FairQueue::new(64, 64);
        for i in 0..3u64 {
            q.push(pid(1), timeout_msg(10 + i));
        }
        q.push(pid(2), timeout_msg(20));
        let got: Vec<(PeerId, u64)> = std::iter::from_fn(|| q.pop())
            .map(|(p, m)| (p, round_of(&m)))
            .collect();
        assert_eq!(
            got,
            vec![(pid(1), 10), (pid(2), 20), (pid(1), 11), (pid(1), 12)]
        );
        assert_eq!(q.len, 0);
        assert!(q.ring.is_empty() && q.queues.is_empty());
    }

    /// through the thread: a flood queued first and an honest vote after it, with a producer that reads
    /// slowly, reaches the producer's channel within one message per flooder
    #[test]
    fn the_intake_thread_hands_honest_votes_over_ahead_of_a_flood() {
        let (tx, rx) = std::sync::mpsc::sync_channel(4);
        let q = BftIntake::unpumped(BFT_QUEUE, BFT_PER_PEER_QUEUED);
        for round in 0..400u64 {
            for f in 1..=4u8 {
                assert!(q.offer(pid(f), timeout_msg(1_000 + round), false));
            }
        }
        assert!(q.offer(pid(100), timeout_msg(7), false));
        q.pump(tx);
        let mut taken = 0;
        loop {
            let (p, m) = rx.recv_timeout(Duration::from_secs(10)).unwrap();
            taken += 1;
            if p == pid(100) {
                assert_eq!(round_of(&m), 7);
                break;
            }
        }
        // 4 flooders and one honest peer take turns: the honest vote is among the first 5
        assert!(taken <= 5, "honest vote came after {taken} messages");
        // dropping the intake stops the thread: the channel disconnects once it is drained
        drop(q);
        let end = std::time::Instant::now() + Duration::from_secs(10);
        while rx.recv_timeout(Duration::from_millis(200)).is_ok() {
            assert!(
                std::time::Instant::now() < end,
                "the intake thread did not stop"
            );
        }
    }

    #[test]
    fn a_forged_announcement_is_bounded_and_dropped_with_its_peer() {
        // a NewBlockHashes entry with number u64::MAX
        let mut m = Mark::default();
        m.verified(100);
        m.claim(pid(1), u64::MAX, 100);
        assert_eq!(m.value(), 100 + MAX_AHEAD);
        // the peer serves nothing above our head and is set aside, or disconnects
        m.drop_claim(&pid(1));
        assert_eq!(m.value(), 100);
    }

    #[test]
    fn corroborated_peer_claims_lift_the_one_million_cap_while_single_forge_stays_bounded() {
        // mainnet catchup from ~65.1M to ~109.6M with multiple peers vs one rogue peer.
        let mut m = Mark::default();
        let head = 65_122_522;
        m.verified(head);
        m.claim(pid(1), 109_629_357, head);
        // Single peer remains capped at head + MAX_AHEAD.
        assert_eq!(m.value(), head + MAX_AHEAD);

        // Second independent peer corroborates mainnet tip.
        m.claim(pid(2), 109_629_356, head);
        assert_eq!(m.value(), 109_629_356);

        // One forged u64::MAX peer cannot push highestBlock above the highest honest peer (109_629_357).
        m.claim(pid(3), u64::MAX, head);
        assert_eq!(m.value(), 109_629_357);

        // Dropping the rogue and second honest peer restores single-peer bound, then verified head.
        m.drop_claim(&pid(3));
        m.drop_claim(&pid(2));
        assert_eq!(m.value(), head + MAX_AHEAD);
        m.drop_claim(&pid(1));
        assert_eq!(m.value(), head);
    }

    /// announced numbers are display only. One forged claim, or two that
    /// corroborate each other, raise `highestBlock` but never the producer's gate.
    #[test]
    fn announced_claims_never_raise_the_proven_number() {
        let mut m = Mark::default();
        m.verified(100);
        m.claim(pid(1), u64::MAX, 100);
        assert_eq!(m.value(), 100 + MAX_AHEAD);
        assert_eq!(m.proven(), 100);
        m.claim(pid(2), u64::MAX, 100);
        assert_eq!(m.value(), 100 + MAX_CORROBORATED_AHEAD);
        assert_eq!(m.proven(), 100);
    }

    /// a linked header run holds the producer's gate only while its sender stays; a forger that
    /// leaves or is set aside takes the number with it.
    #[test]
    fn a_linked_run_leaves_the_proven_number_with_its_peer() {
        let mut m = Mark::default();
        m.verified(100);
        m.linked(pid(1), 5_100);
        assert_eq!((m.proven(), m.value()), (5_100, 5_100));
        m.drop_claim(&pid(1));
        assert_eq!((m.proven(), m.value()), (100, 100));
    }

    #[test]
    fn a_vote_for_an_unknown_far_block_does_not_latch_the_mark() {
        // the vote path (on_vote_block) uses the same per-peer claim
        let mut m = Mark::default();
        m.verified(500);
        m.claim(pid(2), 501, 500); // an honest peer one block ahead
        m.claim(pid(3), u64::MAX - 1, 500); // a forged vote number
        assert_eq!(m.value(), 500 + MAX_AHEAD);
        m.drop_claim(&pid(3));
        assert_eq!(m.value(), 501);
        // the block arrives and links: the verified number covers the claim
        m.verified(501);
        m.drop_claim(&pid(2));
        assert_eq!(m.value(), 501);
    }

    /// A legacy transaction wrapped in an RLP string is not the canonical wire form: geth refuses
    /// the body, so the body does not match its header here either.
    #[test]
    fn a_string_wrapped_legacy_transaction_does_not_match_the_header() {
        let legacy = Bytes::from(alloy_rlp::encode(vec![Bytes::from(vec![1u8; 3]); 9]));
        let header = Header {
            tx_root: alloy_trie::root::ordered_trie_root_encoded(std::slice::from_ref(&legacy)),
            uncle_hash: keccak256(alloy_rlp::encode(Vec::<Header>::new())),
            ..Header::default()
        };
        let body = |r: Raw| BlockBody {
            transactions: vec![r],
            uncles: vec![],
            withdrawals: None,
            epoch_proof: None,
        };
        assert!(body_matches(&header, &body(Raw(legacy.clone()))));
        let wrapped = Raw(alloy_rlp::encode(&legacy).into());
        assert!(!body_matches(&header, &body(wrapped)));
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(128))]
        /// For generated items: a legacy list is kept as is, a string around a list is never
        /// unwrapped (so its body root differs), and a string around a typed item is unwrapped.
        #[test]
        fn from_wire_unwraps_only_a_string_around_a_typed_item(
            fields in proptest::collection::vec(proptest::collection::vec(0u8.., 0..40), 1..12),
            ty in 0u8..0xc0,
            payload in proptest::collection::vec(0u8.., 1..80),
        ) {
            let legacy: Bytes = alloy_rlp::encode(
                fields.into_iter().map(Bytes::from).collect::<Vec<_>>()).into();
            proptest::prop_assert_eq!(from_wire(&Raw(legacy.clone())), legacy.clone());
            let wrapped: Bytes = alloy_rlp::encode(&legacy).into();
            proptest::prop_assert_eq!(from_wire(&Raw(wrapped.clone())), wrapped);
            let typed: Bytes = [&[ty][..], &payload].concat().into();
            proptest::prop_assert_eq!(
                from_wire(&Raw(alloy_rlp::encode(&typed).into())), typed);
        }
    }

    /// a body that does not match its header is refused at fill and attributed to its
    /// sender; bodies past the asked range are ignored; each slot records who filled it.
    #[test]
    fn batch_bodies_are_checked_and_attributed_per_slot() {
        let (a, b) = (PeerId::from([0xau8; 64]), PeerId::from([0xbu8; 64]));
        let body = |i: u8| BlockBody {
            transactions: vec![Raw(alloy_rlp::encode(Bytes::from(vec![i; 3])).into())],
            uncles: vec![],
            withdrawals: None,
            epoch_proof: None,
        };
        let header = |bd: &BlockBody, n: u64| {
            let txs: Vec<_> = bd.transactions.iter().map(from_wire).collect();
            Header {
                number: n,
                tx_root: alloy_trie::root::ordered_trie_root_encoded(&txs),
                uncle_hash: keccak256(alloy_rlp::encode(&bd.uncles)),
                ..Header::default()
            }
        };
        let bodies: Vec<BlockBody> = (0..8u8).map(body).collect();
        let headers = bodies
            .iter()
            .zip(1u64..)
            .map(|(bd, n)| header(bd, n))
            .collect();
        let mut batch = BodyBatch::new(headers, pid(9));
        assert!(bodies
            .iter()
            .zip(&batch.headers)
            .all(|(bd, h)| body_matches(h, bd)));
        let (sa, _) = batch.take_run(b, 4).unwrap_or_default();
        let (sb, _) = batch.take_run(a, 4).unwrap_or_default();
        assert_eq!((sa, sb), (0, 4));
        // A answers its slots 4..8 with a body that has the wrong transaction root at slot 5
        let mut wrong = bodies[4..8].to_vec();
        wrong[1] = body(99);
        assert_eq!(batch.fill(a, 4, 8, wrong), Err(5));
        assert_eq!(batch.from[4], Some(a));
        assert!(batch.got[5].is_none() && batch.from[5].is_none());
        // B answers 0..4 with extra bodies: those past its range are not taken
        assert_eq!(batch.fill(b, 0, 4, bodies[0..6].to_vec()), Ok(()));
        assert!((0..4).all(|i| batch.from[i] == Some(b)));
        assert!(batch.got[5].is_none());
        assert_eq!(batch.reserved_of(&a), Some((4, 8)));
    }

    /// a second delivery of the proofs of a hash does not replace the stored ones: the cells
    /// of an honest peer are checked against the first delivery, not against a later one.
    #[test]
    fn a_second_blob_sidecar_delivery_does_not_overwrite_the_first() {
        let (a, b) = (pid(1), pid(2));
        let h = keccak256(b"blob tx");
        let first: CellProofs = (vec![vec![1; 48]], vec![vec![2; 48]]);
        let second: CellProofs = (vec![vec![1; 48]], vec![vec![3; 48]]);
        let mut s = BlobSidecars::default();
        s.insert(h, first.clone(), a);
        s.insert(h, second.clone(), b);
        assert_eq!(s.get(&h), Some(&first));
        assert_eq!(s.order.len(), 1);
        // a removed entry can be stored again, from another peer
        s.remove(&h);
        assert!(s.get(&h).is_none() && s.order.is_empty());
        s.insert(h, second.clone(), b);
        assert_eq!(s.get(&h), Some(&second));
        assert_eq!(s.len(), 1);
    }

    /// cells that fail against stored proofs blame their sender for its own proofs; against another
    /// peer's, one disagreeing sender blames nobody and keeps the sidecar, a second one blames the
    /// peer that delivered the proofs. Once another peer's cells of a column passed, a sender whose
    /// cells of only confirmed columns fail is blamed itself and the sidecar stays.
    #[test]
    fn bad_cells_blame_the_proofs_only_when_two_senders_disagree() {
        let (a, b, c, d) = (pid(1), pid(2), pid(3), pid(4));
        let h = keccak256(b"blob tx");
        let proofs = (vec![vec![1; 48]], vec![vec![2; 48]]);
        let mut s = BlobSidecars::default();
        s.insert(h, proofs.clone(), a);
        assert_eq!(s.dispute(&h, b, 1), None, "one cell sender: no verdict");
        assert_eq!(s.dispute(&h, b, 1), None, "nor when it repeats");
        assert!(s.contains_key(&h), "the sidecar stays");
        assert_eq!(s.dispute(&h, c, 1), Some(a), "a second sender blames a");
        assert!(!s.contains_key(&h));
        // its own proofs: the sender is at fault at once
        s.insert(h, proofs.clone(), a);
        assert_eq!(s.dispute(&h, a, 1), Some(a));
        assert!(!s.contains_key(&h));
        assert_eq!(s.dispute(&keccak256(b"other"), b, 1), None, "unknown hash");
        // a failure, an honest pass of columns 0-1, then two more failures there: the senders are blamed
        s.insert(h, proofs, a);
        assert_eq!(s.dispute(&h, b, 0b01), None);
        s.confirm(&h, c, 0b11);
        s.confirm(&h, a, 0b100); // the proofs' sender confirms nothing
        assert_eq!(
            s.dispute(&h, d, 0b01),
            Some(d),
            "confirmed column: d at fault"
        );
        assert_eq!(s.dispute(&h, b, 0b11), Some(b));
        assert!(s.contains_key(&h), "the confirmed sidecar stays");
        assert_eq!(s.dispute(&h, d, 0b110), None, "column 2 is not confirmed");
        assert_eq!(
            s.dispute(&h, c, 0b100),
            Some(a),
            "a second sender on it blames a"
        );
    }

    /// A sidecar of more blobs than any fork allows (10) is not cached, nine are, and any
    /// number of the largest honest sidecars stays within the byte cap.
    #[test]
    fn blob_sidecars_hold_no_oversized_entry_and_stay_under_the_byte_cap() {
        let cells = xone_evm::kzg::CELLS_PER_EXT_BLOB;
        let entry = |n: usize| (vec![vec![1u8; 48]; n], vec![vec![2u8; 48]; n * cells]);
        let h = |i: usize| B256::from(alloy_primitives::U256::from(i));
        let mut s = BlobSidecars::default();
        s.insert(h(0), entry(10), pid(1));
        assert!(!s.contains_key(&h(0)), "a 10-blob sidecar is cached");
        s.insert(
            h(0),
            (vec![vec![1u8; 48]; 9], vec![vec![2u8; 48]; 9]),
            pid(1),
        );
        assert!(
            s.contains_key(&h(0)),
            "a 9-blob version-0 sidecar is not cached"
        );
        for i in 1..=2 * MAX_BLOB_SIDECARS {
            s.insert(h(i), entry(6), pid(1));
        }
        let held: usize = s
            .map
            .values()
            .map(|((c, p), ..)| c.iter().chain(p).map(Vec::len).sum::<usize>())
            .sum();
        assert!(
            held <= MAX_BLOB_SIDECARS * 6 * (1 + cells) * 48,
            "{held} sidecar bytes held"
        );
    }

    /// unsolicited replies answer no request; the blob sidecars and the waiting cells stay
    /// within their bounds, time out and leave with their peer.
    #[test]
    fn blob_state_is_bounded_and_replies_must_be_solicited() {
        let (a, b) = (PeerId::from([1u8; 64]), PeerId::from([2u8; 64]));
        let t0 = Instant::now();
        let mut r = TxRequests::default();
        // nothing asked: every reply is unsolicited
        for i in 0..1000 {
            assert!(!r.answer(&a, TxAsk::Pooled, Some(i), t0));
            assert!(!r.answer(&a, TxAsk::Cells, Some(i), t0));
        }
        r.sent(a, TxAsk::Pooled, Some(7), t0);
        r.sent(a, TxAsk::Cells, None, t0);
        assert!(!r.answer(&b, TxAsk::Pooled, Some(7), t0), "another peer");
        assert!(!r.answer(&a, TxAsk::Cells, Some(7), t0), "another kind");
        assert!(!r.answer(&a, TxAsk::Pooled, Some(8), t0), "another id");
        assert!(r.answer(&a, TxAsk::Pooled, Some(7), t0));
        assert!(!r.answer(&a, TxAsk::Pooled, Some(7), t0), "answered once");
        assert!(
            !r.answer(&a, TxAsk::Cells, None, t0 + TX_REQUEST_TIMEOUT),
            "timed out"
        );
        for i in 0..100 {
            r.sent(a, TxAsk::Pooled, Some(i), t0);
        }
        assert_eq!(r.open[&a].len(), MAX_TX_REQUESTS_PER_PEER);
        r.forget(&a);
        assert!(!r.answer(&a, TxAsk::Pooled, Some(99), t0));
        // sidecars: bounded, oldest out
        let mut s = BlobSidecars::default();
        let h = |i: usize| keccak256(i.to_be_bytes());
        for i in 0..3 * MAX_BLOB_SIDECARS {
            s.insert(h(i), (vec![vec![1]], vec![vec![2]]), a);
        }
        assert_eq!(s.len(), MAX_BLOB_SIDECARS);
        assert!(!s.contains_key(&h(0)) && s.get(&h(3 * MAX_BLOB_SIDECARS - 1)).is_some());
        // a second delivery does not replace the first
        let last = h(3 * MAX_BLOB_SIDECARS - 1);
        s.insert(last, (vec![vec![9]], vec![vec![9]]), b);
        assert_eq!(s.get(&last), Some(&(vec![vec![1]], vec![vec![2]])));
        // waiting cells: bounded, timed out, removed with their peer
        let mut p = PendingCellReplies::default();
        let cell = |peer: PeerId, i: usize, at: Instant| PendingCell {
            peer,
            hash: h(i),
            cells: vec![Bytes::from_static(b"c")],
            mask: [0xff; 16],
            at,
        };
        for i in 0..10 * MAX_PENDING_CELL_REPLIES {
            p.push(cell(a, i, t0));
        }
        assert_eq!(p.len(), MAX_PENDING_CELL_REPLIES);
        p.push(cell(b, 0, t0 + PENDING_CELLS_TIMEOUT));
        p.forget(&b);
        assert_eq!(p.len(), MAX_PENDING_CELL_REPLIES - 1);
        p.push(cell(b, 1, t0 + PENDING_CELLS_TIMEOUT));
        let live = p.take(t0 + PENDING_CELLS_TIMEOUT);
        assert_eq!(live.len(), 1);
        assert_eq!(live[0].peer, b);
        assert_eq!(p.len(), 0);
    }

    /// a repeated `(peer, hash)` is queued once, and the queue stops at `MAX_BLOCK_WANTS`.
    #[test]
    fn block_wants_are_deduplicated_and_bounded() {
        let wants = BlockWants::default();
        let peer = PeerId::from([9u8; 64]);
        for _ in 0..3 {
            wants.push(peer, B256::repeat_byte(7), 42);
        }
        wants.push(PeerId::from([8u8; 64]), B256::repeat_byte(7), 42);
        assert_eq!(wants.take().len(), 2, "one want per (peer, hash)");
        for i in 0..MAX_BLOCK_WANTS + 10 {
            wants.push(peer, B256::from(alloy_primitives::U256::from(i)), 1);
        }
        assert_eq!(wants.take().len(), MAX_BLOCK_WANTS);
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(64))]
        /// Through any run of pushes and drains, the queue holds each `(peer, hash)` once,
        /// in arrival order, and never more than `MAX_BLOCK_WANTS`.
        #[test]
        fn prop_block_wants_stay_unique_and_bounded(
            run in crate::services::bounded_ops::ops(2_000, 1_200)
        ) {
            use crate::services::bounded_ops::Op;
            let wants = BlockWants::default();
            let mut model: Vec<(PeerId, B256)> = vec![];
            let key = |k: u32| {
                let peer = PeerId::from([u8::try_from(k % 4).unwrap(); 64]);
                (peer, B256::from(alloy_primitives::U256::from(k / 4)))
            };
            let drain = |wants: &BlockWants, model: &mut Vec<(PeerId, B256)>| {
                let got: Vec<_> = wants.take().into_iter().map(|w| (w.peer, w.hash)).collect();
                std::mem::take(model) == got
            };
            for op in run {
                match op {
                    Op::Push(k) => {
                        let (peer, hash) = key(k);
                        wants.push(peer, hash, 1);
                        if model.len() < MAX_BLOCK_WANTS && !model.contains(&(peer, hash)) {
                            model.push((peer, hash));
                        }
                    }
                    Op::Remove(_) => proptest::prop_assert!(drain(&wants, &mut model)),
                }
            }
            proptest::prop_assert!(drain(&wants, &mut model));
        }
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(64))]
        /// A `Cells` reply of `n` lists is accepted for exactly `want == n`, and only with
        /// cells of `CELL_BYTES`.
        #[test]
        fn prop_a_cells_reply_must_match_the_request(
            n in 0usize..300, want in 0usize..300, bad in 0usize..4096,
        ) {
            let empties = vec![0xc0u8; n];
            let mut wire = Vec::new();
            alloy_rlp::Header { list: true, payload_length: n }.encode(&mut wire);
            wire.extend_from_slice(&empties);
            proptest::prop_assert_eq!(
                decode_cells(&Raw(wire.into()), want).is_ok(),
                n == want
            );
            let one: Vec<Vec<Bytes>> = vec![vec![Bytes::from(vec![1u8; bad])]];
            proptest::prop_assert_eq!(
                decode_cells(&Raw(alloy_rlp::encode(&one).into()), 1).is_ok(),
                bad == CELL_BYTES
            );
        }
    }

    #[test]
    fn votes_for_an_unknown_hash_queue_a_fetch() {
        let wants = BlockWants::default();
        let peer = PeerId::from([9u8; 64]);
        let hash = B256::repeat_byte(7);
        assert!(
            wants.want_if_missing(None, peer, hash, 42),
            "a missing hash must be queued"
        );
        let got = wants.take();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].hash, hash);
        assert_eq!(got[0].number, 42);
        assert_eq!(got[0].peer, peer);
        assert!(
            !wants.want_if_missing(Some(42), peer, hash, 42),
            "a hash already held must not be queued"
        );
        assert!(wants.take().is_empty());
    }

    /// net2040 2026-11-16 round 890874: a vote for 0xd136d2 (block 897017, our head's height) was logged "requesting
    /// it" seven times and the block never came, because the poll asks from our head. A vote at the head's height
    /// is asked by hash; a vote above it is the poll's.
    #[test]
    fn a_vote_at_the_heads_height_is_a_sibling_to_fetch_by_hash() {
        assert!(is_sibling_vote(897_017, 897_017));
        assert!(!is_sibling_vote(897_017, 897_018));
        assert!(!is_sibling_vote(897_017, 897_016));
        assert!(!is_sibling_vote(0, 0));
    }

    #[tokio::test]
    async fn serving_jobs_are_bounded_and_dropping_cancels_the_queue() {
        let mut jobs = ServeJobs::new(3);
        let gate = Arc::new(Semaphore::new(0));
        let done = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        // a flood: only the capacity is admitted, every job waits on the closed gate
        let mut admitted = 0;
        for _ in 0..100 {
            let (g, d) = (gate.clone(), done.clone());
            if jobs.try_spawn(PeerId::from([0u8; 64]), || async move {
                let _p = g.acquire_owned().await;
                d.fetch_add(1, Ordering::SeqCst);
            }) {
                admitted += 1;
            }
        }
        assert_eq!(admitted, 3);
        // admitted jobs complete once the gate opens, and free their tickets
        gate.add_permits(3);
        for _ in 0..100 {
            if done.load(Ordering::SeqCst) == 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(done.load(Ordering::SeqCst), 3);
        let (g, d) = (Arc::new(Semaphore::new(0)), done.clone());
        assert!(jobs.try_spawn(PeerId::from([0u8; 64]), || async move {
            let _p = g.acquire_owned().await;
            d.fetch_add(1, Ordering::SeqCst);
        }));
        // dropping the set aborts the queued job: its ticket comes back, it never runs
        let admitted_sem = jobs.admitted.clone();
        drop(jobs);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(admitted_sem.available_permits(), 3);
        assert_eq!(done.load(Ordering::SeqCst), 3);
    }

    /// One peer holds at most [`SERVE_PER_PEER`] jobs, so another is still served.
    #[tokio::test]
    async fn one_peer_cannot_take_every_serving_job() {
        let mut jobs = ServeJobs::new(SERVING + SERVE_QUEUE);
        let gate = Arc::new(Semaphore::new(0));
        let flood = PeerId::from([1u8; 64]);
        let mut admitted = 0;
        for _ in 0..SERVING + SERVE_QUEUE {
            let g = gate.clone();
            if jobs.try_spawn(flood, || async move {
                let _p = g.acquire_owned().await;
            }) {
                admitted += 1;
            }
        }
        assert_eq!(admitted, SERVE_PER_PEER);
        let g = gate.clone();
        assert!(jobs.try_spawn(PeerId::from([2u8; 64]), || async move {
            let _p = g.acquire_owned().await;
        }));
        // the flooding peer's tickets come back when its jobs end
        gate.add_permits(SERVING + SERVE_QUEUE);
        for _ in 0..100 {
            tokio::task::yield_now().await;
            tokio::time::sleep(Duration::from_millis(5)).await;
            let g = gate.clone();
            if jobs.try_spawn(flood, || async move {
                let _p = g.acquire_owned().await;
            }) {
                return;
            }
        }
        panic!("the peer's tickets were not released");
    }

    #[test]
    fn a_limited_ingress_keeps_only_sign_transactions_of_untrusted_peers() {
        use crate::config::TxIngress;
        let raw = |to: alloy_primitives::Address| {
            let tx = xone_builder::txpool::special::SIGN_SELECTOR.to_vec();
            let fields: Vec<Vec<u8>> = vec![
                alloy_rlp::encode(0u64),
                alloy_rlp::encode(1u64),
                alloy_rlp::encode(21_000u64),
                alloy_rlp::encode(to),
                alloy_rlp::encode(0u64),
                alloy_rlp::encode(alloy_primitives::Bytes::from(tx)),
            ];
            let mut out = Vec::new();
            let len = fields.iter().map(Vec::len).sum();
            alloy_rlp::Header {
                list: true,
                payload_length: len,
            }
            .encode(&mut out);
            for f in fields {
                out.extend(f);
            }
            Raw(out.into())
        };
        let sign = raw(alloy_primitives::address!(
            "0000000000000000000000000000000000000089"
        ));
        let plain = raw(alloy_primitives::Address::repeat_byte(7));
        let both = || vec![sign.clone(), plain.clone()];
        assert_eq!(ingress_filter(TxIngress::All, false, true, both()).len(), 2);
        assert_eq!(
            ingress_filter(TxIngress::Trusted, true, true, both()).len(),
            2
        );
        for (i, t) in [(TxIngress::Trusted, false), (TxIngress::None, true)] {
            let kept = ingress_filter(i, t, true, both());
            assert_eq!(kept.len(), 1, "{i:?}");
            assert_eq!(kept[0].0, sign.0);
            assert!(ingress_filter(i, t, false, both()).is_empty(), "{i:?}");
        }
    }

    /// one `Transactions` message of 163,840 items is not decoded and recovered whole on the
    /// follower task; at most `MAX_TXS_PER_MESSAGE` are taken, in their order.
    #[test]
    fn one_transactions_message_is_capped() {
        use crate::config::TxIngress;
        let raws: Vec<Raw> = (0..MAX_TXS_PER_MESSAGE + 500)
            .map(|i| Raw(Bytes::from(i.to_be_bytes().to_vec())))
            .collect();
        let kept = ingress_filter(TxIngress::All, false, true, raws.clone());
        assert_eq!(kept.len(), MAX_TXS_PER_MESSAGE);
        assert_eq!(kept[..], raws[..MAX_TXS_PER_MESSAGE]);
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(16))]
        /// Any message length, any ingress mode, either peer kind: never more than
        /// `MAX_TXS_PER_MESSAGE` come out, and when ordinary transactions are taken they are the
        /// first ones in order. Without the truncation a long message comes out whole.
        #[test]
        fn a_transactions_message_is_capped_for_any_length_and_ingress(
            extra in MAX_TXS_PER_MESSAGE + 1..2 * MAX_TXS_PER_MESSAGE,
            mode in 0u8..3,
            trusted in proptest::prelude::any::<bool>(),
        ) {
            use crate::config::TxIngress;
            let ingress = [TxIngress::All, TxIngress::Trusted, TxIngress::None][usize::from(mode)];
            let raws: Vec<Raw> = (0..extra)
                .map(|i| Raw(Bytes::from(i.to_be_bytes().to_vec())))
                .collect();
            let kept = ingress_filter(ingress, trusted, true, raws.clone());
            proptest::prop_assert!(kept.len() <= MAX_TXS_PER_MESSAGE);
            if ingress.takes(trusted) {
                proptest::prop_assert_eq!(&kept[..], &raws[..extra.min(MAX_TXS_PER_MESSAGE)]);
            }
        }
    }

    #[test]
    fn transactions_wait_for_the_initial_sync_and_stay_open() {
        let mut t = TxIntake::default();
        assert!(!t.admit());
        assert!(!t.admit());
        assert_eq!(t.dropped, 2);
        assert!(t.open());
        assert!(!t.open(), "said once");
        assert!(t.admit());
        assert_eq!(t.dropped, 2);
    }

    /// a `Cells` reply of millions of empty lists is refused on its item count, before the
    /// `Vec<Vec<Bytes>>` decode; a reply of the right count still decodes.
    #[test]
    fn a_cells_reply_is_counted_before_it_is_decoded() {
        let mut flood = Vec::new();
        alloy_rlp::Header {
            list: true,
            payload_length: 5_000_000,
        }
        .encode(&mut flood);
        flood.resize(flood.len() + 5_000_000, 0xc0);
        assert_eq!(
            decode_cells(&Raw(flood.into()), 1),
            Err("cells reply length mismatch")
        );
        let good: Vec<Vec<Bytes>> = vec![vec![Bytes::from(vec![1u8; CELL_BYTES])], vec![]];
        let wire = Raw(alloy_rlp::encode(&good).into());
        assert_eq!(decode_cells(&wire, 2), Ok(good));
        assert_eq!(decode_cells(&wire, 3), Err("cells reply length mismatch"));
        // round 2: one inner list of empty strings (0x80) is refused before it is decoded
        let empties: Vec<Vec<Bytes>> = vec![vec![Bytes::new(); 1000]];
        assert_eq!(
            decode_cells(&Raw(alloy_rlp::encode(&empties).into()), 1),
            Err("cell of the wrong size")
        );
        let short: Vec<Vec<Bytes>> = vec![vec![Bytes::from(vec![1u8; 4])]];
        assert_eq!(
            decode_cells(&Raw(alloy_rlp::encode(&short).into()), 1),
            Err("cell of the wrong size")
        );
        assert_eq!(
            decode_cells(&Raw(vec![0x80].into()), 0),
            Err("malformed cells")
        );
        // a declared length past the end of the item
        assert_eq!(
            decode_cells(&Raw(vec![0xc2, 0xc0].into()), 1),
            Err("malformed cells")
        );
    }

    /// a pushed V2 sibling of the head is not imported while the import gate is closed (disk
    /// guard or `admin_pauseBlockProcessing`); once the gate opens, the same push is stored beside the head.
    /// Fixture: the Gate D devnet run of `tests/sibling.rs` (block 64 of round 34, our head, and block 64 of
    /// round 35, its sibling).
    #[test]
    fn a_sibling_new_block_waits_for_the_import_gate() {
        use std::io::Read as _;
        use xone_sync::chain::ChainRead;
        let fx =
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sibling");
        let dir = std::env::temp_dir().join(format!("xone-node-hunt182-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let gunzip = |name: &str| {
            let mut out = String::new();
            flate2::read::GzDecoder::new(std::fs::File::open(fx.join(name)).unwrap())
                .read_to_string(&mut out)
                .unwrap();
            out
        };
        std::fs::write(dir.join("genesis.json"), gunzip("genesis.json.gz")).unwrap();
        let cfg = crate::Config {
            override_genesis: Some(dir.join("genesis.json")),
            datadir: dir.join("node"),
            ..crate::Config::default()
        };
        let (_, spec, genesis) = crate::datadir::prepare_chain(&cfg).unwrap();
        let core = Arc::new(Core::open(spec, &genesis, &dir.join("node/xone"), 0).unwrap());
        let blocks: Vec<xone_net::eth::Block> = gunzip("blocks.jsonl.gz")
            .lines()
            .take(66)
            .map(|l| {
                let v: serde_json::Value = serde_json::from_str(l).unwrap();
                let raw = alloy_primitives::hex::decode(v["raw"].as_str().unwrap()).unwrap();
                alloy_rlp::Decodable::decode(&mut &raw[..]).unwrap()
            })
            .collect();
        let body = |b: &xone_net::eth::Block| Body {
            transactions: b.transactions.iter().map(from_wire).collect(),
            uncles: b.uncles.clone(),
            withdrawals: b
                .withdrawals
                .as_ref()
                .map(|w| w.iter().map(|r| r.0.clone()).collect()),
            epoch_proof: None,
        };
        for b in &blocks[1..=64] {
            core.import(b.header.clone(), body(b), now()).unwrap();
        }
        let sib = blocks[65].header.hash();
        let push = || {
            Box::new(xone_net::eth::NewBlock {
                block: blocks[65].clone(),
                td: alloy_primitives::U256::from(1u64),
            })
        };
        let rt = tokio::runtime::Runtime::new().unwrap();
        let _in_rt = rt.enter();
        let mut f = Follower::for_test(core.clone());
        f.gate.set(true);
        rt.block_on(f.on_new_block(pid(1), push()));
        assert!(
            core.chain.reader().header(sib).is_none(),
            "a closed gate stores no sibling"
        );
        f.gate.set(false);
        rt.block_on(f.on_new_block(pid(1), push()));
        assert!(
            core.chain.reader().header(sib).is_some(),
            "stored once open"
        );
        assert_eq!(core.head().1, blocks[64].header.hash(), "beside the head");
        drop(f);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// a header request does not read the history on the peer-events task. With an import
    /// holding the history write lock, `serve` returns at once; the answer is built on the serving pool.
    #[test]
    fn a_header_request_is_not_served_inline() {
        let dir = std::env::temp_dir().join(format!("xone-node-hunt088-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let net = xone_chainspec::Network::Apothem;
        let core = Arc::new(
            Core::open(net.spec(), &net.genesis().unwrap(), &dir.join("xone"), 0).unwrap(),
        );
        let f = Follower::for_test(core.clone());
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut server = Server {
            core: core.clone(),
            peers: f.peers.clone(),
            pool: f.pool.clone(),
            serving: Arc::new(Semaphore::new(SERVING)),
            jobs: ServeJobs::new(SERVING + SERVE_QUEUE),
            budget: None,
            serve_cells: false,
        };
        let msg = Message::GetBlockHeaders {
            id: Some(1),
            query: xone_net::eth::GetHeaders {
                origin: Origin::Number(0),
                amount: 192,
                skip: 0,
                reverse: false,
            },
        };
        let held = core.hist.write();
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = rt.handle().clone();
        let t = std::thread::spawn(move || {
            let _in_rt = handle.enter();
            server.serve(&pid(1), &msg);
            let _ = tx.send(());
            server
        });
        let returned = rx.recv_timeout(Duration::from_secs(2)).is_ok();
        drop(held);
        drop(t.join().unwrap());
        assert!(returned, "serve waited for the history lock");
        drop((f, rt));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// EIP-8408 between two nodes in process: a sampler and a provider negotiate eth/73 over
    /// real RLPx sessions, the sampler sends an indexed `GetCells`, and the provider's server
    /// answers from its held custody cells. The answer holds only the held subset (per
    /// transaction), passes the same mask-table validation a requester runs, and has the cells in
    /// blob order, then column order. A provider without `--net.serve-cells` sends nothing. The
    /// flags go through the node's own `cell_net`, the request through `for_server`, and the
    /// answer through the serving pool.
    #[test]
    fn a_sampler_gets_its_cells_from_a_provider_over_eth73() {
        use xone_net::eth::indexed;
        use xone_net::peers::Event;
        // the flags as the node reads them: off, `--net.serve-cells`, `--net.eth73`
        let p2p = |eth73: bool, serve_cells: bool| {
            let mut p = crate::config::Config::default().p2p;
            (p.eth73, p.serve_cells) = (eth73, serve_cells);
            p
        };
        let (off_versions, off_serves) = crate::services::cell_net(&p2p(false, false), vec![72]);
        let (sc_versions, sc_serves) = crate::services::cell_net(&p2p(false, true), vec![72]);
        let (versions, serves) = crate::services::cell_net(&p2p(true, false), vec![72]);
        assert_eq!((off_versions, off_serves), (vec![72], false));
        assert_eq!((sc_versions, sc_serves), (vec![72], true));
        assert_eq!((versions.clone(), serves), (vec![73, 72], true));
        let dir = std::env::temp_dir().join(format!("xone-node-eth73-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let net = xone_chainspec::Network::Apothem;
        let core = Arc::new(
            Core::open(net.spec(), &net.genesis().unwrap(), &dir.join("xone"), 0).unwrap(),
        );
        let f = Follower::for_test(core.clone());
        let rt = tokio::runtime::Runtime::new().unwrap();
        let _in_rt = rt.enter();
        let cfg = || {
            let mut c = xone_net::peers::Config::new("eth73", 5551, B256::repeat_byte(0x42));
            c.ethereum_rules = true;
            c.versions = versions.clone();
            c
        };
        let key = |b: u8| secp256k1::SecretKey::from_secret_bytes([b; 32]).unwrap();
        let (provider, mut prx) = Peers::new(cfg(), key(0x11));
        let (sampler, mut srx) = Peers::new(cfg(), key(0x12));
        let (a, b) = tokio::io::duplex(1 << 20);
        let (to_sampler, to_provider) = rt.block_on(async {
            tokio::join!(
                provider.attach(a, None),
                sampler.attach(b, Some(provider.id()))
            )
        });
        let (to_sampler, to_provider) = (to_sampler.unwrap(), to_provider.unwrap());
        let mask = |cols: &[usize]| {
            let mut m = [0u8; 16];
            for c in cols {
                m[c / 8] |= 1 << (c % 8);
            }
            m
        };
        let cell =
            |b: usize, col: usize| Bytes::from(vec![u8::try_from(b * 16 + col).unwrap(); 2048]);
        // the provider holds columns 3, 9 and 70 of a two-blob transaction
        let x = B256::repeat_byte(0x8a);
        let held: Vec<Bytes> = (0..2)
            .flat_map(|b| [3, 9, 70].into_iter().map(move |c| cell(b, c)))
            .collect();
        crate::services::custody::held().record(x, pid(9), &mask(&[3, 9, 70]), 2, &held, false);
        // the process-wide entry goes even when an assertion below fails
        struct Forget(B256);
        impl Drop for Forget {
            fn drop(&mut self) {
                crate::services::custody::held().remove(&self.0);
            }
        }
        let _forget = Forget(x);
        let ask = Message::GetCellsIndexed {
            id: Some(5),
            hashes: vec![x, B256::repeat_byte(0x8b)],
            masks: vec![mask(&[3, 9, 100]), mask(&[70])],
            mask_ids: vec![0, 1],
        };
        let next = |rx: &mut tokio::sync::mpsc::Receiver<Event>, wait: Duration| {
            rt.block_on(async {
                loop {
                    match timeout(wait, rx.recv()).await {
                        Ok(Some(Event::Message { peer, msg, .. })) => return Some((peer, msg)),
                        Ok(Some(_)) => {}
                        Ok(None) | Err(_) => return None,
                    }
                }
            })
        };
        let server = |serve_cells| Server {
            core: core.clone(),
            peers: provider.clone(),
            pool: f.pool.clone(),
            serving: Arc::new(Semaphore::new(SERVING)),
            jobs: ServeJobs::new(SERVING + SERVE_QUEUE),
            budget: None,
            serve_cells,
        };
        // off: the request arrives and gets no answer
        sampler.send(&to_provider, ask.clone()).unwrap();
        let (peer, got) = next(&mut prx, Duration::from_secs(10)).unwrap();
        assert_eq!((peer, &got), (to_sampler, &ask));
        assert!(
            for_server(&got),
            "the peer-events task hands GetCells to the server"
        );
        let mut off = server(off_serves);
        off.serve(&peer, &got);
        assert!(next(&mut srx, Duration::from_millis(500)).is_none());
        // on: the held subset of the first transaction, the unknown one left out
        sampler.send(&to_provider, ask.clone()).unwrap();
        let (peer, got) = next(&mut prx, Duration::from_secs(10)).unwrap();
        // the answer is built on the serving pool: the server must live until it is sent
        let mut on = server(serves);
        on.serve(&peer, &got);
        let (from, reply) = next(&mut srx, Duration::from_secs(10)).unwrap();
        assert_eq!(from, to_provider);
        let Message::CellsIndexed {
            id,
            hashes,
            cells,
            masks,
            mask_ids,
        } = reply
        else {
            panic!("not an indexed Cells: {reply:?}");
        };
        assert_eq!(id, Some(5));
        assert_eq!(hashes, vec![x]);
        assert_eq!(
            (masks.clone(), mask_ids.clone()),
            (vec![mask(&[3, 9])], vec![0])
        );
        indexed::validate(&hashes, &masks, &mask_ids, true).unwrap();
        let cells: Vec<Vec<Bytes>> = alloy_rlp::decode_exact(&cells.0).unwrap();
        assert_eq!(
            cells,
            vec![vec![cell(0, 3), cell(0, 9), cell(1, 3), cell(1, 9)]]
        );
        drop((off, on, provider, sampler, f));
        drop(rt);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// cells that fail against proofs another peer delivered do not disconnect the cell
    /// sender, and one such sender does not drop the sidecar (random cells from an attacker
    /// would otherwise drop an honest sidecar for free); a second one does. Cells that fail against
    /// the sender's own sidecar still disconnect it.
    #[test]
    fn cells_failing_another_peers_sidecar_drop_the_sidecar_not_the_peer() {
        let dir = std::env::temp_dir().join(format!("xone-node-hunt086-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let net = xone_chainspec::Network::Apothem;
        let core = Arc::new(
            Core::open(net.spec(), &net.genesis().unwrap(), &dir.join("xone"), 0).unwrap(),
        );
        let rt = tokio::runtime::Runtime::new().unwrap();
        let _in_rt = rt.enter();
        let mut f = Follower::for_test(core);
        let (a, b, c) = (pid(1), pid(2), pid(3));
        let hash = B256::repeat_byte(0x33);
        let garbage = (vec![vec![0u8; 48]], vec![vec![0u8; 48]; 128]);
        let cells = [Bytes::from(vec![0u8; 2048])];
        f.blob_sidecars.insert(hash, garbage.clone(), a);
        assert!(
            f.verify_cell_delivery(b, &hash, &cells, [0xff; 16]),
            "b is kept"
        );
        assert!(
            f.blob_sidecars.contains_key(&hash),
            "one disagreeing sender keeps the sidecar"
        );
        assert!(
            f.verify_cell_delivery(c, &hash, &cells, [0xff; 16]),
            "c is kept"
        );
        assert!(
            !f.blob_sidecars.contains_key(&hash),
            "the sidecar is forgotten"
        );
        f.blob_sidecars.insert(hash, garbage, b);
        assert!(
            !f.verify_cell_delivery(b, &hash, &cells, [0xff; 16]),
            "its own sidecar"
        );
        drop(f);
        let _ = std::fs::remove_dir_all(&dir);
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(64))]
        /// Through any run of deliveries and removals, the stored proofs of a hash are the
        /// first ones delivered (a later delivery never overwrites them), and the first cell
        /// sender that disagrees with another peer's proofs neither blames that peer nor drops them.
        #[test]
        fn prop_a_stored_sidecar_is_the_first_delivery(
            run in crate::services::bounded_ops::ops(40, 200)
        ) {
            use crate::services::bounded_ops::Op;
            let mut s = BlobSidecars::default();
            let mut model: HashMap<B256, (u8, u8)> = HashMap::new();
            let hash = |k: u32| B256::from(alloy_primitives::U256::from(k / 4));
            for op in run {
                match op {
                    Op::Push(k) => {
                        let tag = u8::try_from(k).unwrap();
                        s.insert(hash(k), (vec![vec![tag; 48]], vec![vec![tag; 48]; 128]), pid(tag % 4 + 1));
                        model.entry(hash(k)).or_insert((tag, tag % 4 + 1));
                    }
                    Op::Remove(k) => {
                        s.remove(&hash(k));
                        model.remove(&hash(k));
                    }
                }
            }
            let held: usize = s.map.values().map(|(v, ..)| cell_proofs_bytes(v)).sum();
            proptest::prop_assert_eq!(s.bytes, held);
            for (h, (tag, owner)) in &model {
                proptest::prop_assert_eq!(s.get(h).unwrap().0[0][0], *tag);
                let other = pid(if *owner == 9 { 8 } else { 9 });
                proptest::prop_assert_eq!(s.dispute(h, other, 1), None);
                proptest::prop_assert!(s.contains_key(h));
            }
        }
    }

    /// a delivered transaction the pool refuses earns its sender no first-sender
    /// slot, so junk deliveries cannot evict honest peers' inclusion credit.
    #[test]
    fn a_refused_delivery_takes_no_first_sender_slot() {
        let dir =
            std::env::temp_dir().join(format!("xone-node-refused-delivery-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let net = xone_chainspec::Network::Apothem;
        let core = Arc::new(
            Core::open(net.spec(), &net.genesis().unwrap(), &dir.join("xone"), 0).unwrap(),
        );
        let rt = tokio::runtime::Runtime::new().unwrap();
        let _in_rt = rt.enter();
        let mut f = Follower::for_test(core);
        let g = Arc::new(super::super::txgossip::TxGossip::new(
            f.peers.clone(),
            pid(9),
        ));
        f.pool.set_gossip(g.clone());
        f.txs.open();
        let junk = Raw(Bytes::from_static(&[0xc1, 0x01]));
        let hash = keccak256(&junk.0);
        f.on_txs(pid(1), &[junk]);
        assert_eq!(f.bad_txs.get(&pid(1)), Some(&1), "the pool refused it");
        assert_eq!(g.first_sender(&hash), None);
        drop(f);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// a peer set aside for invalid transactions is not read until the set-aside ends: its
    /// transactions are not decoded or charged again, and its announcements ask nothing.
    #[test]
    fn a_set_aside_peer_is_not_read_again() {
        let dir = std::env::temp_dir().join(format!("xone-node-aside-read-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let net = xone_chainspec::Network::Apothem;
        let core = Arc::new(
            Core::open(net.spec(), &net.genesis().unwrap(), &dir.join("xone"), 0).unwrap(),
        );
        let rt = tokio::runtime::Runtime::new().unwrap();
        let _in_rt = rt.enter();
        let mut f = Follower::for_test(core);
        f.txs.open();
        let junk = |i: u32| {
            Raw(Bytes::from(
                [&[0xf8u8, 0x01][..], &i.to_be_bytes()].concat(),
            ))
        };
        let first: Vec<_> = (0..40).map(junk).collect();
        f.on_txs(pid(1), &first);
        assert!(
            f.banned.contains_key(&pid(1)),
            "32 permanent refusals set the peer aside"
        );
        let before = f.bad_txs.get(&pid(1)).copied().unwrap_or(0);
        // fewer than the limit, so a peer that is read again shows them in its strike count
        let more: Vec<_> = (40..71).map(junk).collect();
        f.on_txs(pid(1), &more);
        let after = f.bad_txs.get(&pid(1)).copied().unwrap_or(0);
        assert_eq!(
            after, before,
            "the txs of a set-aside peer were decoded and charged again"
        );
        let ann = xone_net::eth::NewPooledHashes {
            types: vec![2u8].into(),
            sizes: vec![100],
            hashes: vec![B256::repeat_byte(0x77)],
            mask: None,
            sources: None,
            nonces: None,
        };
        let id = f.next_id;
        f.on_announce(pid(1), &ann);
        assert_eq!(
            f.next_id, id,
            "an announcement of a set-aside peer was fetched"
        );
        drop(f);
        drop(rt);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A peer that delivers a PROOF-frame transaction (type 6, which `is_blob_type`
    /// covers) stays connected once `proofFramesTime` is on, over both `Transactions` and
    /// `PooledTransactions`; with `bogotaTime` alone the payload does not decode and it is dropped.
    #[test]
    fn a_peer_delivering_a_frame_transaction_stays_connected_from_bogota() {
        use super::super::proof_fixtures::{genesis_json, proof_tx};
        let raw = Raw(proof_tx(vec![]));
        let run = |proof: bool, pooled: bool| {
            let json = genesis_json(proof);
            let spec = xone_chainspec::ChainSpec::from_genesis_json(&json).unwrap();
            let g = xone_chainspec::Genesis::from_json(&json).unwrap();
            let dir = std::env::temp_dir().join(format!(
                "xone-node-proof-peer-{proof}-{pooled}-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            let core = Arc::new(Core::open(spec, &g, &dir.join("xone"), 0).unwrap());
            let rt = tokio::runtime::Runtime::new().unwrap();
            let _in_rt = rt.enter();
            let mut f = Follower::for_test(core);
            f.txs.open();
            let p = pid(1);
            connect(&mut f, p, 1);
            if pooled {
                f.on_pooled(p, None, std::slice::from_ref(&raw));
            } else {
                f.on_txs(p, std::slice::from_ref(&raw));
            }
            let kept = f.known.contains_key(&p);
            drop(f);
            let _ = std::fs::remove_dir_all(&dir);
            kept
        };
        for pooled in [false, true] {
            assert!(run(true, pooled), "Bogota, pooled={pooled}");
            assert!(!run(false, pooled), "before Bogota, pooled={pooled}");
        }
    }

    /// A chain that schedules Bogota while its head is still before it (a node syncing from
    /// genesis): a peer that gossips a frame transaction (type 6) stays connected over both
    /// `Transactions` and `PooledTransactions`, is not charged for it, and the pool does not take it.
    #[test]
    fn a_frame_transaction_before_a_scheduled_bogota_is_skipped_not_dropped() {
        use super::super::proof_fixtures::{genesis_json, proof_tx};
        let raw = Raw(proof_tx(vec![]));
        for pooled in [false, true] {
            let json =
                genesis_json(true).replace(r#""bogotaTime":0"#, r#""bogotaTime":4000000000"#);
            let spec = xone_chainspec::ChainSpec::from_genesis_json(&json).unwrap();
            let g = xone_chainspec::Genesis::from_json(&json).unwrap();
            let dir = std::env::temp_dir().join(format!(
                "xone-node-frame-skip-{pooled}-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            let core = Arc::new(Core::open(spec, &g, &dir.join("xone"), 0).unwrap());
            let rt = tokio::runtime::Runtime::new().unwrap();
            let _in_rt = rt.enter();
            let mut f = Follower::for_test(core);
            f.txs.open();
            assert!(!f.pool.frame_txs_on() && f.pool.frame_txs_scheduled());
            let p = pid(1);
            connect(&mut f, p, 1);
            if pooled {
                f.on_pooled(p, None, std::slice::from_ref(&raw));
            } else {
                f.on_txs(p, std::slice::from_ref(&raw));
            }
            assert!(f.known.contains_key(&p), "peer dropped, pooled={pooled}");
            assert_eq!(
                f.bad_txs.get(&p).copied().unwrap_or(0),
                0,
                "peer charged, pooled={pooled}"
            );
            assert!(
                !f.banned.contains_key(&p),
                "peer set aside, pooled={pooled}"
            );
            drop(f);
            drop(rt);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// A blob-less wrapper whose proofs list does not hold one 48-byte cell proof per
    /// cell of each commitment is refused before its sidecar is cached.
    #[test]
    fn a_blobless_wrapper_with_an_uncounted_proofs_list_is_not_cached() {
        use alloy_primitives::{Address, U256};
        use alloy_rlp::Encodable;
        let rt = tokio::runtime::Runtime::new().unwrap();
        let _in_rt = rt.enter();
        let c = vec![0xc0u8; 48];
        let vh = xone_evm::kzg::versioned_hash(&c);
        let wrapper = |proofs: Vec<Bytes>| {
            let mut b = Vec::new();
            1u64.encode(&mut b);
            0u64.encode(&mut b);
            U256::from(1).encode(&mut b);
            U256::from(1).encode(&mut b);
            21000u64.encode(&mut b);
            Address::repeat_byte(1).encode(&mut b);
            U256::ZERO.encode(&mut b);
            Bytes::new().encode(&mut b);
            Vec::<Bytes>::new().encode(&mut b);
            1u128.encode(&mut b);
            vec![vh].encode(&mut b);
            0u8.encode(&mut b);
            U256::from(1).encode(&mut b);
            U256::from(1).encode(&mut b);
            let mut w = Vec::new();
            alloy_rlp::Header {
                list: true,
                payload_length: b.len(),
            }
            .encode(&mut w);
            w.extend(b);
            1u8.encode(&mut w);
            Vec::<Bytes>::new().encode(&mut w);
            vec![Bytes::from(c.clone())].encode(&mut w);
            proofs.encode(&mut w);
            let mut raw = vec![3u8];
            alloy_rlp::Header {
                list: true,
                payload_length: w.len(),
            }
            .encode(&mut raw);
            raw.extend(w);
            Raw(alloy_rlp::encode(Bytes::from(raw)).into())
        };
        let held = |proofs: Vec<Bytes>| {
            let mut f = follower("h5445");
            let p = pid(1);
            connect(&mut f, p, 1);
            f.on_pooled(p, None, &[wrapper(proofs)]);
            f.blob_sidecars
                .map
                .values()
                .map(|(cp, ..)| cp.1.len())
                .sum::<usize>()
        };
        let cells = xone_evm::kzg::CELLS_PER_EXT_BLOB;
        assert_eq!(held(vec![Bytes::new(); 100_000]), 0, "empty proofs cached");
        assert_eq!(
            held(vec![Bytes::from(vec![0u8; 48]); cells + 1]),
            0,
            "an extra cell proof cached"
        );
    }

    /// A signed blob-less wrapper of `version` from `k` at `nonce` with `blobs` blobs and their
    /// proofs (one per blob for version 0, the cell proofs for version 1), as a
    /// `PooledTransactions` item; without `valid_sig` its `r` is zero.
    pub(super) fn signed_blobless_wrapper(
        k: &secp256k1::SecretKey,
        chain: u64,
        nonce: u64,
        version: u8,
        blobs: usize,
        valid_sig: bool,
    ) -> Raw {
        use alloy_primitives::{Address, U256};
        use alloy_rlp::Encodable;
        let mut c = vec![0u8; 48];
        c[0] = 0xc0;
        let vh = xone_evm::kzg::versioned_hash(&c);
        let list = |p: Vec<u8>| {
            let mut out = Vec::new();
            alloy_rlp::Header {
                list: true,
                payload_length: p.len(),
            }
            .encode(&mut out);
            out.extend(p);
            out
        };
        let body = |sig: Option<(u8, U256, U256)>| {
            let mut p = Vec::new();
            chain.encode(&mut p);
            nonce.encode(&mut p);
            U256::from(2_000_000_000u64).encode(&mut p);
            U256::from(3_000_000_000u64).encode(&mut p);
            21000u64.encode(&mut p);
            Address::repeat_byte(1).encode(&mut p);
            U256::ZERO.encode(&mut p);
            Bytes::new().encode(&mut p);
            Vec::<Bytes>::new().encode(&mut p);
            10u128.encode(&mut p);
            vec![vh; blobs].encode(&mut p);
            if let Some((y, r, s)) = sig {
                y.encode(&mut p);
                r.encode(&mut p);
                s.encode(&mut p);
            }
            list(p)
        };
        let mut pre = vec![3u8];
        pre.extend(body(None));
        let sig = secp256k1::ecdsa::RecoverableSignature::sign_ecdsa_recoverable(
            secp256k1::Message::from_digest(keccak256(&pre).0),
            k,
        );
        let (id, rs) = sig.serialize_compact();
        let r = if valid_sig {
            U256::from_be_slice(&rs[..32])
        } else {
            U256::ZERO
        };
        let mut w = body(Some((u8::from(id), r, U256::from_be_slice(&rs[32..]))));
        let per = if version == 0 {
            1
        } else {
            version.encode(&mut w);
            xone_evm::kzg::CELLS_PER_EXT_BLOB
        };
        Vec::<Bytes>::new().encode(&mut w);
        vec![Bytes::from(c.clone()); blobs].encode(&mut w);
        vec![Bytes::from(c); blobs * per].encode(&mut w);
        let mut raw = vec![3u8];
        raw.extend(list(w));
        Raw(alloy_rlp::encode(Bytes::from(raw)).into())
    }

    /// A node core on a fresh chain, for the serving path of block access lists.
    fn bal_core(tag: &str) -> (Arc<Core>, std::path::PathBuf) {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let _in_rt = rt.enter();
        let (f, dir) = blob_follower(&format!("bal-{tag}"), "");
        (f.core.clone(), dir)
    }

    fn bal_block(i: usize) -> B256 {
        B256::from(alloy_primitives::U256::from(i as u64 + 1))
    }

    /// A raw access list: an RLP list holding one string of `len` bytes.
    fn bal_raw(i: usize, len: usize) -> Bytes {
        alloy_rlp::encode(vec![Bytes::from(vec![i as u8; len])]).into()
    }

    /// EIP-8159: the access list of a block executed recently is served as kept; a block this
    /// node does not hold is the empty string (`0x80`), and the rest of the request is answered.
    #[test]
    fn a_peer_gets_the_access_list_of_a_recent_block() {
        let (core, dir) = bal_core("recent");
        let empty = Raw(Bytes::from_static(&[0x80]));
        let (a, b) = (bal_raw(1, 40), bal_raw(2, 300));
        core.hist.remember_bal(bal_block(1), a.clone());
        core.hist.remember_bal(bal_block(2), b.clone());
        let got = access_lists_served(&core, &[bal_block(1), bal_block(9), bal_block(2)], None);
        assert_eq!(got, vec![Raw(a), empty, Raw(b)]);
        drop(core);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Only the last [`super::super::core::BAL_CACHE_BLOCKS`] executed blocks are held: the
    /// oldest one past that window and an unknown block are unavailable, the oldest kept one is
    /// still served.
    #[test]
    fn an_access_list_out_of_the_kept_window_is_unavailable() {
        let (core, dir) = bal_core("window");
        let empty = Raw(Bytes::from_static(&[0x80]));
        let kept = super::super::core::BAL_CACHE_BLOCKS;
        for i in 0..=kept {
            core.hist.remember_bal(bal_block(i), bal_raw(i, 8));
        }
        let unknown = bal_block(kept + 50);
        let got = access_lists_served(
            &core,
            &[bal_block(0), bal_block(1), bal_block(kept), unknown],
            None,
        );
        assert_eq!(
            got,
            vec![
                empty.clone(),
                Raw(bal_raw(1, 8)),
                Raw(bal_raw(kept, 8)),
                empty
            ]
        );
        drop(core);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Served lists keep the response limits: at most [`MAX_SERVE`] entries, the answer stops at
    /// the list that takes it past [`SOFT_LIMIT`] (the first one is always sent), and with the
    /// `--p2p.maxupload` budget spent every block is unavailable.
    #[test]
    fn served_access_lists_keep_the_response_limits() {
        let (core, dir) = bal_core("limits");
        let empty = Raw(Bytes::from_static(&[0x80]));
        let half = SOFT_LIMIT / 2 + 16;
        for i in 0..3 {
            core.hist.remember_bal(bal_block(i), bal_raw(i, half));
        }
        let big = [bal_block(0), bal_block(1), bal_block(2)];
        let got = access_lists_served(&core, &big, None);
        assert_eq!(
            got,
            vec![Raw(bal_raw(0, half))],
            "the soft limit does not hold"
        );
        let many: Vec<B256> = (0..MAX_SERVE + 10).map(|i| bal_block(i + 1000)).collect();
        assert_eq!(access_lists_served(&core, &many, None).len(), MAX_SERVE);
        // a one-byte budget: the first answer spends it, the next one serves nothing
        let budget = super::super::upload_budget::UploadBudget::new(1, std::time::Instant::now());
        let first = access_lists_served(&core, &big[..1], Some(&budget));
        assert_eq!(first, vec![Raw(bal_raw(0, half))]);
        let spent = access_lists_served(&core, &big[..1], Some(&budget));
        assert_eq!(
            spent,
            vec![empty],
            "a spent budget still serves access lists"
        );
        drop(core);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A follower, its intake gate closed, on an Ethereum-rules chain from Cancun and Prague at
    /// genesis plus `forks` (extra `config` JSON), with no funded account.
    fn blob_follower(tag: &str, forks: &str) -> (Follower, std::path::PathBuf) {
        let json = format!(
            r#"{{"config": {{"chainId": 1337, "homesteadBlock": 0, "eip150Block": 0, "eip155Block": 0,
            "eip158Block": 0, "byzantiumBlock": 0, "constantinopleBlock": 0, "petersburgBlock": 0,
            "istanbulBlock": 0, "berlinBlock": 0, "londonBlock": 0, "mergeNetsplitBlock": 0,
            "terminalTotalDifficulty": 0, "terminalTotalDifficultyPassed": true, "shanghaiTime": 0,
            "cancunTime": 0, "pragueTime": 0{forks}}},
            "difficulty": "0x0", "gasLimit": "0x1c9c380", "timestamp": "0x0", "nonce": "0x0",
            "baseFeePerGas": "0x3b9aca00",
            "mixHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
            "coinbase": "0x0000000000000000000000000000000000000000",
            "parentHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
            "extraData": "0x", "alloc": {{}}}}"#
        );
        let spec = xone_chainspec::ChainSpec::from_genesis_json(&json).unwrap();
        let g = xone_chainspec::Genesis::from_json(&json).unwrap();
        let dir =
            std::env::temp_dir().join(format!("xone-node-h5445-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let core = Arc::new(Core::open(spec, &g, &dir.join("xone"), 0).unwrap());
        let mut f = Follower::for_test(core);
        connect(&mut f, pid(1), 1);
        (f, dir)
    }

    /// The consensus hash of a `PooledTransactions` item.
    fn pooled_hash(r: &Raw) -> B256 {
        keccak256(xone_executor::tx::consensus_encoding(&from_wire(r)).unwrap())
    }

    /// On Osaka a delivered blob sidecar is cached once its transaction passes the
    /// stateless checks (geth `ValidateTxBasics` before `BlobBuffer.AddTx`), with the intake gate
    /// closed and from an unfunded sender; a bad signature, or more than the fork's six blobs,
    /// leaves nothing behind.
    #[test]
    fn a_blob_sidecar_is_cached_after_the_basic_checks_even_with_the_intake_gate_closed() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let _in_rt = rt.enter();
        let k = secp256k1::SecretKey::from_secret_bytes([8; 32]).unwrap();
        let (mut f, dir) = blob_follower("osaka", r#", "osakaTime": 0"#);
        let p = pid(1);
        f.on_pooled(
            p,
            None,
            &[signed_blobless_wrapper(&k, 1337, 0, 1, 1, false)],
        );
        assert_eq!(
            f.blob_sidecars.len(),
            0,
            "a bad signature's sidecar is cached"
        );
        f.on_pooled(p, None, &[signed_blobless_wrapper(&k, 1337, 0, 1, 7, true)]);
        assert_eq!(f.blob_sidecars.len(), 0, "a 7-blob Osaka sidecar is cached");
        let good = signed_blobless_wrapper(&k, 1337, 0, 1, 1, true);
        f.on_pooled(p, None, std::slice::from_ref(&good));
        assert_eq!(
            f.blob_sidecars
                .get(&pooled_hash(&good))
                .map(|(c, p)| (c.len(), p.len())),
            Some((1, xone_evm::kzg::CELLS_PER_EXT_BLOB)),
            "a valid sidecar is not cached while the intake gate is closed"
        );
        drop(f);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The blob limit is the fork's: on Prague (nine per transaction) a version-0 sidecar
    /// of nine blobs is cached and one of ten is not.
    #[test]
    fn a_prague_sidecar_of_nine_blobs_is_cached_and_of_ten_is_not() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let _in_rt = rt.enter();
        let k = secp256k1::SecretKey::from_secret_bytes([8; 32]).unwrap();
        let (mut f, dir) = blob_follower("prague", "");
        let p = pid(1);
        let ten = signed_blobless_wrapper(&k, 1337, 0, 0, 10, true);
        f.on_pooled(p, None, std::slice::from_ref(&ten));
        assert_eq!(
            f.blob_sidecars.len(),
            0,
            "a 10-blob Prague sidecar is cached"
        );
        let nine = signed_blobless_wrapper(&k, 1337, 0, 0, 9, true);
        f.on_pooled(p, None, std::slice::from_ref(&nine));
        assert_eq!(
            f.blob_sidecars
                .get(&pooled_hash(&nine))
                .map(|(c, p)| (c.len(), p.len())),
            Some((9, 9)),
            "a 9-blob Prague sidecar is not cached"
        );
        drop(f);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// a received block that extends the head is relayed to every other peer that has not
    /// announced it, on a version with `NewBlock`; never back to its sender.
    #[test]
    fn a_received_block_is_relayed_to_the_peers_without_it() {
        let hash = B256::repeat_byte(5);
        let peer = |version, head| Peer {
            version,
            rank: 0,
            head,
            shown: head,
            cap: PeerCap::default(),
        };
        let known: HashMap<PeerId, Peer> = [
            (pid(1), peer(100, B256::ZERO)),
            (pid(2), peer(101, B256::ZERO)),
            (pid(3), peer(100, hash)),
            (pid(4), peer(69, B256::ZERO)),
            (pid(5), peer(68, B256::ZERO)),
        ]
        .into();
        let mut got = relay_targets(&known, &pid(1), hash);
        got.sort();
        assert_eq!(got, vec![pid(2), pid(5)]);
    }

    /// `n` linked headers from block 0 with `extra` bytes of extraData each.
    fn linked(n: u64, extra: usize) -> Vec<Header> {
        let mut out: Vec<Header> = Vec::new();
        for i in 0..n {
            let h = Header {
                number: i,
                parent_hash: out.last().map(Header::hash).unwrap_or_default(),
                extra_data: vec![7u8; extra].into(),
                ..Header::default()
            };
            out.push(h);
        }
        out
    }

    /// CertiK XDC-05: a request with a huge skip answers one header and reads at most one number past it, forward and
    /// reverse, whatever the amount: the step saturates and the next number is a miss or overflows.
    #[test]
    fn audit_xdc05_a_huge_skip_reads_one_header_and_stops() {
        let hs = linked(50, 10);
        for (start, reverse) in [(0u64, false), (40, true)] {
            for skip in [u64::MAX, u64::MAX - 1, 1 << 63] {
                let mut calls = 0;
                let out = headers_answer(Some(start), u64::MAX, skip, reverse, |n| {
                    calls += 1;
                    hs.get(n as usize).cloned()
                });
                assert_eq!(out.len(), 1, "skip {skip} reverse {reverse}");
                assert!(calls <= 2, "one read and at most one miss, no walk");
            }
        }
        assert!(headers_answer(None, 192, 0, false, |_| panic!("no read")).is_empty());
    }

    /// CertiK XDC-20: a `NewBlockHashes` of 300,000 entries is read as its first `MAX_BLOCK_ANNOUNCES`;
    /// a short list is read whole.
    #[test]
    fn audit_xdc20_a_long_block_announcement_is_cut() {
        let long = vec![0u8; 300_000];
        assert_eq!(announces_read(&long).len(), MAX_BLOCK_ANNOUNCES);
        assert_eq!(announces_read(&long[..3]).len(), 3);
        assert_eq!(
            announces_read(&long[..MAX_BLOCK_ANNOUNCES]).len(),
            MAX_BLOCK_ANNOUNCES
        );
        assert!(announces_read::<u8>(&[]).is_empty());
    }

    #[test]
    fn header_answers_are_bounded_by_count_and_by_bytes() {
        let bigs = linked(400, 300 * 1024);
        let big = |n: u64| bigs.get(n as usize).cloned();
        // large extraData: the byte budget stops the answer well before the count
        let out = headers_answer(Some(0), 192, 0, false, big);
        let bytes: usize = out.iter().map(alloy_rlp::Encodable::length).sum();
        assert!(!out.is_empty() && out.len() < 192, "{}", out.len());
        assert!(bytes <= SOFT_LIMIT, "{bytes}");
        // pagination continues from the next block
        let next = headers_answer(Some(out.len() as u64), 192, 0, false, big);
        assert_eq!(next[0].number, out.len() as u64);
        // a single header above the budget is still served alone
        let huges = linked(10, SOFT_LIMIT + 1);
        let huge = |n: u64| huges.get(n as usize).cloned();
        assert_eq!(headers_answer(Some(5), 10, 0, true, huge).len(), 1);
        // small headers: the count bound applies, with skip and reverse
        let smalls = linked(1001, 0);
        let small = |n: u64| smalls.get(n as usize).cloned();
        assert_eq!(headers_answer(Some(0), 500, 0, false, small).len(), 192);
        let rev: Vec<u64> = headers_answer(Some(10), 5, 2, true, small)
            .iter()
            .map(|h| h.number)
            .collect();
        assert_eq!(rev, vec![10, 7, 4, 1]);
        assert_eq!(headers_answer(Some(10), 5, 0, true, small).len(), 5);
    }

    #[test]
    fn header_answers_never_mix_branches() {
        // blocks 0..=4 of branch a, then 5..=9 of branch b that does not extend a's block 4
        let a = chain(0, 10, B256::ZERO, 1);
        let b = chain(5, 5, B256::repeat_byte(9), 2);
        let get = |n: u64| {
            if n < 5 {
                a.get(n as usize).cloned()
            } else {
                b.get(n as usize - 5).cloned()
            }
        };
        // forward from block 2 stops at the break instead of substituting branch b
        let fwd: Vec<u64> = headers_answer(Some(2), 10, 0, false, get)
            .iter()
            .map(|h| h.number)
            .collect();
        assert_eq!(fwd, vec![2, 3, 4]);
        // reverse from block 7 follows b's parents and stops where they leave the answer
        let rev: Vec<u64> = headers_answer(Some(7), 10, 0, true, get)
            .iter()
            .map(|h| h.number)
            .collect();
        assert_eq!(rev, vec![7, 6, 5]);
    }

    /// `n` headers from block `from`, each the child of the one before; `salt` makes a different branch.
    fn chain(from: u64, n: u64, parent: B256, salt: u8) -> Vec<Header> {
        let mut out: Vec<Header> = Vec::new();
        let mut p = parent;
        for i in from..from + n {
            let h = Header {
                number: i,
                parent_hash: p,
                extra_data: vec![salt].into(),
                ..Header::default()
            };
            p = h.hash();
            out.push(h);
        }
        out
    }

    /// `n` hashes and a store that holds the first `held` of them, each with `txs` transactions of 1 KiB.
    fn range(n: u8, held: u8, txs: usize) -> (Vec<B256>, impl FnMut(B256) -> Option<Body>) {
        let hashes: Vec<_> = (0..n).map(B256::repeat_byte).collect();
        let have: Vec<_> = hashes[..usize::from(held)].to_vec();
        let get = move |h: B256| {
            have.contains(&h).then(|| Body {
                transactions: vec![vec![7u8; 1024].into(); txs],
                ..Body::default()
            })
        };
        (hashes, get)
    }

    /// geth `ServiceGetBlockBodiesQuery` (`eth/protocols/eth/handlers.go:260-277`): a peer that holds
    /// none of the range answers an empty list, one that holds the first blocks answers those and stops
    /// at the first gap, and the answer is cut at the soft limit and at 1024 blocks.
    #[test]
    fn lab_tamper_flips_only_the_proof_hash() {
        let proof = alloy_primitives::Bytes::from(vec![7u8; 64]);
        let payload = [alloy_rlp::encode(20u64), alloy_rlp::encode(&proof)].concat();
        let mut raw = Vec::new();
        alloy_rlp::Header {
            list: true,
            payload_length: payload.len(),
        }
        .encode(&mut raw);
        raw.extend(payload);
        let raw = alloy_primitives::Bytes::from(raw);
        let bad = flip_last_byte(raw.clone());
        let (e0, p0) = xone_consensus::verify::decode_body_epoch_proof(&raw).unwrap();
        let (e1, p1) = xone_consensus::verify::decode_body_epoch_proof(&bad).unwrap();
        assert_eq!(e0, e1);
        assert_ne!(
            alloy_primitives::keccak256(&p0),
            alloy_primitives::keccak256(&p1)
        );
        // unset, the served proof is the stored one
        assert_eq!(lab_tamper_epoch_proof(raw.clone()), raw);
    }

    #[test]
    fn a_peer_that_does_not_hold_the_range_answers_an_empty_list() {
        let (hashes, none) = range(128, 0, 1);
        assert!(bodies_answer(&hashes, none).is_empty());
        assert!(receipts_answer(&hashes, 0, |_| None).0.is_empty());
        // about 1 MiB of receipts per block: the second crosses 2 MiB and is the last
        let big = |_| Some(vec![alloy_primitives::Bytes::from(vec![1u8; 1 << 20])]);
        assert_eq!(receipts_answer(&hashes, 0, big).0.len(), 2);
        // holds 3 of 128, then a gap: the 3, never a later one against an earlier hash
        let (hashes, three) = range(128, 3, 1);
        assert_eq!(bodies_answer(&hashes, three).len(), 3);
        // 100 blocks of just over 1 MiB: the second crosses 2 MiB, it is the last (geth: `bytes >= softResponseLimit` is
        // checked before the next lookup)
        let (hashes, big) = range(100, 100, 1024);
        let out = bodies_answer(&hashes, big);
        assert_eq!(out.len(), 2);
        // 2000 hashes: at most 1024 are looked up
        let hashes: Vec<_> = (0..2000u32)
            .map(|i| B256::left_padding_from(&i.to_be_bytes()))
            .collect();
        assert_eq!(
            bodies_answer(&hashes, |_| Some(Body::default())).len(),
            MAX_SERVE
        );
        assert_eq!(
            receipts_answer(&hashes, 0, |_| Some(vec![])).0.len(),
            MAX_SERVE
        );
    }

    /// The restart case of the gate D rehearsal: we hold 100..=103, the last of them our own block that the
    /// network left; the peer serves 100..=102 then its own 103', 104', 105'. The branch starts at 103' and
    /// is adopted; a branch that does not end above our head, a gap, or a foreign start are refused.
    #[test]
    fn a_longer_branch_is_found_above_our_committed_block() {
        let base = chain(100, 3, B256::repeat_byte(7), 0);
        let mut ours = base.clone();
        ours.extend(chain(103, 1, base[2].hash(), 1));
        let lookup = |n: u64| ours.iter().find(|h| h.number == n).map(Header::hash);
        let mut theirs = base.clone();
        theirs.extend(chain(103, 3, base[2].hash(), 2));
        assert_eq!(branch_start(&theirs, lookup, 103), Ok(3));
        // as long as ours: no switch
        assert!(branch_start(&theirs[..4], lookup, 103).is_err());
        // a header missing in the middle
        let mut gap = theirs.clone();
        gap.remove(4);
        assert_eq!(branch_start(&gap, lookup, 103), Err("headers do not link"));
        // not from our chain
        let foreign = chain(100, 6, B256::repeat_byte(9), 3);
        assert!(branch_start(&foreign, lookup, 103).is_err());
        // our own chain extended: the "branch" starts above our head and drops nothing
        let mut ext = ours.clone();
        ext.extend(chain(104, 1, ours[3].hash(), 1));
        assert_eq!(branch_start(&ext, lookup, 103), Ok(4));
    }

    /// Blocks `1..=n` of the Apothem replay vector.
    fn apothem_blocks(n: usize) -> Vec<xone_net::eth::Block> {
        use std::io::BufRead;
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../conformance/vectors/replay/apothem-0-1800.jsonl.gz"
        );
        let gz = flate2::read::GzDecoder::new(std::fs::File::open(path).unwrap());
        std::io::BufReader::new(gz)
            .lines()
            .skip(1)
            .take(n)
            .map(|line| {
                let v: serde_json::Value = serde_json::from_str(&line.unwrap()).unwrap();
                let raw = alloy_primitives::hex::decode(v["raw"].as_str().unwrap()).unwrap();
                alloy_rlp::Decodable::decode(&mut &raw[..]).unwrap()
            })
            .collect()
    }

    fn body_of(b: &xone_net::eth::Block) -> Body {
        Body {
            transactions: b.transactions.iter().map(from_wire).collect(),
            uncles: b.uncles.clone(),
            withdrawals: None,
            epoch_proof: None,
        }
    }

    /// A follower over an Apothem store that holds blocks `1..=n` of the replay vector. No peer is
    /// connected, so no request leaves: `next_id` counts the requests the follower built.
    pub(super) fn apothem_follower(tag: &str, n: usize) -> Follower {
        let net = xone_chainspec::Network::Apothem;
        let dir = std::env::temp_dir().join(format!("xone-follower-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let core = Arc::new(
            Core::open(net.spec(), &net.genesis().unwrap(), &dir.join("xone"), 0).unwrap(),
        );
        for b in apothem_blocks(n) {
            core.import(b.header.clone(), body_of(&b), now()).unwrap();
        }
        let key = secp256k1::SecretKey::from_secret_bytes([3; 32]).unwrap();
        let (peers, _) = Peers::new(xone_net::peers::Config::new("t", 51, B256::ZERO), key);
        Follower {
            snap: mpsc::channel(1).0,
            pool: Arc::new(PoolShared::new(core.clone()).unwrap()),
            core,
            peers,
            progress: Arc::default(),
            known: HashMap::new(),
            banned: HashMap::new(),
            rested: HashMap::new(),
            started: Instant::now(),
            bad_txs: HashMap::new(),
            next_id: 0,
            avail: super::super::custody::Availability::default(),
            ann: Announced::default(),
            blob_sidecars: BlobSidecars::default(),
            #[cfg(feature = "pq-devnet")]
            pq: None,
            #[cfg(feature = "pq-devnet")]
            pq_p0_sampled_head: None,
            #[cfg(feature = "pq-devnet")]
            pq_streamed_head: None,
            #[cfg(feature = "pq-devnet")]
            pq_epoch_keys_root_cache: std::collections::BTreeMap::new(),
            #[cfg(feature = "pq-devnet")]
            pq_epoch_roster_size_cache: std::collections::BTreeMap::new(),
            #[cfg(feature = "pq-devnet")]
            pq_hist: None,
            #[cfg(feature = "pq-devnet")]
            pq_hist_next: 0,
            #[cfg(feature = "pq-devnet")]
            pq_hist_committed: std::collections::BTreeMap::new(),
            #[cfg(feature = "pq-devnet")]
            pq_hist_v06_hash: std::collections::BTreeMap::new(),
            #[cfg(feature = "pq-devnet")]
            pq_hist_tried: std::collections::BTreeSet::new(),
            #[cfg(feature = "pq-devnet")]
            pq_hist_cov_epoch: 0,
            #[cfg(feature = "pq-devnet")]
            pq_hist_reads: 0,
            #[cfg(feature = "pq-devnet")]
            epoch_prover: None,
            #[cfg(feature = "pq-devnet")]
            epoch_attestation_signer: None,
            #[cfg(feature = "pq-devnet")]
            epoch_attestations: Default::default(),
            #[cfg(feature = "pq-devnet")]
            epoch_attested: std::collections::BTreeSet::new(),
            #[cfg(feature = "pq-devnet")]
            epoch_proved_or_queued: std::collections::BTreeSet::new(),
            #[cfg(feature = "pq-devnet")]
            pq_sync_refs: std::collections::VecDeque::new(),
            #[cfg(feature = "pq-devnet")]
            pq_fetched_certs: std::collections::BTreeMap::new(),
            #[cfg(feature = "pq-devnet")]
            pq_fetched_cert_order: std::collections::VecDeque::new(),
            pending_cell_replies: PendingCellReplies::default(),
            tx_reqs: TxRequests::default(),
            inflights: HashMap::new(),
            batch: None,
            bft: None,
            gate: Default::default(),
            stop_at: None,
            halt: Default::default(),
            txs: TxIntake::default(),
            ingress: Default::default(),
            wants: BlockWants::default(),
            mark: Mark::default(),
            bft_dropped: 0,
            bft_ahead: 0,
            bft_rate: BftRate::default(),
            #[cfg(feature = "pq-devnet")]
            tc_rate: BftRate::default(),
            #[cfg(feature = "pq-devnet")]
            att_failed: BftRate::default(),
            deferred: Vec::new(),
            sibling_asks: Default::default(),
            sibling_relays: Default::default(),
            future: FutureQueue::default(),
            #[cfg(feature = "pq-devnet")]
            sidecar_wait: SidecarWait::default(),
            clock: now,
        }
    }

    fn connect(f: &mut Follower, p: PeerId, rank: u64) {
        let head = f.core.head().1;
        f.known.insert(
            p,
            Peer {
                version: 100,
                rank,
                head,
                shown: head,
                cap: PeerCap::default(),
            },
        );
    }

    fn pending(f: &mut Follower, p: PeerId, stage: Stage) {
        let now = Instant::now();
        f.inflights.insert(
            p,
            Inflight {
                peer: p,
                id: 0,
                stage,
                deadline: now + REQUEST_TIMEOUT,
                sent: now,
            },
        );
    }

    /// How long `p` is still set aside.
    fn aside(f: &Follower, p: PeerId) -> Duration {
        f.banned.get(&p).map_or(Duration::ZERO, |t| {
            t.saturating_duration_since(Instant::now())
        })
    }

    static TEST_CLOCK: AtomicU64 = AtomicU64::new(0);

    fn test_clock() -> u64 {
        TEST_CLOCK.load(Ordering::Relaxed)
    }

    /// A parked block `number`, due at `time`.
    fn parked(number: u64, time: u64) -> Parked {
        let header = Header {
            number,
            timestamp: time,
            ..Header::default()
        };
        Parked {
            header,
            body: Body::default(),
            peer: pid(1),
            relayed: false,
        }
    }

    /// An announcement is counted for the received-time metric and writes no stderr line: the
    /// per-announcement line is a debug event, not an unconditional `eprintln!`.
    #[test]
    fn a_receive_is_counted_and_not_printed() {
        let f = apothem_follower("log-receive", 1);
        let hash = B256::repeat_byte(0x77);
        let n = f.core.head().0 + 1;
        f.log_receive("NewBlockHashes", n, hash, &pid(1));
        f.core.import_tallies.head(hash, u64::MAX);
        assert_ne!(
            f.core
                .import_tallies
                .head_received_ms
                .load(std::sync::atomic::Ordering::Relaxed),
            u64::MAX,
            "the first arrival was remembered"
        );
        let src = include_str!("chain.rs");
        assert!(
            !src.contains(concat!("eprintln!(\n", "            \"chain: received")),
            "log_receive must not print on stderr"
        );
        assert!(!src.contains(concat!("\"chain: received ", "Status")));
    }

    /// The queue keeps a block only inside the window and above the head, hands each block out once when its
    /// time has come, drops stale ones, and never holds more than [`FUTURE_PARKED`].
    #[test]
    fn the_future_queue_is_bounded_and_hands_each_block_out_once() {
        let mut q = FutureQueue::default();
        // inside the window, above the head: kept; the same block twice: kept once
        assert!(q.park(100, 5, parked(6, 101)));
        assert!(!q.park(100, 5, parked(6, 101)));
        // further ahead than the window, and not above the head: refused
        assert!(!q.park(100, 5, parked(7, 100 + FUTURE_WINDOW + 1)));
        assert!(!q.park(100, 5, parked(5, 101)));
        assert_eq!(q.held.len(), 1);
        // not due yet: nothing; due: handed out once
        assert!(q.take_due(100, 5).is_empty());
        let due = q.take_due(101, 5);
        assert_eq!(due.len(), 1);
        assert!(q.take_due(200, 5).is_empty());
        // a block the head has passed is dropped, not handed out
        assert!(q.park(100, 5, parked(6, 101)));
        assert!(q.take_due(101, 6).is_empty());
        assert!(q.held.is_empty());
        // full: a block later than all held is refused, an earlier one takes the latest one's place
        for i in 0..u64::try_from(FUTURE_PARKED).unwrap() {
            assert!(q.park(100, 5, parked(10 + i, 101 + i % 20)));
        }
        assert!(!q.park(100, 5, parked(99, 121)));
        assert!(q.park(100, 5, parked(98, 101)));
        assert_eq!(q.held.len(), FUTURE_PARKED);
    }

    /// F-2026-20644 (geth-XDC skipped eth/100 peers in its at-tip check, so one eth/69 peer could end bulk
    /// sync early): the caught-up proof has no per-version filter. An announcement above our head from any
    /// peer, here an eth/100 one, clears it, so `eth_syncing` turns back to an object.
    #[tokio::test]
    async fn an_eth100_announcement_above_the_head_clears_the_caught_up_proof() {
        let mut f = apothem_follower("f20644", 0);
        let a = pid(1); // `connect` makes it an eth/100 peer
        connect(&mut f, a, 0);
        f.progress.confirmed.store(true, Ordering::Relaxed);
        // a block we already hold does not clear it
        let ours = xone_net::eth::BlockAnnounce {
            hash: f.core.head().1,
            number: f.core.head().0,
        };
        f.on_event(Event::Message {
            peer: a,
            msg: Message::NewBlockHashes(vec![ours]),
            held: Default::default(),
        })
        .await;
        assert!(f.progress.confirmed.load(Ordering::Relaxed));
        let ahead = xone_net::eth::BlockAnnounce {
            hash: B256::repeat_byte(0xab),
            number: f.core.head().0 + 1,
        };
        f.on_event(Event::Message {
            peer: a,
            msg: Message::NewBlockHashes(vec![ahead]),
            held: Default::default(),
        })
        .await;
        assert!(
            !f.progress.confirmed.load(Ordering::Relaxed),
            "an eth/100 peer ahead of us left the caught-up proof standing"
        );
    }

    /// A peer that serves blocks above an old head makes the pool refuse special transactions until a
    /// peer proves the head is the tip. At a fresh head served blocks do not.
    #[tokio::test]
    async fn the_pool_is_syncing_from_served_blocks_above_an_old_head_until_the_tip_is_proven() {
        let mut f = apothem_follower("pool-syncing", 0);
        f.clock = test_clock;
        let (number, hash) = f.core.head();
        let at = f.core.hist.read().tip().header.timestamp;
        let window = f.core.spec.xdpos.period * SYNCING_BEHIND_PERIODS;
        let a = pid(1);
        connect(&mut f, a, 0);
        TEST_CLOCK.store(at + window, Ordering::Relaxed);
        f.mark_linked(a, number + 200);
        assert!(!f.pool.is_syncing(), "the head is still fresh");
        TEST_CLOCK.store(at + window + 1, Ordering::Relaxed);
        f.mark_claim(a, number + 200);
        f.mark_linked(a, number);
        assert!(!f.pool.is_syncing(), "nothing is served above the head");
        f.mark_linked(a, number + 1);
        assert!(f.pool.is_syncing());
        let ours = f.core.hist.read().tip().header.clone();
        f.on_headers(a, hash, vec![ours]).await;
        assert!(f.progress.confirmed.load(Ordering::Relaxed));
        assert!(!f.pool.is_syncing(), "the tip is proven");
    }

    /// A block dated one second ahead of our clock is not imported and not blamed, leaves no dump, is kept,
    /// and is imported once the clock reaches its time, without the peer being set aside at any point.
    #[tokio::test]
    async fn a_block_one_second_ahead_is_kept_and_imported_when_the_clock_arrives() {
        let mut f = apothem_follower("ahead-of-clock", 0);
        f.clock = test_clock;
        let a = pid(1);
        connect(&mut f, a, 1);
        let block = apothem_blocks(1).remove(0);
        let time = block.header.timestamp;
        let nb = xone_net::eth::NewBlock {
            block,
            td: alloy_primitives::U256::from(2),
        };
        TEST_CLOCK.store(time - 1, Ordering::Relaxed);
        f.on_new_block(a, Box::new(nb)).await;
        assert_eq!(f.core.head().0, 0);
        assert_eq!(f.future.held.len(), 1);
        assert!(f.banned.is_empty(), "the sender was set aside");
        assert!(
            !f.core.dir.join("invalid").exists(),
            "a block ahead of the clock was dumped"
        );
        // the clock has not reached it: it stays
        f.import_parked().await;
        assert_eq!(f.core.head().0, 0);
        assert_eq!(f.future.held.len(), 1);
        // the clock reaches it: imported, queue empty, nobody blamed
        TEST_CLOCK.store(time, Ordering::Relaxed);
        f.import_parked().await;
        assert_eq!(f.core.head().0, 1);
        assert!(f.future.held.is_empty());
        assert!(f.banned.is_empty(), "the sender was set aside");
        assert!(!f.core.dir.join("invalid").exists());
    }

    /// a peer with the top rank answers a linked run of forged headers from our head. The
    /// honest peers asked for its bodies hold none: they are only set aside for [`NOT_YET`], and once
    /// [`MAX_BODY_PEERS`] answers came back empty the batch is dropped and its supplier banned, so the
    /// header poll starts again. A run longer than any request is refused at once.
    #[tokio::test]
    async fn a_forged_header_run_bans_its_supplier_not_the_body_peers() {
        let mut f = apothem_follower("forged-run", 0);
        let genesis = f.core.hist.read().tip().header.clone();
        let gh = genesis.hash();
        let forger = pid(1);
        connect(&mut f, forger, u64::MAX);
        let mut run = vec![genesis.clone()];
        run.extend(chain(1, 50, gh, 9));
        f.on_headers(forger, gh, run).await;
        assert_eq!(f.batch.as_ref().map(|b| b.supplier), Some(forger));
        for (i, p) in (2..6).map(pid).enumerate() {
            connect(&mut f, p, 1);
            pending(&mut f, p, Stage::Bodies(0));
            f.on_bodies(p, vec![]).await;
            assert!(aside(&f, p) <= NOT_YET, "body peer {i} banned");
            assert_eq!(f.batch.is_none(), i + 1 == MAX_BODY_PEERS);
        }
        assert!(aside(&f, forger) > NOT_YET);

        // a run longer than any request
        let liar = pid(7);
        connect(&mut f, liar, 1);
        let mut long = vec![genesis];
        long.extend(chain(1, MAX_HEADERS_SERVE, gh, 9));
        f.on_headers(liar, gh, long).await;
        assert!(f.batch.is_none());
        assert!(aside(&f, liar) > NOT_YET);
    }

    // (round-2 review): empty answers of other peers (pruned, anchored) do not condemn a
    /// supplier that is still serving its own range: the batch and the supplier stay until its answer.
    #[tokio::test]
    async fn empty_answers_of_others_do_not_ban_a_serving_supplier() {
        let mut f = apothem_follower("serving-supplier", 0);
        let genesis = f.core.hist.read().tip().header.clone();
        let gh = genesis.hash();
        let s = pid(1);
        connect(&mut f, s, u64::MAX);
        let mut run = vec![genesis];
        run.extend(chain(1, 40, gh, 9));
        f.on_headers(s, gh, run).await;
        f.batch.as_mut().unwrap().take_run(s, 10);
        pending(&mut f, s, Stage::Bodies(0));
        for p in (2..2 + MAX_BODY_PEERS as u8).map(pid) {
            connect(&mut f, p, 1);
            pending(&mut f, p, Stage::Bodies(10));
            f.on_bodies(p, vec![]).await;
        }
        assert!(
            f.batch.is_some(),
            "the batch was dropped while its supplier served it"
        );
        assert_eq!(aside(&f, s), Duration::ZERO);
        // its own empty answer condemns it
        f.on_bodies(s, vec![]).await;
        assert!(f.batch.is_none());
        assert!(aside(&f, s) > NOT_YET);
    }

    // (round-2 review): an open by-hash ask for a block a vote named does not stop the header
    /// poll; the poll goes to another peer.
    #[tokio::test]
    async fn an_open_vote_ask_does_not_hold_the_header_poll() {
        let mut f = apothem_follower("vote-ask-poll", 1);
        let (voter, other) = (pid(1), pid(2));
        connect(&mut f, voter, u64::MAX);
        connect(&mut f, other, 1);
        pending(&mut f, voter, Stage::Headers(B256::repeat_byte(0x55)));
        assert_eq!(f.best(), Some(other));
        let before = f.next_id;
        f.kick();
        assert_eq!(
            f.next_id,
            before + 1,
            "no header poll while a vote ask was open"
        );
        // a poll from our head still holds it
        let head = f.core.head().1;
        pending(&mut f, other, Stage::Headers(head));
        f.kick();
        assert_eq!(f.next_id, before + 1);
    }

    /// a later [`NOT_YET`] does not shorten a [`BAN`], and a vote of a peer that
    /// is set aside does not make it the source of a sibling ask (it would hold the header poll for a
    /// request timeout on each vote).
    #[tokio::test]
    async fn a_banned_peer_keeps_its_ban_and_is_not_asked_for_the_sibling_it_votes_for() {
        let mut f = apothem_follower("ban-vote", 1);
        let p = pid(1);
        connect(&mut f, p, 1);
        f.ban(p, "test");
        f.set_aside(p, "test", NOT_YET);
        assert!(aside(&f, p) > NOT_YET);
        f.on_vote_block(Want {
            peer: p,
            hash: B256::repeat_byte(0x55),
            number: 1,
        });
        assert_eq!(f.next_id, 0, "a request was built for a banned peer");
    }

    /// the block a vote named is at our height but on another branch, and its peer answers
    /// it with the blocks above it. They do not extend our chain: no body batch, and no ban.
    #[tokio::test]
    async fn a_sibling_answer_off_our_chain_starts_no_batch() {
        let mut f = apothem_follower("sibling-off-chain", 0);
        let p = pid(1);
        connect(&mut f, p, 1);
        let mut answer = chain(0, 3, B256::repeat_byte(0x42), 5);
        let voted = answer[0].hash();
        f.on_headers(p, voted, std::mem::take(&mut answer)).await;
        assert!(f.batch.is_none());
        assert_eq!(aside(&f, p), Duration::ZERO);
    }

    /// a `NewBlock` import holds the follower; a body request that was open meanwhile is
    /// not timed out for that time on the next tick. The deadline moves by the import time only: a
    /// request of a silent peer still expires while fast `NewBlock` imports arrive (round-2 review).
    #[tokio::test]
    async fn an_import_extends_the_deadlines_of_open_requests() {
        let mut f = apothem_follower("deadlines", 0);
        let (a, b) = (pid(1), pid(2));
        connect(&mut f, a, 1);
        connect(&mut f, b, 1);
        pending(&mut f, b, Stage::Bodies(0));
        let past = Instant::now() - Duration::from_secs(1);
        f.inflights.get_mut(&b).unwrap().deadline = past;
        let block = apothem_blocks(1).remove(0);
        let nb = xone_net::eth::NewBlock {
            block,
            td: alloy_primitives::U256::from(2),
        };
        let before = Instant::now();
        f.on_new_block(a, Box::new(nb)).await;
        let took = before.elapsed();
        assert_eq!(f.core.head().0, 1);
        let d = f.inflights[&b].deadline;
        assert!(d > past, "the import time was not added");
        assert!(
            d <= past + took,
            "the deadline was reset, not moved by the import time"
        );
    }

    /// a peer answers only the first bodies of its longer branch, which end below our head. A
    /// short answer is no offence: the peer is set aside for [`NOT_YET`], not banned.
    #[tokio::test]
    async fn a_partial_branch_answer_is_not_an_offence() {
        let mut f = apothem_follower("partial-branch", 3);
        let p = pid(1);
        connect(&mut f, p, 1);
        let fork = f.core.hist.read().hash_at(1).unwrap();
        let branch = chain(2, 5, fork, 4);
        f.on_branch_bodies(p, branch, Vec::new(), Vec::new()).await;
        assert!(aside(&f, p) <= NOT_YET);
        assert_eq!(f.core.head().0, 3);
    }

    /// a branch deeper than one body answer: each answer that adds bodies asks the rest, and the
    /// branch is adopted once its bodies reach above our head.
    #[tokio::test]
    async fn a_branch_deeper_than_one_body_answer_is_adopted() {
        let mut f = apothem_follower("deep-branch", 3);
        let p = pid(1);
        connect(&mut f, p, 1);
        let body = |b: &xone_net::eth::Block| BlockBody {
            transactions: b.transactions.clone(),
            uncles: b.uncles.clone(),
            withdrawals: None,
            epoch_proof: None,
        };
        let blocks = apothem_blocks(5);
        let branch: Vec<Header> = blocks[1..].iter().map(|b| b.header.clone()).collect();
        let first = vec![body(&blocks[1])];
        f.on_branch_bodies(p, branch.clone(), Vec::new(), first.clone())
            .await;
        assert_eq!(f.next_id, 1, "the rest of the branch was not asked");
        assert_eq!(aside(&f, p), Duration::ZERO);
        let rest: Vec<_> = blocks[2..].iter().map(body).collect();
        // not while a header batch of another peer imports on our chain
        f.batch = Some(BodyBatch::new(Vec::new(), pid(2)));
        f.on_branch_bodies(p, branch.clone(), first.clone(), rest.clone())
            .await;
        assert_eq!(f.core.head().0, 3);
        assert!(f.rested.contains_key(&p) && aside(&f, p) == Duration::ZERO);
        f.batch = None;
        f.on_branch_bodies(p, branch, first, rest).await;
        assert_eq!(f.core.head().0, 5, "the branch was not adopted");
    }

    /// two peers' fork searches open at once: the second branch, cut before the first was adopted, is adopted
    /// without dropping the blocks the first made ours; a branch whose start the first unwound only rests
    /// its peer; a body that does not match its header, or a branch over the byte cap, is refused.
    #[tokio::test]
    async fn branches_of_two_peers_adopt_one_after_the_other() {
        let mut f = apothem_follower("two-branches", 3);
        let (b, c, d) = (pid(1), pid(2), pid(3));
        for p in [b, c, d] {
            connect(&mut f, p, 1);
        }
        let blocks = apothem_blocks(6);
        let headers = |r: std::ops::Range<usize>| -> Vec<Header> {
            blocks[r].iter().map(|x| x.header.clone()).collect()
        };
        let bodies = |r: std::ops::Range<usize>| -> Vec<BlockBody> {
            blocks[r]
                .iter()
                .map(|x| BlockBody {
                    transactions: x.transactions.clone(),
                    uncles: x.uncles.clone(),
                    withdrawals: None,
                    epoch_proof: None,
                })
                .collect()
        };
        f.on_branch_bodies(b, headers(1..4), Vec::new(), bodies(1..4))
            .await;
        assert_eq!(f.core.head().0, 4);
        // a branch from a block that is no longer ours
        let mut stale = headers(4..6);
        stale[0].parent_hash = B256::repeat_byte(9);
        f.on_branch_bodies(d, stale, Vec::new(), bodies(4..6)).await;
        assert_eq!(f.core.head().0, 4);
        assert!(f.rested.contains_key(&d) && aside(&f, d) == Duration::ZERO);
        // c's branch was cut at block 1: blocks 2..=4 are ours now and are not dropped
        let cs: Vec<_> = blocks[1..5]
            .iter()
            .map(|x| (x.header.clone(), body_of(x)))
            .collect();
        assert_eq!(f.core.adopt(cs, now()).unwrap(), (0, 1));
        // a body that does not belong to its header
        let wrong = BlockBody {
            transactions: vec![],
            uncles: vec![blocks[0].header.clone()],
            withdrawals: None,
            epoch_proof: None,
        };
        f.on_branch_bodies(c, headers(1..6), Vec::new(), vec![wrong])
            .await;
        assert!(aside(&f, c) > NOT_YET);
        // bodies over the byte cap are not held
        let big = BlockBody {
            transactions: blocks[5].transactions.clone(),
            uncles: vec![blocks[0].header.clone(); BRANCH_BYTES / 500],
            withdrawals: None,
            epoch_proof: None,
        };
        let mut hs = headers(5..6);
        hs[0].uncle_hash = keccak256(alloy_rlp::encode(&big.uncles));
        f.on_branch_bodies(d, hs, Vec::new(), vec![big]).await;
        assert!(aside(&f, d) > Duration::ZERO && aside(&f, d) <= NOT_YET);
    }

    /// The byte cap is one budget for the branches of all peers. A body under the cap alone is
    /// not held while another peer's open branch already holds most of it.
    #[tokio::test]
    async fn branches_of_all_peers_share_one_byte_budget() {
        let mut f = apothem_follower("branch-budget", 2);
        let (b, c) = (pid(1), pid(2));
        for p in [b, c] {
            connect(&mut f, p, 1);
        }
        let blocks = apothem_blocks(4);
        let half = |i: usize| {
            let body = BlockBody {
                transactions: blocks[i].transactions.clone(),
                uncles: vec![blocks[0].header.clone(); BRANCH_BYTES / 2 / 500],
                withdrawals: None,
                epoch_proof: None,
            };
            let mut h = blocks[i].header.clone();
            h.uncle_hash = keccak256(alloy_rlp::encode(&body.uncles));
            (h, body)
        };
        let (hb, bb) = half(1);
        let (hc, bc) = half(2);
        assert!(Follower::body_bytes(std::slice::from_ref(&bc)) < BRANCH_BYTES);
        pending(
            &mut f,
            b,
            Stage::Branch(vec![hb, blocks[2].header.clone()], vec![bb]),
        );
        f.on_branch_bodies(c, vec![hc, blocks[3].header.clone()], Vec::new(), vec![bc])
            .await;
        assert!(aside(&f, c) > Duration::ZERO && aside(&f, c) <= NOT_YET);
    }

    /// a peer's open fork search (its pages or its branch bodies) does not hold the header poll: another
    /// peer is polled from our head.
    #[tokio::test]
    async fn an_open_fork_search_does_not_hold_the_header_poll() {
        let mut f = apothem_follower("fork-poll", 1);
        let (forker, other) = (pid(1), pid(2));
        connect(&mut f, forker, u64::MAX);
        connect(&mut f, other, 1);
        pending(&mut f, forker, Stage::Fork(Vec::new()));
        f.kick();
        assert_eq!(f.next_id, 1, "no header poll while a fork search was open");
        pending(&mut f, forker, Stage::Branch(Vec::new(), Vec::new()));
        f.kick();
        assert_eq!(f.next_id, 2, "no header poll while a branch was fetched");
    }

    /// the fork search asks one page from our committed block. A page that is all ours and ends
    /// at our head is the "not yet" case and asks nothing. A run that does not pass our head (all ours, or a
    /// fork that ends at our head) is joined with the next page, asked from its last header, until the branch
    /// passes our head; a next page that does not start with that header (a peer that reorged between the pages)
    /// only rests the peer.
    #[tokio::test]
    async fn a_fork_page_below_our_head_asks_the_next_page() {
        let mut f = apothem_follower("fork-page", 4);
        let p = pid(1);
        connect(&mut f, p, 1);
        let ours = |f: &Follower, n: std::ops::RangeInclusive<u64>| -> Vec<Header> {
            let h = f.core.hist.read();
            n.map(|i| h.header_at(i).unwrap().into_owned()).collect()
        };
        let to_head = ours(&f, 0..=4);
        f.on_fork_headers(p, to_head);
        assert_eq!(f.next_id, 0);
        // that answer only rested the peer; it is still asked
        assert!(f.rested.contains_key(&p) && aside(&f, p) == Duration::ZERO);
        // all ours, below our head: the next page
        let page = ours(&f, 0..=2);
        f.on_fork_headers(p, page.clone());
        assert_eq!(f.next_id, 1, "no next page was asked");
        // (the test peer has no connection, so the open request is set by hand)
        pending(&mut f, p, Stage::Fork(page.clone()));
        // a fork that ends at our head: the next page from the fork's last header
        let mut second = ours(&f, 2..=3);
        let fork = chain(4, 2, second[1].hash(), 9);
        second.push(fork[0].clone());
        f.on_fork_headers(p, second.clone());
        assert_eq!(
            f.next_id, 2,
            "a fork that ends at our head was not followed"
        );
        let mut joined = page.clone();
        joined.extend(second.into_iter().skip(1));
        pending(&mut f, p, Stage::Fork(joined.clone()));
        // the branch passes our head: its bodies are asked
        f.on_fork_headers(p, fork);
        assert_eq!(f.next_id, 3, "the joined branch was not fetched");
        assert_eq!(aside(&f, p), Duration::ZERO);
        // a next page that does not start with the last joined header: the peer reorged between the pages (it
        // held a sibling of our head and took our head). Only rested, the search starts again on the next poll
        let mut sibling = ours(&f, 0..=3);
        sibling.push(chain(4, 1, sibling[3].hash(), 7).remove(0));
        pending(&mut f, p, Stage::Fork(sibling));
        f.on_fork_headers(p, ours(&f, 4..=4));
        assert_eq!(f.next_id, 3, "a page from another block was followed");
        assert!(!f.inflights.contains_key(&p));
        assert!(f.rested.contains_key(&p) && aside(&f, p) == Duration::ZERO);
        pending(&mut f, p, Stage::Fork(page));
        f.on_fork_headers(p, ours(&f, 1..=3));
        assert_eq!(f.next_id, 3);
        assert_eq!(aside(&f, p), Duration::ZERO);
    }

    /// /148: claims raise `highest` (eth_syncing) but never the producer gate.
    #[test]
    fn claims_do_not_close_the_producer_gate() {
        let p = Progress::default();
        p.highest
            .store(100 + MAX_CORROBORATED_AHEAD, Ordering::Relaxed);
        p.proven.store(100, Ordering::Relaxed);
        assert!(!p.ahead_of(100));
        p.proven.store(101, Ordering::Relaxed);
        assert!(p.ahead_of(100));
    }

    /// a highest-rank peer that advertises an unknown head and answers the fork request with our
    /// own chain proves nothing; it is only rested so `best()` reaches the next peer. A bad answer is banned.
    #[test]
    fn a_fork_answer_of_our_own_chain_is_only_lag() {
        let ours = chain(100, 4, B256::repeat_byte(7), 0);
        let lookup = |n: u64| ours.iter().find(|h| h.number == n).map(Header::hash);
        let echo = branch_start(&ours, lookup, 103).unwrap_err();
        assert_eq!(echo, "no branch: every header is ours");
        assert!(fork_lag(echo));
        let mut sibling = ours[..3].to_vec();
        sibling.extend(chain(103, 1, ours[2].hash(), 2));
        let side = branch_start(&sibling, lookup, 103).unwrap_err();
        assert_eq!(side, "the branch does not end above our head");
        assert!(fork_lag(side));
        let foreign = chain(100, 6, B256::repeat_byte(9), 3);
        assert!(!fork_lag(branch_start(&foreign, lookup, 103).unwrap_err()));
    }

    /// A follower on a fresh Hoodi core (head = genesis) with no connections: every send fails, so the tests
    /// drive the handlers directly and read the state they leave.
    fn follower(tag: &str) -> Follower {
        let net = xone_chainspec::EthereumNetwork::Hoodi;
        let dir = std::env::temp_dir().join(format!("xone-follower-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let core = Arc::new(
            Core::open(
                net.spec().unwrap(),
                &net.genesis().unwrap(),
                &dir.join("xone"),
                0,
            )
            .unwrap(),
        );
        let pool = Arc::new(PoolShared::new(core.clone()).unwrap());
        let key = secp256k1::SecretKey::from_secret_bytes([4u8; 32]).unwrap();
        let peers = Peers::new(xone_net::peers::Config::new("t", 1, B256::ZERO), key).0;
        Follower {
            snap: mpsc::channel(1).0,
            core,
            peers,
            pool,
            progress: Arc::new(Progress::default()),
            known: HashMap::new(),
            banned: HashMap::new(),
            rested: HashMap::new(),
            started: Instant::now(),
            bad_txs: HashMap::new(),
            next_id: 0,
            avail: super::super::custody::Availability::default(),
            ann: Announced::default(),
            blob_sidecars: BlobSidecars::default(),
            #[cfg(feature = "pq-devnet")]
            pq: None,
            #[cfg(feature = "pq-devnet")]
            pq_p0_sampled_head: None,
            #[cfg(feature = "pq-devnet")]
            pq_streamed_head: None,
            #[cfg(feature = "pq-devnet")]
            pq_epoch_keys_root_cache: std::collections::BTreeMap::new(),
            #[cfg(feature = "pq-devnet")]
            pq_epoch_roster_size_cache: std::collections::BTreeMap::new(),
            #[cfg(feature = "pq-devnet")]
            pq_hist: None,
            #[cfg(feature = "pq-devnet")]
            pq_hist_next: 0,
            #[cfg(feature = "pq-devnet")]
            pq_hist_committed: std::collections::BTreeMap::new(),
            #[cfg(feature = "pq-devnet")]
            pq_hist_v06_hash: std::collections::BTreeMap::new(),
            #[cfg(feature = "pq-devnet")]
            pq_hist_tried: std::collections::BTreeSet::new(),
            #[cfg(feature = "pq-devnet")]
            pq_hist_cov_epoch: 0,
            #[cfg(feature = "pq-devnet")]
            pq_hist_reads: 0,
            #[cfg(feature = "pq-devnet")]
            epoch_prover: None,
            #[cfg(feature = "pq-devnet")]
            epoch_attestation_signer: None,
            #[cfg(feature = "pq-devnet")]
            epoch_attestations: Default::default(),
            #[cfg(feature = "pq-devnet")]
            epoch_attested: std::collections::BTreeSet::new(),
            #[cfg(feature = "pq-devnet")]
            epoch_proved_or_queued: std::collections::BTreeSet::new(),
            #[cfg(feature = "pq-devnet")]
            pq_sync_refs: std::collections::VecDeque::new(),
            #[cfg(feature = "pq-devnet")]
            pq_fetched_certs: std::collections::BTreeMap::new(),
            #[cfg(feature = "pq-devnet")]
            pq_fetched_cert_order: std::collections::VecDeque::new(),
            pending_cell_replies: PendingCellReplies::default(),
            tx_reqs: TxRequests::default(),
            inflights: HashMap::new(),
            batch: None,
            bft: None,
            gate: Default::default(),
            stop_at: None,
            halt: Default::default(),
            txs: TxIntake::default(),
            ingress: Default::default(),
            wants: BlockWants::default(),
            mark: Mark::default(),
            bft_dropped: 0,
            bft_ahead: 0,
            bft_rate: BftRate::default(),
            #[cfg(feature = "pq-devnet")]
            tc_rate: BftRate::default(),
            #[cfg(feature = "pq-devnet")]
            att_failed: BftRate::default(),
            deferred: Vec::new(),
            sibling_asks: Default::default(),
            sibling_relays: Default::default(),
            future: FutureQueue::default(),
            #[cfg(feature = "pq-devnet")]
            sidecar_wait: SidecarWait::default(),
            clock: now,
        }
    }

    fn meet(f: &mut Follower, p: PeerId, rank: u64) {
        let peer = Peer {
            version: 100,
            rank,
            head: B256::repeat_byte(0xee),
            shown: B256::repeat_byte(0xee),
            cap: PeerCap::default(),
        };
        f.known.insert(p, peer);
    }

    // review: a fork echo only rests its sender. Its deferred sibling want, its claims and its
    /// place as the last resort of `best()` stay; a bad fork answer is still a ban.
    #[test]
    fn a_fork_echo_rests_the_peer_and_keeps_its_wants() {
        let mut f = follower("echo");
        let (a, b) = (pid(1), pid(2));
        meet(&mut f, a, 10);
        meet(&mut f, b, 5);
        f.mark_claim(a, 7);
        let want = Want {
            peer: a,
            hash: B256::repeat_byte(0x55),
            number: 1,
        };
        f.deferred.push(want);
        let genesis = f.core.hist.read().tip().header.clone();
        f.on_fork_headers(a, vec![genesis]);
        assert!(f.banned.is_empty(), "lag is not a ban");
        assert_eq!(
            f.best(),
            Some(b),
            "the echoing top peer is polled after the others"
        );
        assert_eq!(f.mark.claims.get(&a), Some(&7), "lag keeps the claims");
        assert_eq!(
            f.take_deferred().map(|w| w.peer),
            Some(a),
            "the sibling want survives"
        );
        // the only peer left is still polled every tick
        f.known.remove(&b);
        assert_eq!(f.best(), Some(a));
        // a fork answer that is not ours at all is a ban
        f.on_fork_headers(a, chain(0, 3, B256::repeat_byte(9), 3));
        assert!(f.banned.contains_key(&a));
        assert_eq!(f.best(), None);
    }

    // review: a linked header run raises `proven` (not the monotonic `verified`), and the live batch
    /// keeps it raised after its header peer leaves, until the batch ends.
    #[test]
    fn a_live_batch_holds_proven_after_its_header_peer_leaves() {
        let mut f = follower("batch");
        let a = pid(1);
        meet(&mut f, a, 10);
        let genesis = f.core.hist.read().tip().header.clone();
        let mut run = vec![genesis.clone()];
        run.extend(chain(1, 5, genesis.hash(), 1));
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(f.on_headers(a, genesis.hash(), run));
        assert!(f.batch.is_some());
        assert_eq!(f.mark.verified, 0, "linkage is not a seal check");
        assert_eq!(f.progress.proven.load(Ordering::Relaxed), 5);
        f.ban(a, "body timeout");
        assert_eq!(
            f.progress.proven.load(Ordering::Relaxed),
            5,
            "the batch is still live"
        );
        f.batch = None;
        f.publish_mark();
        assert_eq!(f.progress.proven.load(Ordering::Relaxed), 0);
    }

    /// One step of a peer script for [`peer_scripts_never_steer_the_producer_gate`].
    #[derive(Debug, Clone)]
    enum Step {
        /// an announcement (NewBlockHashes, NewBlock, BlockRangeUpdate, a vote): any number
        Claim(u8, u64),
        /// the top of a linked header run the peer served
        Linked(u8, u64),
        /// a block we imported
        Verified(u64),
        /// a live body batch with this many headers above genesis
        Batch(u8, u64),
        /// the batch ends (all bodies in, or abandoned)
        EndBatch,
        /// the peer is banned or set aside
        Ban(u8),
    }

    fn step() -> impl proptest::strategy::Strategy<Value = Step> {
        use proptest::prelude::*;
        let peer = 0u8..4;
        let n = prop_oneof![
            0u64..64,
            (MAX_AHEAD - 2)..(MAX_AHEAD + 2),
            (MAX_CORROBORATED_AHEAD - 2)..(MAX_CORROBORATED_AHEAD + 2),
            Just(u64::MAX),
            any::<u64>(),
        ];
        prop_oneof![
            4 => (peer.clone(), n).prop_map(|(p, n)| Step::Claim(p, n)),
            2 => (peer.clone(), 0u64..64).prop_map(|(p, n)| Step::Linked(p, n)),
            1 => (0u64..64).prop_map(Step::Verified),
            1 => (peer.clone(), 1u64..24).prop_map(|(p, n)| Step::Batch(p, n)),
            1 => Just(Step::EndBatch),
            2 => peer.prop_map(Step::Ban),
        ]
    }

    /// P7: whatever peers announce, the producer's gate (`proven`, [`Progress::ahead_of`]) moves only with
    /// headers: our imports, a linked run while its peer stays, and a live batch until it ends, even after its
    /// header peer leaves. `highest` (eth_syncing) may carry claims, but one peer stays within
    /// `head + MAX_AHEAD`, any number of peers within `head + MAX_CORROBORATED_AHEAD`, and a banned peer's
    /// claims leave with it.
    #[test]
    fn peer_scripts_never_steer_the_producer_gate() {
        use proptest::test_runner::{Config, TestRunner};
        let f = std::cell::RefCell::new(follower("p7"));
        let head = f.borrow().core.head().0;
        let mut runner = TestRunner::new(Config::with_cases(1_000));
        runner
            .run(&proptest::collection::vec(step(), 1..40), |script| {
                let f = &mut *f.borrow_mut();
                f.mark = Mark::default();
                f.batch = None;
                f.banned.clear();
                f.publish_mark();
                // the model: what headers prove, per live peer
                let mut verified = 0u64;
                let mut linked: HashMap<PeerId, u64> = HashMap::new();
                let mut claimed: HashSet<PeerId> = HashSet::new();
                let mut batch = 0u64;
                for s in script {
                    match s {
                        Step::Claim(p, n) => {
                            f.mark_claim(pid(p + 1), n);
                            claimed.insert(pid(p + 1));
                        }
                        Step::Linked(p, n) => {
                            f.mark_linked(pid(p + 1), n);
                            let l = linked.entry(pid(p + 1)).or_default();
                            *l = (*l).max(n);
                        }
                        Step::Verified(n) => {
                            f.mark_verified(n);
                            verified = verified.max(n);
                        }
                        Step::Batch(p, n) => {
                            f.batch = Some(BodyBatch::new(chain(1, n, B256::ZERO, 0), pid(p + 1)));
                            f.publish_mark();
                            batch = n;
                        }
                        Step::EndBatch => {
                            f.batch = None;
                            f.publish_mark();
                            batch = 0;
                        }
                        Step::Ban(p) => {
                            f.ban(pid(p + 1), "p7 script");
                            linked.remove(&pid(p + 1));
                            claimed.remove(&pid(p + 1));
                        }
                    }
                    let proven = linked.values().copied().fold(verified.max(batch), u64::max);
                    let got = f.progress.proven.load(Ordering::Relaxed);
                    proptest::prop_assert_eq!(got, proven, "proven follows headers only");
                    proptest::prop_assert_eq!(f.progress.ahead_of(head), proven > head);
                    let highest = f.progress.highest.load(Ordering::Relaxed);
                    proptest::prop_assert!(highest >= proven);
                    let bound = match claimed.len() {
                        0 => proven,
                        1 => proven.max(head + MAX_AHEAD),
                        _ => proven.max(head + MAX_CORROBORATED_AHEAD),
                    };
                    proptest::prop_assert!(highest <= bound, "highest {highest} over {bound}");
                }
                Ok(())
            })
            .unwrap();
    }

    /// P7: bans never shorten and do expire. Over any mix of bans, short set-asides, rests and
    /// expiries, a peer's set-aside end only moves later until it expires, `best()` never picks a peer that is
    /// still set aside, and it picks someone whenever a known peer is free.
    #[test]
    fn bans_never_shorten_and_expire() {
        use proptest::prelude::*;
        use proptest::test_runner::{Config, TestRunner};
        let f = std::cell::RefCell::new(follower("p7-bans"));
        let mut runner = TestRunner::new(Config::with_cases(1_000));
        let op = (0u8..4, 0u8..4);
        runner
            .run(&proptest::collection::vec(op, 1..40), |script| {
                let f = &mut *f.borrow_mut();
                f.banned.clear();
                f.rested.clear();
                f.known.clear();
                for i in 0..4u8 {
                    meet(f, pid(i + 1), u64::from(i));
                }
                for (p, what) in script {
                    let p = pid(p + 1);
                    let before = f.banned.get(&p).copied();
                    match what {
                        0 => f.ban(p, "p7 ban"),
                        1 => f.set_aside(p, "p7 lag", NOT_YET),
                        2 => f.rest(p),
                        _ => {
                            // the set-aside runs out
                            if let Some(t) = f.banned.get_mut(&p) {
                                *t = Instant::now() - Duration::from_millis(1);
                            }
                            continue_check(f)?;
                            continue;
                        }
                    }
                    if let (Some(b), Some(a)) = (before, f.banned.get(&p)) {
                        prop_assert!(*a >= b, "a set-aside never ends sooner");
                    }
                    continue_check(f)?;
                }
                Ok(())
            })
            .unwrap();

        fn continue_check(f: &Follower) -> Result<(), proptest::test_runner::TestCaseError> {
            let now = Instant::now();
            let free: Vec<PeerId> = f
                .known
                .keys()
                .filter(|id| f.banned.get(*id).is_none_or(|u| *u <= now))
                .copied()
                .collect();
            match f.best() {
                Some(b) => {
                    proptest::prop_assert!(free.contains(&b), "best() picked a peer set aside")
                }
                None => proptest::prop_assert!(free.is_empty(), "a free peer is never skipped"),
            }
            // a peer set aside to be polled last (an echo) never beats one that is not
            let fresh = |id: &PeerId| f.rested.get(id).is_none_or(|u| *u <= now);
            if let Some(b) = f.best() {
                proptest::prop_assert!(
                    fresh(&b) || !free.iter().any(fresh),
                    "best() picked a rested peer over a fresh one"
                );
            }
            Ok(())
        }
    }

    /// P7: over any script of bans, expiries and asks, `ask` builds no request for a
    /// peer that is still set aside, and builds exactly one for a free peer with none open.
    #[test]
    fn an_ask_never_goes_to_a_peer_that_is_set_aside() {
        use proptest::prelude::*;
        use proptest::test_runner::{Config, TestRunner};
        let f = std::cell::RefCell::new(apothem_follower("p7-ask", 0));
        let mut runner = TestRunner::new(Config::with_cases(300));
        runner
            .run(
                &proptest::collection::vec((0u8..3, 0u8..3), 1..30),
                |script| {
                    let f = &mut *f.borrow_mut();
                    f.banned.clear();
                    f.inflights.clear();
                    for (p, what) in script {
                        let p = pid(p + 1);
                        connect(f, p, 1);
                        match what {
                            0 => f.ban(p, "p7 ask"),
                            1 => {
                                if let Some(t) = f.banned.get_mut(&p) {
                                    *t = Instant::now() - Duration::from_millis(1);
                                }
                            }
                            _ => {
                                let set_aside =
                                    f.banned.get(&p).is_some_and(|t| *t > Instant::now());
                                let open = f.inflights.contains_key(&p);
                                let before = f.next_id;
                                f.ask(
                                    p,
                                    Origin::Hash(B256::repeat_byte(7)),
                                    Stage::Headers(B256::ZERO),
                                );
                                let built = f.next_id - before;
                                prop_assert_eq!(
                                    built,
                                    u64::from(!set_aside && !open),
                                    "ask built {} requests",
                                    built
                                );
                            }
                        }
                    }
                    Ok(())
                },
            )
            .unwrap();
    }

    /// P7: the header poll waits for a body request, a sibling request and a poll from a block
    /// we hold, and for nothing else: not for a by-hash ask of an unknown block, a fork search or its branch
    /// bodies. Whatever mix is open, `kick` polls exactly when none of the first three is.
    #[test]
    fn the_header_poll_waits_only_for_the_requests_that_hold_it() {
        use proptest::prelude::*;
        use proptest::test_runner::{Config, TestRunner};
        let f = std::cell::RefCell::new(apothem_follower("p7-poll", 1));
        let mut runner = TestRunner::new(Config::with_cases(300));
        runner
            .run(&proptest::collection::vec(0u8..7, 0..4), |open| {
                let f = &mut *f.borrow_mut();
                f.banned.clear();
                f.rested.clear();
                f.inflights.clear();
                f.deferred.clear();
                let head = f.core.head().1;
                let mut held = false;
                for (i, k) in open.into_iter().enumerate() {
                    let p = pid(i as u8 + 1);
                    connect(f, p, 1);
                    let stage = match k {
                        0 => Stage::Headers(B256::repeat_byte(0x55)),
                        1 => Stage::Headers(head),
                        2 => Stage::Headers(f.core.hist.read().hash_at(0).unwrap()),
                        3 => Stage::Fork(Vec::new()),
                        4 => Stage::Branch(Vec::new(), Vec::new()),
                        5 => Stage::Bodies(0),
                        _ => Stage::Sibling(Box::default()),
                    };
                    held |= matches!(k, 1 | 2 | 5 | 6);
                    pending(f, p, stage);
                }
                let free = pid(9);
                connect(f, free, 1);
                let before = f.next_id;
                f.kick();
                prop_assert_eq!(f.next_id - before, u64::from(!held), "held {}", held);
                Ok(())
            })
            .unwrap();
    }

    /// P7: a fork page that does not start with the last header joined so far (a peer
    /// that reorged between the pages), or adds nothing to it, asks nothing and is no offence: the peer is
    /// rested, never set aside, whatever the pages are.
    #[test]
    fn a_fork_page_off_the_joined_run_only_rests_the_peer() {
        use proptest::prelude::*;
        use proptest::test_runner::{Config, TestRunner};
        let f = std::cell::RefCell::new(apothem_follower("p7-fork", 4));
        let mut runner = TestRunner::new(Config::with_cases(300));
        runner
            .run(
                &(0u64..4, 0u64..5, 0u64..5, any::<u8>()),
                |(k, a, b, salt)| {
                    let f = &mut *f.borrow_mut();
                    f.banned.clear();
                    f.rested.clear();
                    f.inflights.clear();
                    let p = pid(1);
                    connect(f, p, 1);
                    let ours = |lo: u64, hi: u64| -> Vec<Header> {
                        let h = f.core.hist.read();
                        (lo..=hi)
                            .map(|i| h.header_at(i).unwrap().into_owned())
                            .collect()
                    };
                    let joined = ours(0, k);
                    let page = if salt % 2 == 0 {
                        let (lo, hi) = (a.min(b), a.max(b));
                        ours(lo, hi)
                    } else {
                        // a sibling run: its first header is not ours
                        chain(a, b + 1, B256::repeat_byte(salt), salt)
                    };
                    let links = page.first().map(Header::hash)
                        == Some(joined[joined.len() - 1].hash())
                        && page.len() >= 2;
                    pending(f, p, Stage::Fork(joined));
                    let before = f.next_id;
                    f.on_fork_headers(p, page);
                    if !links {
                        prop_assert_eq!(f.next_id, before, "a page off the run was followed");
                        prop_assert_eq!(
                            aside(f, p),
                            Duration::ZERO,
                            "an honest reorg was set aside"
                        );
                        prop_assert!(f.rested.contains_key(&p));
                    }
                    Ok(())
                },
            )
            .unwrap();
    }

    /// P7: a peer of any rank serves a linked run of forged headers of any length, and any
    /// number of honest peers answer the body asks empty. A run longer than a request is refused and its
    /// supplier set aside at once. A shorter run starts a batch; the honest peers are only rested
    /// ([`NOT_YET`]), the batch goes after [`MAX_BODY_PEERS`] empty answers and then the supplier, and no
    /// earlier.
    #[test]
    fn one_forged_header_run_wedges_no_batch_and_blames_no_honest_peer() {
        use proptest::prelude::*;
        use proptest::test_runner::{Config, TestRunner};
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let f = std::cell::RefCell::new(apothem_follower("p7-forged", 0));
        let mut runner = TestRunner::new(Config::with_cases(200));
        runner
            .run(
                &(
                    prop_oneof![1u64..20, (MAX_HEADERS_SERVE - 3)..(MAX_HEADERS_SERVE + 2)],
                    0usize..(2 * MAX_BODY_PEERS),
                ),
                |(n, honest)| {
                    let f = &mut *f.borrow_mut();
                    f.banned.clear();
                    f.rested.clear();
                    f.inflights.clear();
                    f.known.clear();
                    f.batch = None;
                    let genesis = f.core.hist.read().tip().header.clone();
                    let gh = genesis.hash();
                    let forger = pid(1);
                    connect(f, forger, u64::MAX);
                    let mut run = vec![genesis];
                    run.extend(chain(1, n, gh, 9));
                    let too_long = run.len() as u64 > MAX_HEADERS_SERVE;
                    rt.block_on(f.on_headers(forger, gh, run));
                    if too_long {
                        prop_assert!(f.batch.is_none());
                        prop_assert!(aside(f, forger) > NOT_YET);
                        return Ok(());
                    }
                    prop_assert_eq!(f.batch.as_ref().map(|b| b.supplier), Some(forger));
                    for i in 0..honest {
                        let p = pid(2 + i as u8);
                        connect(f, p, 1);
                        pending(f, p, Stage::Bodies(0));
                        rt.block_on(f.on_bodies(p, vec![]));
                        prop_assert!(aside(f, p) <= NOT_YET, "honest peer {} was banned", i);
                        prop_assert_eq!(f.batch.is_none(), i + 1 >= MAX_BODY_PEERS);
                    }
                    prop_assert_eq!(aside(f, forger) > NOT_YET, honest >= MAX_BODY_PEERS);
                    Ok(())
                },
            )
            .unwrap();
    }

    /// P7: over any script of job asks and job ends of up to three peers, `try_spawn` admits a
    /// job exactly when its peer holds fewer than [`SERVE_PER_PEER`] jobs, so no peer holds more and a flood
    /// of one peer leaves the others served.
    #[test]
    fn a_peer_never_holds_more_than_its_share_of_serving_jobs() {
        use proptest::prelude::*;
        use proptest::test_runner::{Config, TestRunner};
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let mut runner = TestRunner::new(Config::with_cases(200));
        runner
            .run(
                &proptest::collection::vec((0u8..3, 0u8..4), 1..80),
                |script| {
                    rt.block_on(async {
                        let mut jobs = ServeJobs::new(SERVING + SERVE_QUEUE);
                        let mut held: HashMap<u8, Vec<tokio::sync::oneshot::Sender<()>>> =
                            HashMap::new();
                        for (p, what) in script {
                            let ask = what != 0;
                            let mine = held.entry(p).or_default();
                            if ask {
                                let (tx, rx) = tokio::sync::oneshot::channel::<()>();
                                let before = mine.len();
                                let ok = jobs.try_spawn(pid(p), || async move {
                                    let _ = rx.await;
                                });
                                prop_assert_eq!(
                                    ok,
                                    before < SERVE_PER_PEER,
                                    "peer {} holds {}",
                                    p,
                                    before
                                );
                                if ok {
                                    mine.push(tx);
                                }
                            } else if let Some(tx) = mine.pop() {
                                let _ = tx.send(());
                                for _ in 0..4 {
                                    tokio::task::yield_now().await;
                                }
                            }
                        }
                        Ok(())
                    })
                },
            )
            .unwrap();
    }

    /// P7: a peer's branch that leaves our chain at any block and passes our head, served in
    /// pages of any size, is followed page by page until its bodies are asked: every page asks the next
    /// request and no page sets the peer aside, however deep the fork is below the page size.
    #[test]
    fn a_branch_deeper_than_a_page_is_followed_to_its_bodies() {
        use proptest::prelude::*;
        use proptest::test_runner::{Config, TestRunner};
        let f = std::cell::RefCell::new(apothem_follower("p7-deep-fork", 4));
        let mut runner = TestRunner::new(Config::with_cases(300));
        runner
            .run(&(0u64..4, 2usize..6, any::<u8>()), |(k, page, salt)| {
                let f = &mut *f.borrow_mut();
                f.banned.clear();
                f.rested.clear();
                f.inflights.clear();
                let p = pid(1);
                connect(f, p, 1);
                let (head, mut theirs) = {
                    let h = f.core.hist.read();
                    let ours: Vec<Header> = (0..=k)
                        .map(|i| h.header_at(i).unwrap().into_owned())
                        .collect();
                    (h.tip().header.number, ours)
                };
                // the fork leaves our block `k` and ends two blocks above our head
                let tip = theirs[theirs.len() - 1].hash();
                theirs.extend(chain(k + 1, head + 2 - k, tip, salt | 1));
                let mut joined: Vec<Header> = Vec::new();
                let mut at = 0usize;
                loop {
                    let end = (at + page).min(theirs.len());
                    let before = f.next_id;
                    if joined.is_empty() {
                        f.on_fork_headers(p, theirs[at..end].to_vec());
                        joined = theirs[at..end].to_vec();
                    } else {
                        pending(f, p, Stage::Fork(joined.clone()));
                        f.on_fork_headers(p, theirs[at..end].to_vec());
                        joined.extend(theirs[at + 1..end].iter().cloned());
                    }
                    prop_assert_eq!(
                        f.next_id,
                        before + 1,
                        "page ending at {} asked nothing",
                        end
                    );
                    prop_assert_eq!(aside(f, p), Duration::ZERO);
                    if joined[joined.len() - 1].number > head {
                        return Ok(());
                    }
                    at = end - 1;
                }
            })
            .unwrap();
    }

    /// P7: a branch whose first header fails its rules is refused before any of our blocks
    /// is unwound. Over any fork point and any change of the first header, the head, every canonical hash
    /// and the pool's touched set (an unwind resets it) are as they were.
    #[test]
    fn a_branch_with_a_bad_first_header_leaves_our_chain_alone() {
        use proptest::prelude::*;
        use proptest::test_runner::{Config, TestRunner};
        let f = std::cell::RefCell::new(apothem_follower("p7-adopt", 4));
        let blocks = apothem_blocks(4);
        let mut runner = TestRunner::new(Config::with_cases(60));
        runner
            .run(&(0usize..3, 0u8..4, 1u64..200), |(k, field, d)| {
                let f = &mut *f.borrow_mut();
                // block k + 2 on block k + 1: a sibling of block k + 2 that is not ours
                let (b, parent) = (&blocks[k + 1], &blocks[k]);
                let mut forged = b.header.clone();
                match field {
                    0 => forged.timestamp += d,
                    1 => forged.gas_limit += d,
                    2 => forged.coinbase = alloy_primitives::Address::repeat_byte(d as u8),
                    _ => forged.mix_digest = B256::repeat_byte(d as u8),
                }
                prop_assert_eq!(forged.parent_hash, parent.header.hash());
                // linked children up to a block above our head, so the branch is long enough to be tried
                let mut run = vec![(forged.clone(), body_of(b))];
                while run[run.len() - 1].0.number <= 4 {
                    let last = &run[run.len() - 1].0;
                    let mut child = last.clone();
                    child.number += 1;
                    child.parent_hash = last.hash();
                    run.push((child, body_of(b)));
                }
                let before: Vec<_> = {
                    let h = f.core.hist.read();
                    (0..=4).map(|i| h.hash_at(i)).collect()
                };
                let head = f.core.head();
                let _ = f.core.take_touched();
                let r = f.core.adopt(run, now());
                prop_assert!(r.is_err(), "a forged first header was adopted");
                prop_assert_eq!(f.core.head(), head);
                let after: Vec<_> = {
                    let h = f.core.hist.read();
                    (0..=4).map(|i| h.hash_at(i)).collect()
                };
                prop_assert_eq!(after, before, "our blocks were unwound");
                prop_assert!(
                    f.core.take_touched().is_some(),
                    "our blocks were unwound for a bad first header: {r:?}"
                );
                Ok(())
            })
            .unwrap();
    }

    /// P7: over any script of parks and clock ticks, the future queue hands a block out at most
    /// once and only when its time has come above the head, and a block it kept is handed out, never lost, once
    /// the clock reaches it (the queue is not full here; the bound is the example test's).
    #[test]
    fn the_future_queue_keeps_what_it_accepts_and_hands_it_out_once() {
        use proptest::prelude::*;
        use proptest::test_runner::{Config, TestRunner};
        let mut runner = TestRunner::new(Config::with_cases(1_000));
        runner
            .run(
                &proptest::collection::vec((0u64..8, 90u64..140, any::<bool>()), 1..30),
                |script| {
                    let (head, mut now) = (5u64, 100u64);
                    let mut q = FutureQueue::default();
                    let mut kept: HashSet<(u64, u64)> = HashSet::new();
                    let mut out: HashSet<(u64, u64)> = HashSet::new();
                    for (n, t, tick) in script {
                        if tick {
                            now += t % 7;
                            for p in q.take_due(now, head) {
                                let k = (p.header.number, p.header.timestamp);
                                prop_assert!(k.1 <= now && k.0 > head);
                                prop_assert!(out.insert(k), "block {:?} handed out twice", k);
                                prop_assert!(kept.remove(&k), "block {:?} was never kept", k);
                            }
                        } else if q.park(now, head, parked(head + 1 + n, t)) {
                            prop_assert!(t <= now + FUTURE_WINDOW);
                            kept.insert((head + 1 + n, t));
                            out.remove(&(head + 1 + n, t));
                        }
                    }
                    for p in q.take_due(u64::MAX, head) {
                        prop_assert!(kept.remove(&(p.header.number, p.header.timestamp)));
                    }
                    prop_assert!(kept.is_empty(), "kept blocks were lost: {:?}", kept);
                    Ok(())
                },
            )
            .unwrap();
    }

    /// P7: whatever the open deadlines are, an import of any length moves every one of them
    /// by that length and by no more: no request is timed out for the time our import took, and none is
    /// reset to a full timeout (a silent peer's request would then stay open for ever).
    #[test]
    fn an_import_moves_every_open_deadline_by_its_own_length() {
        use proptest::prelude::*;
        use proptest::test_runner::{Config, TestRunner};
        let f = std::cell::RefCell::new(apothem_follower("p7-deadline", 0));
        let mut runner = TestRunner::new(Config::with_cases(300));
        runner
            .run(
                &(proptest::collection::vec(0u64..20_000, 0..5), 0u64..30_000),
                |(offsets, import_ms)| {
                    let f = &mut *f.borrow_mut();
                    f.inflights.clear();
                    let base = Instant::now();
                    for (i, o) in offsets.iter().enumerate() {
                        let p = pid(i as u8 + 1);
                        pending(f, p, Stage::Bodies(0));
                        f.inflights.get_mut(&p).unwrap().deadline =
                            base + Duration::from_millis(*o);
                    }
                    let took = Duration::from_millis(import_ms);
                    f.extend_deadlines(Instant::now() - took);
                    for (i, o) in offsets.iter().enumerate() {
                        let moved = f.inflights[&pid(i as u8 + 1)].deadline
                            - (base + Duration::from_millis(*o));
                        prop_assert!(moved >= took, "moved {moved:?} for an import of {took:?}");
                        prop_assert!(
                            moved < took + Duration::from_secs(2),
                            "moved {moved:?} for an import of {took:?}"
                        );
                    }
                    Ok(())
                },
            )
            .unwrap();
    }

    /// P7: a delivery the pool refuses, of any bytes, takes no first-sender slot, and the
    /// refusal is counted against its sender.
    #[test]
    fn junk_deliveries_never_take_a_first_sender_slot() {
        use proptest::prelude::*;
        use proptest::test_runner::{Config, TestRunner};
        let dir = std::env::temp_dir().join(format!("xone-node-p7-junk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let net = xone_chainspec::Network::Apothem;
        let core = Arc::new(
            Core::open(net.spec(), &net.genesis().unwrap(), &dir.join("xone"), 0).unwrap(),
        );
        let rt = tokio::runtime::Runtime::new().unwrap();
        let _in_rt = rt.enter();
        let f = std::cell::RefCell::new(Follower::for_test(core));
        let g = Arc::new(super::super::txgossip::TxGossip::new(
            f.borrow().peers.clone(),
            pid(9),
        ));
        {
            let mut f = f.borrow_mut();
            f.pool.set_gossip(g.clone());
            f.txs.open();
        }
        let mut runner = TestRunner::new(Config::with_cases(300));
        runner
            .run(
                &proptest::collection::vec(proptest::collection::vec(any::<u8>(), 1..40), 1..4),
                |junk| {
                    let f = &mut *f.borrow_mut();
                    f.bad_txs.clear();
                    let raws: Vec<Raw> = junk.iter().map(|b| Raw(Bytes::from(b.clone()))).collect();
                    f.on_txs(pid(1), &raws);
                    for r in &raws {
                        prop_assert_eq!(g.first_sender(&keccak256(&r.0)), None);
                    }
                    Ok(())
                },
            )
            .unwrap();
        drop(f);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Per-peer serving load (P7): any script of requests from a few peers, whose jobs hold, finish
    /// or panic, never gives a peer more than [`SERVE_PER_PEER`] jobs or the node more than its capacity,
    /// and once every job has ended each ticket is back (a panic releases like a return).
    #[test]
    fn serve_jobs_never_exceed_the_per_peer_permits_and_always_release() {
        use proptest::prelude::*;
        use proptest::test_runner::{Config, TestRunner};
        use std::sync::atomic::AtomicUsize;
        struct Live(Arc<AtomicUsize>);
        impl Drop for Live {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        const CAP: usize = 10;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let mut runner = TestRunner::new(Config::with_cases(1_000));
        // (peer, 0 = hold until the end, 1 = return at once, 2 = panic at once)
        runner
            .run(
                &proptest::collection::vec((0u8..4, 0u8..3), 1..60),
                |script| {
                    rt.block_on(async {
                        let mut jobs = ServeJobs::new(CAP);
                        let gate = Arc::new(Semaphore::new(0));
                        let live: Vec<Arc<AtomicUsize>> =
                            (0..4).map(|_| Arc::new(AtomicUsize::new(0))).collect();
                        for (p, kind) in script {
                            let g = gate.clone();
                            let c = live[p as usize].clone();
                            let peer = PeerId::from([p; 64]);
                            jobs.try_spawn(peer, move || {
                                c.fetch_add(1, Ordering::SeqCst);
                                let guard = Live(c);
                                async move {
                                    let _guard = guard;
                                    match kind {
                                        0 => drop(g.acquire_owned().await),
                                        1 => {}
                                        _ => panic!("job failed"),
                                    }
                                }
                            });
                            tokio::task::yield_now().await;
                            let mut total = 0;
                            for c in &live {
                                let n = c.load(Ordering::SeqCst);
                                prop_assert!(n <= SERVE_PER_PEER, "a peer holds {n} jobs");
                                total += n;
                            }
                            prop_assert!(total <= CAP, "{total} jobs over {CAP}");
                        }
                        gate.add_permits(1_000);
                        while jobs.tasks.join_next().await.is_some() {}
                        prop_assert_eq!(jobs.admitted.available_permits(), CAP);
                        for s in jobs.per_peer.values() {
                            prop_assert_eq!(s.available_permits(), SERVE_PER_PEER);
                        }
                        Ok(())
                    })
                },
            )
            .unwrap();
    }

    /// Asks `asked` of `p` with `ask_mask`, answers with `n` cells for each of `hashes` under
    /// `mask`, and returns the cells then waiting for a sidecar.
    async fn cells_kept_after(
        f: &mut Follower,
        p: PeerId,
        (asked, ask_mask): (B256, [u8; 16]),
        (hashes, mask, n): (Vec<B256>, [u8; 16], usize),
    ) -> usize {
        f.send_cell_fetches(vec![crate::services::custody::Delta {
            peer: p,
            hashes: vec![asked],
            mask: ask_mask,
        }]);
        let id = f.tx_reqs.open[&p].back().unwrap().1;
        let lists = vec![vec![Bytes::from(vec![7u8; CELL_BYTES]); n]; hashes.len()];
        f.on_event(Event::Message {
            peer: p,
            msg: Message::Cells {
                id,
                hashes,
                cells: Raw(alloy_rlp::encode(&lists).into()),
                mask,
            },
            held: Default::default(),
        })
        .await;
        f.pending_cell_replies.q.iter().map(|c| c.cells.len()).sum()
    }

    /// A `Cells` reply keeps nothing for a hash not asked, for a mask other than the one
    /// asked, beyond the asked columns of a six-blob transaction, or twice for one hash.
    #[tokio::test]
    async fn a_cells_reply_keeps_only_asked_hashes_and_cells_within_the_mask() {
        let mut f = follower("f5446");
        let p = pid(1);
        connect(&mut f, p, 1);
        f.known.get_mut(&p).unwrap().version = 72;
        let all = [0xff; 16];
        let mut one = [0u8; 16];
        one[0] = 1;
        let h = B256::repeat_byte(0xaa);
        let other = B256::repeat_byte(0xab);
        let full = 128 * 6;
        let kept = cells_kept_after(&mut f, p, (h, all), (vec![other], all, 600)).await;
        assert_eq!(kept, 0, "{kept} cells kept for a hash never asked");
        let kept = cells_kept_after(&mut f, p, (h, all), (vec![h], all, full + 1)).await;
        assert_eq!(kept, 0, "{kept} cells kept beyond the mask");
        let kept = cells_kept_after(&mut f, p, (h, all), (vec![h], one, 1)).await;
        assert_eq!(kept, 0, "{kept} cells kept under a mask not asked");
        let kept = cells_kept_after(&mut f, p, (h, all), (vec![h, h], all, full)).await;
        assert_eq!(kept, full, "an asked full-mask answer is kept once");
    }

    /// A `Cells` reply under a mask not asked leaves the request open, so the asked
    /// answer after it is still kept.
    #[tokio::test]
    async fn a_wrong_mask_cells_reply_leaves_the_request_open() {
        let mut f = follower("f5446mask");
        let p = pid(1);
        connect(&mut f, p, 1);
        f.known.get_mut(&p).unwrap().version = 72;
        let h = B256::repeat_byte(0xaa);
        let mut one = [0u8; 16];
        one[0] = 1;
        f.send_cell_fetches(vec![crate::services::custody::Delta {
            peer: p,
            hashes: vec![h],
            mask: [0xff; 16],
        }]);
        let id = f.tx_reqs.open[&p].back().unwrap().1;
        for (mask, n) in [(one, 6), ([0xff; 16], 128 * 6)] {
            let lists = vec![vec![Bytes::from(vec![7u8; CELL_BYTES]); n]];
            f.on_event(Event::Message {
                peer: p,
                msg: Message::Cells {
                    id,
                    hashes: vec![h],
                    cells: Raw(alloy_rlp::encode(&lists).into()),
                    mask,
                },
                held: Default::default(),
            })
            .await;
        }
        let kept: usize = f.pending_cell_replies.q.iter().map(|c| c.cells.len()).sum();
        assert_eq!(
            kept,
            128 * 6,
            "the asked answer after a wrong-mask one is dropped"
        );
    }

    /// Full-mask waiting entries of 256 transactions hold no more than
    /// [`MAX_PENDING_CELL_BYTES`] of cells, and the newest stays.
    #[test]
    fn waiting_cells_are_capped_in_bytes() {
        let cell = Bytes::from(vec![7u8; CELL_BYTES]);
        let mut p = PendingCellReplies::default();
        let now = Instant::now();
        for i in 0..MAX_PENDING_CELL_REPLIES {
            p.push(PendingCell {
                peer: pid(1),
                hash: B256::with_last_byte(u8::try_from(i % 256).unwrap()),
                cells: vec![cell.clone(); 128 * 6],
                mask: [0xff; 16],
                at: now,
            });
        }
        let held: usize = p.q.iter().flat_map(|c| &c.cells).map(|b| b.len()).sum();
        assert!(held <= MAX_PENDING_CELL_BYTES, "{held} cell bytes held");
        assert_eq!(p.q.back().unwrap().hash, B256::with_last_byte(255));
    }

    /// The tick drops a waiting entry older than [`PENDING_CELLS_TIMEOUT`] with no
    /// `PooledTransactions` in between, and keeps a young one.
    #[tokio::test]
    async fn the_tick_drops_waiting_cells_past_their_timeout() {
        let mut f = follower("f5446tick");
        let now = Instant::now();
        let cell = |hash: u8, at: Instant| PendingCell {
            peer: pid(1),
            hash: B256::repeat_byte(hash),
            cells: vec![Bytes::from(vec![7u8; CELL_BYTES])],
            mask: [0xff; 16],
            at,
        };
        f.pending_cell_replies
            .push(cell(1, now - PENDING_CELLS_TIMEOUT));
        f.pending_cell_replies.push(cell(2, now));
        f.custody_tick(now);
        let left: Vec<B256> = f.pending_cell_replies.q.iter().map(|c| c.hash).collect();
        assert_eq!(
            left,
            vec![B256::repeat_byte(2)],
            "a timed-out entry is still held"
        );
    }
    #[cfg(feature = "pq-devnet")]
    #[tokio::test]
    async fn pq_v06_follower_rejects_unverifiable_tc_sidecar_and_cert_response() {
        let mut f = follower("pq-v06-tc");
        f.pq = Some(crate::services::pq_gossip::NodePqGossip::new(0, 900));
        let slots: Vec<usize> = (0..3).collect();
        let bitmap = xone_primitives::encode_signer_bitmap(&slots).unwrap();
        let tc_sigs: Vec<alloy_primitives::Bytes> = (0..3u8)
            .map(|i| alloy_primitives::Bytes::from(vec![i + 9; 64]))
            .collect();
        let tc_hash = xone_primitives::compute_tc_sigs_root(12, 450, &tc_sigs);
        let wire = xone_net::pq_sidecar::TcSidecarPayload {
            round: 12,
            gap_number: 450,
            tc_hash,
            signer_bitmap: bitmap,
            tc_sigs,
        }
        .encode()
        .unwrap();
        // structurally valid with a matching root, but no loaded timeout keys: refused, and not
        // recorded as verified
        assert_eq!(
            f.pq_on_tc_sidecar(PeerId::repeat_byte(3), &wire),
            Judged::Unknown
        );
        assert!(!f.pq.as_ref().unwrap().has_verified_tc(12, tc_hash));

        // a fetched TC whose signatures do not verify is refused and not cached
        let tc = xone_primitives::TimeoutCert {
            round: 12,
            signatures: vec![alloy_primitives::Bytes::from(vec![7; 65]); 3],
            gap_number: 450,
        };
        assert_eq!(f.pq_verify_fetched_tc(&tc), Judged::Unknown);
        let peer = PeerId::repeat_byte(3);
        let resp = xone_net::pq_sidecar::CertByHashMsg {
            request_id: 1,
            kind: xone_net::pq_sidecar::CertKind::Tc,
            cert_hash: xone_primitives::timeout_cert_hash(&tc),
            payload: Some(alloy_rlp::encode(&tc).into()),
        };
        f.pq_on_cert_response(&peer, &resp.encode().unwrap());
        assert!(f.pq_fetched_certs.is_empty());

        // connect the responding peer, so a disconnect can be seen
        let (fake, _rx) = Peers::new(
            xone_net::peers::Config::new("fake", 1, B256::ZERO),
            secp256k1::SecretKey::from_secret_bytes([9u8; 32]).unwrap(),
        );
        let (a, b) = tokio::io::duplex(1 << 20);
        let (ours, _) = tokio::join!(f.peers.attach(a, None), fake.attach(b, Some(f.peers.id())));
        let peer = ours.unwrap();
        assert_eq!(f.peers.peer_count(), 1);

        // a fetched QC of an epoch whose keys are not loaded is refused and neither kept nor cached
        // for serving, but the peer is not at fault
        let qc = xone_primitives::QuorumCert {
            proposed_block_info: xone_primitives::BlockInfo {
                hash: B256::repeat_byte(5),
                round: 11,
                number: 700,
            },
            signatures: vec![alloy_primitives::Bytes::from(vec![1; 65])],
            gap_number: 450,
        };
        assert_eq!(f.pq_verify_fetched_qc(&qc), Judged::Unknown);
        let qc_hash = xone_primitives::quorum_cert_hash(&qc);
        let qc_bytes: alloy_primitives::Bytes = alloy_rlp::encode(&qc).into();
        f.pq_remember_sync_ref(
            peer,
            xone_primitives::SyncInfoRef {
                highest_qc_round: 11,
                highest_qc_hash: qc_hash,
                highest_tc_round: 0,
                highest_tc_hash: B256::ZERO,
            },
        );
        assert_eq!(f.pq_sync_refs.len(), 1);
        let resp = xone_net::pq_sidecar::CertByHashMsg {
            request_id: 2,
            kind: xone_net::pq_sidecar::CertKind::Qc,
            cert_hash: qc_hash,
            payload: Some(qc_bytes.clone()),
        };
        f.pq_on_cert_response(&peer, &resp.encode().unwrap());
        assert!(
            f.pq_fetched_certs.is_empty(),
            "an unverifiable fetched QC was kept"
        );
        assert_eq!(
            f.peers
                .pq_cached_cert(xone_net::pq_sidecar::CertKind::Qc, qc_hash),
            None,
            "an unverifiable fetched QC was cached for serving"
        );
        assert_eq!(
            f.pq_sync_refs.len(),
            1,
            "an unverifiable fetched QC completed a SyncInfoRef"
        );
        assert_eq!(
            f.peers.peer_count(),
            1,
            "the peer was disconnected for a QC this node cannot judge"
        );

        // the blank bootstrap QC is accepted, kept and cached for serving, and completes the
        // pending SyncInfoRef
        let blank = xone_primitives::QuorumCert {
            proposed_block_info: xone_primitives::BlockInfo {
                hash: B256::ZERO,
                round: 0,
                number: 0,
            },
            signatures: Vec::new(),
            gap_number: 0,
        };
        assert_eq!(f.pq_verify_fetched_qc(&blank), Judged::Valid);
        let blank_hash = xone_primitives::quorum_cert_hash(&blank);
        let blank_bytes: alloy_primitives::Bytes = alloy_rlp::encode(&blank).into();
        f.pq_sync_refs.clear();
        f.pq_remember_sync_ref(
            peer,
            xone_primitives::SyncInfoRef {
                highest_qc_round: 0,
                highest_qc_hash: blank_hash,
                highest_tc_round: 0,
                highest_tc_hash: B256::ZERO,
            },
        );
        assert_eq!(f.pq_sync_refs.len(), 1);
        let resp = xone_net::pq_sidecar::CertByHashMsg {
            request_id: 3,
            kind: xone_net::pq_sidecar::CertKind::Qc,
            cert_hash: blank_hash,
            payload: Some(blank_bytes.clone()),
        };
        f.pq_on_cert_response(&peer, &resp.encode().unwrap());
        assert_eq!(
            f.peers
                .pq_cached_cert(xone_net::pq_sidecar::CertKind::Qc, blank_hash),
            Some(blank_bytes)
        );
        assert!(
            f.pq_sync_refs.is_empty(),
            "SyncInfoRef applied once its QC arrived"
        );
    }

    #[cfg(feature = "pq-devnet")]
    #[tokio::test]
    async fn pq_v06_fetched_certs_evict_the_oldest_inserted_first() {
        use xone_net::pq_sidecar::CertKind;
        let mut f = follower("pq-v06-fifo");
        // 63 blank TCs (round 0, no signatures), then a QC inserted last
        for gap in 1..=63u64 {
            let tc = xone_primitives::TimeoutCert {
                round: 0,
                signatures: Vec::new(),
                gap_number: gap,
            };
            f.pq_remember_fetched_cert(
                (CertKind::Tc, xone_primitives::timeout_cert_hash(&tc)),
                alloy_rlp::encode(&tc).into(),
            );
        }
        let qc = xone_primitives::QuorumCert {
            proposed_block_info: xone_primitives::BlockInfo {
                hash: B256::ZERO,
                round: 0,
                number: 0,
            },
            signatures: Vec::new(),
            gap_number: 0,
        };
        let qc_key = (CertKind::Qc, xone_primitives::quorum_cert_hash(&qc));
        f.pq_remember_fetched_cert(qc_key, alloy_rlp::encode(&qc).into());
        assert_eq!(f.pq_fetched_certs.len(), 64);
        let oldest = *f.pq_fetched_cert_order.front().unwrap();
        assert_eq!(oldest.0, CertKind::Tc);

        // the 65th entry evicts the oldest TC, not the newest QC
        let tc = xone_primitives::TimeoutCert {
            round: 0,
            signatures: Vec::new(),
            gap_number: 64,
        };
        f.pq_remember_fetched_cert(
            (CertKind::Tc, xone_primitives::timeout_cert_hash(&tc)),
            alloy_rlp::encode(&tc).into(),
        );
        assert_eq!(f.pq_fetched_certs.len(), 64);
        assert_eq!(f.pq_fetched_cert_order.len(), 64);
        assert!(
            !f.pq_fetched_certs.contains_key(&oldest),
            "the oldest fetched certificate was not evicted"
        );
        assert!(
            f.pq_fetched_certs.contains_key(&qc_key),
            "the newest fetched QC was evicted ahead of older TCs"
        );
    }

    /// WP v0.6 section 5.4: a `SyncInfoRef` names its TC by certificate hash; a verified TC
    /// sidecar supplies that TC without a fetch after the fork, and only when its signature set
    /// is the one the hash names. Before the fork the sidecar is dropped and the TC fetched.
    #[cfg(feature = "pq-devnet")]
    #[tokio::test]
    async fn pq_v06_sync_info_ref_takes_its_tc_from_a_tc_sidecar_after_the_fork() {
        let mut f = follower("pq-v06-syncref-tc");
        f.pq = Some(crate::services::pq_gossip::NodePqGossip::new(0, 900));
        let (fake, _rx) = Peers::new(
            xone_net::peers::Config::new("fake", 1, B256::ZERO),
            secp256k1::SecretKey::from_secret_bytes([9u8; 32]).unwrap(),
        );
        let (a, b) = tokio::io::duplex(1 << 20);
        let (ours, _) = tokio::join!(f.peers.attach(a, None), fake.attach(b, Some(f.peers.id())));
        let peer = ours.unwrap();

        let sig = |b: u8| alloy_primitives::Bytes::from(vec![b; 65]);
        // the inline TC (arrival order) and the TC a sidecar rebuilds (slot order)
        let inline = |round: u64, sigs: &[u8]| xone_primitives::TimeoutCert {
            round,
            signatures: sigs.iter().map(|b| sig(*b)).collect(),
            gap_number: 450,
        };
        let sync_ref = |tc: &xone_primitives::TimeoutCert| Event::Message {
            peer,
            msg: Message::Opaque {
                code: xone_net::eth::codes::SYNC_INFO,
                item: xone_net::eth::Raw(
                    alloy_rlp::encode(xone_primitives::SyncInfoRef {
                        highest_qc_round: 0,
                        highest_qc_hash: B256::ZERO,
                        highest_tc_round: tc.round,
                        highest_tc_hash: xone_primitives::timeout_cert_hash(tc),
                    })
                    .into(),
                ),
            },
            held: Default::default(),
        };

        // before the fork: the sidecar TC is not held, the SyncInfoRef fetches its TC
        f.pq_hold_sidecar_tc(inline(11, &[1, 2, 3]));
        assert!(
            f.pq_fetched_certs.is_empty(),
            "a TC was held before the fork"
        );
        f.on_event(sync_ref(&inline(11, &[3, 1, 2]))).await;
        assert_eq!(f.pq_sync_refs.len(), 1);
        assert_eq!(f.peers.pq_cert_inflight_len(), 1);
        f.pq_sync_refs.clear();

        // after the fork: the TC from the sidecar resolves the reference, no fetch
        f.peers.set_pq_v06_sync_info(true);
        f.pq_hold_sidecar_tc(inline(12, &[1, 2, 3]));
        f.on_event(sync_ref(&inline(12, &[3, 1, 2]))).await;
        assert!(
            f.pq_sync_refs.is_empty(),
            "the sidecar TC did not resolve it"
        );
        assert_eq!(f.peers.pq_cert_inflight_len(), 1, "a held TC was fetched");

        // a sidecar with another signature set does not resolve it: the TC is fetched
        f.pq_hold_sidecar_tc(inline(13, &[1, 2, 4]));
        f.on_event(sync_ref(&inline(13, &[3, 1, 2]))).await;
        assert_eq!(f.pq_sync_refs.len(), 1, "a mismatched sidecar TC was used");
        assert_eq!(f.peers.pq_cert_inflight_len(), 2);
        f.pq_sync_refs.clear();

        // no sidecar yet: the TC is fetched; a sidecar arriving later still completes it
        f.on_event(sync_ref(&inline(14, &[3, 1, 2]))).await;
        assert_eq!(f.pq_sync_refs.len(), 1);
        assert_eq!(f.peers.pq_cert_inflight_len(), 3);
        f.pq_hold_sidecar_tc(inline(14, &[1, 2, 3]));
        assert!(
            f.pq_sync_refs.is_empty(),
            "a late sidecar TC did not complete it"
        );
    }

    #[cfg(feature = "pq-devnet")]
    #[tokio::test]
    async fn pq_v06_new_block_without_sidecar_starts_a_tracked_sidecar_fetch() {
        let mut f = follower("pq-v06-avail");
        {
            let mut spec = xone_chainspec::EthereumNetwork::Hoodi.spec().unwrap();
            spec.set_pq_devnet(true);
            spec.pq_v06_sidecar_block = xone_chainspec::ForkBlock::At(0);
            let tmp = tempfile::tempdir().unwrap();
            let dir = tmp.path().to_path_buf();
            f.core = Arc::new(
                Core::open(
                    spec,
                    &xone_chainspec::EthereumNetwork::Hoodi.genesis().unwrap(),
                    &dir.join("xone"),
                    0,
                )
                .unwrap(),
            );
        }
        f.pq = Some(crate::services::pq_gossip::NodePqGossip::new(0, 900));

        // connect one peer session over an in-memory pipe
        let (fake, _rx) = Peers::new(
            xone_net::peers::Config::new("fake", 1, B256::ZERO),
            secp256k1::SecretKey::from_secret_bytes([9u8; 32]).unwrap(),
        );
        let (a, b) = tokio::io::duplex(1 << 20);
        let (ours, _) = tokio::join!(f.peers.attach(a, None), fake.attach(b, Some(f.peers.id())));
        let peer = ours.unwrap();

        let mut header = xone_primitives::Header {
            number: 5,
            ..Default::default()
        };
        let bitmap = xone_primitives::encode_signer_bitmap(&[0, 1, 2]).unwrap();
        header.extra_data = xone_primitives::ExtraFieldsV3 {
            round: 9,
            quorum_cert: xone_primitives::QuorumCertV3 {
                proposed_block_info: xone_primitives::BlockInfo {
                    hash: B256::repeat_byte(0x22),
                    round: 8,
                    number: 5,
                },
                gap_number: 0,
                signer_bitmap: bitmap,
                sigs_root: B256::repeat_byte(0x33),
            },
        }
        .encode_extra();
        assert!(header.extra_fields_v3().is_ok());
        let block = xone_net::eth::Block {
            header,
            transactions: Vec::new(),
            uncles: Vec::new(),
            withdrawals: None,
            epoch_proof: None,
        };
        assert_eq!(f.peers.pq_sidecar_pending_len(), 0);
        f.on_event(Event::Message {
            peer,
            msg: Message::NewBlock(Box::new(xone_net::eth::NewBlock {
                block,
                td: alloy_primitives::U256::from(1),
            })),
            held: Default::default(),
        })
        .await;
        assert_eq!(
            f.peers.pq_sidecar_pending_len(),
            1,
            "a v0.6 block without its sidecar is tracked for a 0xec fetch"
        );

        // ticks report withheld sidecars instead of dropping the result
        let mut withheld = false;
        for _ in 0..80 {
            let actions = f.peers.pq_sidecar_tick();
            f.pq_report_sidecar_actions(&actions);
            withheld |= !actions.withheld.is_empty();
        }
        assert!(
            withheld,
            "a tracked sidecar past its timeout is reported as withheld"
        );
    }

    /// Frame transactions held back during a block import are scored and credited to their
    /// sending peer when the import ends, as a delivery admitted at once is.
    #[test]
    fn deferred_frame_txs_score_and_credit_their_sending_peer() {
        let json = format!(
            r#"{{"config":{{"chainId":{},"homesteadBlock":0,"eip150Block":0,"eip155Block":0,
            "eip158Block":0,"byzantiumBlock":0,"constantinopleBlock":0,"petersburgBlock":0,
            "istanbulBlock":0,"berlinBlock":0,"londonBlock":0,"mergeNetsplitBlock":0,
            "terminalTotalDifficulty":0,"terminalTotalDifficultyPassed":true,"shanghaiTime":0,
            "cancunTime":0,"bogotaTime":0}},
            "nonce":"0x0","timestamp":"0x0","extraData":"0x","gasLimit":"0x1c9c380",
            "difficulty":"0x0","mixHash":"0x{}","coinbase":"0x{}","baseFeePerGas":"0x7",
            "alloc":{{"{:?}":{{"balance":"0x3635c9adc5dea00000"}}}}}}"#,
            crate::dev::CHAIN_ID,
            "0".repeat(64),
            "0".repeat(40),
            crate::dev::DEV_ACCOUNT,
        );
        let spec = xone_chainspec::ChainSpec::from_genesis_json(&json).unwrap();
        let g = xone_chainspec::Genesis::from_json(&json).unwrap();
        let dir = std::env::temp_dir().join(format!("xone-deferred-peer-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let core = Arc::new(Core::open(spec, &g, &dir.join("xone"), 0).unwrap());
        let rt = tokio::runtime::Runtime::new().unwrap();
        let _in_rt = rt.enter();
        let mut f = Follower::for_test(core);
        let gossip = Arc::new(super::super::txgossip::TxGossip::new(
            f.peers.clone(),
            pid(9),
        ));
        f.pool.set_gossip(gossip.clone());
        f.txs.open();

        // the valid frame transaction of the dev account, as the pool tests build it
        let valid = {
            use xone_evm::frame::{Frame, FrameTx, Mode, Profile, APPROVE_SCOPE};
            let key = secp256k1::SecretKey::from_secret_bytes(
                alloy_primitives::hex::decode(crate::dev::DEV_ACCOUNT_KEY)
                    .unwrap()
                    .try_into()
                    .unwrap(),
            )
            .unwrap();
            let frame = |mode, flags, to, gas, data: Vec<u8>| Frame {
                mode,
                flags,
                to,
                execution_gas: gas,
                state_gas: 0,
                value: alloy_primitives::U256::ZERO,
                data: data.into(),
            };
            let mut proof = crate::dev::DEV_ACCOUNT.into_word().to_vec();
            proof.extend_from_slice(&[0; 32 + 65]);
            let mut t = FrameTx {
                chain_id: crate::dev::CHAIN_ID,
                profile: Profile::Hegota0,
                nonce_keys: vec![],
                nonce_seq: 0,
                sender: crate::dev::DEV_ACCOUNT,
                frames: vec![
                    frame(
                        Mode::Proof,
                        0,
                        Some(xone_evm::frame_claim::SECP256K1_VERIFIER),
                        40_000,
                        proof,
                    ),
                    frame(Mode::Verify, APPROVE_SCOPE, None, 50_000, vec![]),
                    frame(
                        Mode::Default,
                        0,
                        Some(alloy_primitives::Address::repeat_byte(0x77)),
                        30_000,
                        vec![],
                    ),
                ],
                max_fee: alloy_primitives::U256::from(10u64)
                    .pow(alloy_primitives::U256::from(17))
                    .to_be_bytes_trimmed_vec()
                    .into(),
                max_priority_fee: alloy_primitives::U256::from(10_000_000_000u64)
                    .to_be_bytes_trimmed_vec()
                    .into(),
                blob_hashes: vec![],
            };
            let h = t.signature_hash();
            let sig = secp256k1::ecdsa::RecoverableSignature::sign_ecdsa_recoverable(
                secp256k1::Message::from_digest(h.0),
                &key,
            );
            let (id, rs) = sig.serialize_compact();
            let mut d = t.frames[0].data[..64].to_vec();
            d.push(u8::from(id));
            d.extend_from_slice(&rs);
            t.frames[0].data = d.into();
            t.encode()
        };
        // the same transaction above the pool size limit: refused for good
        let oversized = {
            let mut t = xone_evm::frame::FrameTx::decode(&valid[1..]).unwrap();
            t.frames[2].data = vec![1u8; 140 * 1024].into();
            t.encode()
        };
        let hash = xone_executor::tx::tx_hash(&valid);

        let guard = f.pool.block_import_guard();
        f.on_txs(pid(1), &[Raw(Bytes::from(oversized))]);
        f.on_txs(pid(2), &[Raw(Bytes::from(valid))]);
        assert_eq!(f.pool.deferred_frames_len(), 2, "both wait for the import");
        assert_eq!(f.bad_txs.get(&pid(1)), None);
        drop(guard);
        assert_eq!(f.pool.deferred_frames_len(), 0);
        assert_eq!(
            f.bad_txs.get(&pid(1)),
            None,
            "charged once the follower runs"
        );
        f.charge_deferred_frame_refusals();
        assert_eq!(
            f.bad_txs.get(&pid(1)),
            Some(&1),
            "the deferred permanent refusal charges its sender"
        );
        assert_eq!(
            f.bad_txs.get(&pid(2)),
            None,
            "a valid frame tx charges nobody"
        );
        assert_eq!(
            gossip.first_sender(&hash),
            Some(pid(2)),
            "the deferred valid frame tx credits its sender"
        );
        drop(f);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod pooled_answer_tests {
    use super::*;
    use alloy_primitives::{Bytes, B256};

    fn h(n: u8) -> B256 {
        B256::repeat_byte(n)
    }

    fn raw(n: u8, len: usize) -> Bytes {
        Bytes::from(vec![n; len])
    }

    /// a serving job copies at most `MAX_SERVE` hashes of a request, in order.
    #[test]
    fn a_serving_job_copies_only_the_hashes_it_can_serve() {
        let many: Vec<B256> = (0..MAX_SERVE * 300)
            .map(|i| B256::from(alloy_primitives::U256::from(i as u64)))
            .collect();
        let s = served(&many);
        assert_eq!(s.len(), MAX_SERVE);
        assert_eq!(s[..], many[..MAX_SERVE]);
        assert_eq!(served(&many[..3]), many[..3].to_vec());
    }

    #[test]
    fn pooled_answer_omits_unknown_keeps_bytes_and_ids_order() {
        let known = raw(1, 4);
        let got = pooled_answer(&[h(1), h(9), h(2), h(1)], false, |x| {
            if x == h(1) {
                Some(known.clone())
            } else if x == h(2) {
                Some(raw(2, 3))
            } else {
                None
            }
        });
        assert_eq!(got.len(), 3);
        assert_eq!(got[0], to_wire(&known));
        assert_eq!(got[1], to_wire(&raw(2, 3)));
        assert_eq!(got[2], to_wire(&known));
        assert!(pooled_answer(&[h(9), h(8)], false, |_| None).is_empty());
    }

    #[test]
    fn pooled_answer_truncates_oversized_requests() {
        let hashes: Vec<B256> = (0..MAX_SERVE + 8)
            .map(|i| B256::from(alloy_primitives::U256::from(i as u64)))
            .collect();
        // every hash is known; only MAX_SERVE are served
        let got = pooled_answer(&hashes, false, |_| Some(raw(1, 1)));
        assert_eq!(got.len(), MAX_SERVE);
        // byte cap: first item always included, later ones stop at SOFT_LIMIT
        let big = raw(7, SOFT_LIMIT);
        let got = pooled_answer(&[h(1), h(2)], false, |x| {
            if x == h(1) {
                Some(big.clone())
            } else {
                Some(raw(8, 10))
            }
        });
        assert_eq!(got.len(), 1);
        assert_eq!(got[0], to_wire(&big));

        // Typed (EIP-2718) transactions must be RLP strings on the wire.
        let typed = raw(0x02, 8);
        let got = pooled_answer(&[h(1)], false, |_| Some(typed.clone()));
        assert_eq!(got, vec![to_wire(&typed)]);
        assert_ne!(got[0].0.as_ref(), typed.as_ref());
    }

    /// A type-3 network wrapper `0x03 || rlp([body, (version,) blobs, commitments, proofs])` with
    /// `blobs`, one commitment and 128 cell proofs; `version` `None` is the EIP-4844 form without
    /// a version item.
    fn blob_wrapper(version: Option<u8>, blobs: Vec<Bytes>) -> Bytes {
        use alloy_rlp::Encodable;
        let body = vec![1u64, 2, 3];
        let mut fields = Vec::new();
        body.encode(&mut fields);
        if let Some(v) = version {
            v.encode(&mut fields);
        }
        blobs.encode(&mut fields);
        vec![Bytes::from(vec![0xaa; 48])].encode(&mut fields);
        vec![Bytes::from(vec![0xbb; 48]); 128].encode(&mut fields);
        let mut raw = vec![3u8];
        alloy_rlp::Header {
            list: true,
            payload_length: fields.len(),
        }
        .encode(&mut raw);
        raw.extend(fields);
        raw.into()
    }

    /// EIP-8070: an eth/72 `PooledTransactions` answer carries a type-3 transaction as
    /// `0x03 || rlp([tx_payload_body, wrapper_version, [], commitments, cell_proofs])`: the blobs
    /// field is the empty list `0xc0` (not the empty string `0x80`), the rest is unchanged and the
    /// transaction hash is the same. eth/66-71 and XDC eth/100-101 answers keep the blobs.
    #[test]
    fn an_eth72_pooled_answer_elides_the_blobs_of_a_type3_transaction() {
        let full = blob_wrapper(Some(1), vec![Bytes::from(vec![0x11; 131_072])]);
        let sent = |elide| pooled_answer(&[h(1)], elide, |_| Some(full.clone()));

        let got = sent(true);
        assert_eq!(got.len(), 1);
        let elided = from_wire(&got[0]);
        // the same wrapper built with an empty blob list (RLP `0xc0`)
        assert_eq!(elided, blob_wrapper(Some(1), vec![]));
        let (blobs, commitments, proofs) = xone_executor::tx::blob_sidecar(&elided).unwrap();
        let (_, c_full, p_full) = xone_executor::tx::blob_sidecar(&full).unwrap();
        assert!(blobs.is_empty(), "blobs not elided");
        assert_eq!((commitments, proofs), (c_full, p_full));
        assert_eq!(
            xone_executor::tx::consensus_encoding(&elided).unwrap(),
            xone_executor::tx::consensus_encoding(&full).unwrap(),
            "the consensus encoding (and so the hash) changed"
        );

        // eth/66-71 and XDC peers get the stored bytes unchanged
        assert_eq!(sent(false), vec![to_wire(&full)]);
        for v in [66, 67, 68, 69, 70, 71, 100, 101] {
            assert!(!elides_blobs(v), "eth/{v} elides");
        }
        assert!(elides_blobs(72) && elides_blobs(73));

        // only a version 1 type-3 wrapper is changed
        let v0 = blob_wrapper(None, vec![Bytes::from(vec![0x11; 64])]);
        let typed = raw(0x02, 8);
        for other in [v0, typed] {
            let got = pooled_answer(&[h(1)], true, |_| Some(other.clone()));
            assert_eq!(got, vec![to_wire(&other)]);
        }
    }

    /// The size announced for a type-3 transaction is that of what `PooledTransactions` serves
    /// the same peer, so a receiver's size check passes on eth/66-72: an announcement of the
    /// full wrapper followed by an elided eth/72 delivery is dropped as a mismatch.
    #[test]
    fn the_announced_size_matches_the_served_form_of_a_type3_transaction() {
        let full = blob_wrapper(Some(1), vec![Bytes::from(vec![0x11; 131_072])]);
        for v in [66, 67, 68, 69, 70, 71, 72, 73] {
            let got = pooled_answer(&[h(1)], elides_blobs(v), |_| Some(full.clone()));
            let delivered = Follower::geth_tx_size(&from_wire(&got[0]));
            let announced = u64::from(announced_size(Some(v), &full));
            assert!(
                !Follower::announced_mismatch(Some(&(3, announced)), 3, &[delivered]),
                "eth/{v}: announced {announced}, delivered {delivered}"
            );
        }
        // the full wrapper's size announced to an eth/72 peer that gets the elided form
        let got = pooled_answer(&[h(1)], true, |_| Some(full.clone()));
        let delivered = Follower::geth_tx_size(&from_wire(&got[0]));
        let full_size = u64::try_from(full.len()).unwrap();
        assert!(Follower::announced_mismatch(
            Some(&(3, full_size)),
            3,
            &[delivered]
        ));
    }

    #[test]
    fn receipts_answer_skips_first_index_and_trims_an_oversized_block() {
        let hashes = [h(1), h(2)];
        let r = alloy_primitives::Bytes::from(vec![1u8; 32]);
        let block = vec![r.clone(), r.clone(), r.clone()];
        let (out, incomplete) = receipts_answer(&hashes, 2, |_| Some(block.clone()));
        assert!(!incomplete);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0], receipts_wire(&[block[2].clone()]));
        assert_eq!(out[1], receipts_wire(&block));

        // ~12 MiB of receipts in one block: trim to the 10 MiB packet cap and mark incomplete.
        let huge: Vec<_> = (0..12)
            .map(|_| alloy_primitives::Bytes::from(vec![9u8; 1024 * 1024]))
            .collect();
        let (out, incomplete) = receipts_answer(&[h(1)], 0, |_| Some(huge.clone()));
        assert!(incomplete);
        assert_eq!(out.len(), 1);
        let items: Vec<Raw> = alloy_rlp::Decodable::decode(&mut out[0].0.as_ref()).unwrap();
        assert!(items.len() < 12);
        assert!(!items.is_empty());
        assert!(out[0].0.len() <= MAX_PACKET);
    }

    /// The prefix rule of `receipts_fit` as it was written: re-encode the whole prefix after each receipt.
    fn receipts_fit_reference(
        receipts: &[alloy_primitives::Bytes],
        size_limit: usize,
    ) -> Option<(Raw, bool)> {
        for (i, _) in receipts.iter().enumerate() {
            let encoded = receipts_wire(&receipts[..=i]);
            if encoded.0.len() > size_limit {
                if i == 0 {
                    return None;
                }
                return Some((receipts_wire(&receipts[..i]), true));
            }
        }
        Some((receipts_wire(receipts), false))
    }

    #[test]
    fn receipts_fit_takes_the_same_prefix_as_the_quadratic_rule() {
        // sizes cross the 55 / 56 byte list header boundary and the 255 / 256 one
        for n in [0usize, 1, 2, 3, 7, 40] {
            for len in [1usize, 20, 55, 56, 120, 300] {
                let rs: Vec<_> = (0..n)
                    .map(|i| alloy_primitives::Bytes::from(vec![u8::try_from(i).unwrap(); len]))
                    .collect();
                let total = receipts_wire(&rs).0.len();
                for limit in
                    (0..=total + 3)
                        .step_by(7)
                        .chain([total, total + 1, total - total.min(1)])
                {
                    assert_eq!(
                        receipts_fit(&rs, limit),
                        receipts_fit_reference(&rs, limit),
                        "n {n} len {len} limit {limit}"
                    );
                }
            }
        }
    }

    /// 20,000 receipts in one block: the whole prefix is not re-encoded for each receipt.
    #[test]
    fn receipts_fit_of_a_block_with_many_receipts_is_fast() {
        let rs: Vec<_> = (0..20_000u32)
            .map(|i| {
                let mut v = vec![0xa5u8; 120];
                v[..4].copy_from_slice(&i.to_be_bytes());
                alloy_primitives::Bytes::from(v)
            })
            .collect();
        let t = std::time::Instant::now();
        let (wire, cut) = receipts_fit(&rs, MAX_PACKET).unwrap();
        let took = t.elapsed();
        assert!(!cut);
        assert!(wire.0.len() > 2_000_000);
        // linear: milliseconds; the quadratic rule needed 3.4 s for 4,000 receipts in a debug build, so about 85 s here
        assert!(took < std::time::Duration::from_secs(5), "{took:?}");
    }

    #[test]
    fn access_lists_answer_uses_an_empty_string_for_unknown_hashes() {
        let empty = Raw(alloy_primitives::Bytes::from_static(&[0x80]));
        let known = Raw(alloy_primitives::Bytes::from_static(&[0xc1, 0x80]));
        let got = access_lists_answer(&[h(1), h(9), h(2)], |x| {
            (x == h(1)).then(|| known.0.clone())
        });
        assert_eq!(got, vec![known, empty.clone(), empty]);
        assert!(access_lists_answer(&[], |_| None).is_empty());
    }

    #[test]
    fn small_fast_answers_do_not_shrink_the_request_size() {
        let mut c = PeerCap::default();
        let start = c.body_count(usize::MAX);
        for _ in 0..40 {
            c.record(40, Duration::from_millis(400));
        }
        assert_eq!(c.body_count(usize::MAX), start);
        c.record(40, Duration::from_secs(5));
        assert!(c.body_count(usize::MAX) <= start);
    }

    #[cfg(feature = "pq-devnet")]
    fn v06_sign_ecdsa(key: &secp256k1::SecretKey, digest: B256) -> alloy_primitives::Bytes {
        let msg = secp256k1::Message::from_digest(digest.0);
        let (rec, sig) = secp256k1::ecdsa::RecoverableSignature::sign_ecdsa_recoverable(msg, key)
            .serialize_compact();
        let mut out = [0u8; 65];
        out[..64].copy_from_slice(&sig);
        out[64] = rec.to_u8();
        alloy_primitives::Bytes::copy_from_slice(&out)
    }

    #[cfg(feature = "pq-devnet")]
    pub(super) fn v06_ecdsa_address(key: &secp256k1::SecretKey) -> Address {
        let pk = secp256k1::PublicKey::from_secret_key(key).serialize_uncompressed();
        let hash = keccak256(&pk[1..]);
        Address::from_slice(&hash[12..])
    }

    #[cfg(feature = "pq-devnet")]
    pub(super) fn v06_test_follower(core: Arc<Core>) -> Follower {
        let (peers, _) = Peers::new(
            xone_net::peers::Config::new("t", core.spec.chain_id, core.genesis),
            secp256k1::SecretKey::from_secret_bytes([4; 32]).unwrap(),
        );
        Follower {
            snap: mpsc::channel(1).0,
            pool: Arc::new(PoolShared::new(core.clone()).unwrap()),
            core: core.clone(),
            peers,
            progress: Arc::default(),
            known: HashMap::new(),
            banned: HashMap::new(),
            rested: HashMap::new(),
            started: Instant::now(),
            bad_txs: HashMap::new(),
            next_id: 0,
            avail: super::super::custody::Availability::default(),
            ann: Announced::default(),
            blob_sidecars: BlobSidecars::default(),
            pq: Some(
                crate::services::pq_gossip::NodePqGossip::new(1, core.spec.xdpos.epoch)
                    .with_sig_cache(core.v06.sig_cache().clone()),
            ),
            pq_p0_sampled_head: None,
            pq_streamed_head: None,
            pq_epoch_keys_root_cache: std::collections::BTreeMap::new(),
            pq_epoch_roster_size_cache: std::collections::BTreeMap::new(),
            pq_hist: None,
            pq_hist_next: 0,
            pq_hist_committed: std::collections::BTreeMap::new(),
            pq_hist_v06_hash: std::collections::BTreeMap::new(),
            #[cfg(feature = "pq-devnet")]
            pq_hist_tried: std::collections::BTreeSet::new(),
            #[cfg(feature = "pq-devnet")]
            pq_hist_cov_epoch: 0,
            #[cfg(feature = "pq-devnet")]
            pq_hist_reads: 0,
            epoch_prover: None,
            epoch_attestation_signer: None,
            epoch_attestations: Default::default(),
            epoch_attested: std::collections::BTreeSet::new(),
            epoch_proved_or_queued: std::collections::BTreeSet::new(),
            pq_sync_refs: std::collections::VecDeque::new(),
            pq_fetched_certs: std::collections::BTreeMap::new(),
            pq_fetched_cert_order: std::collections::VecDeque::new(),
            pending_cell_replies: PendingCellReplies::default(),
            tx_reqs: TxRequests::default(),
            inflights: HashMap::new(),
            batch: None,
            bft: None,
            gate: Default::default(),
            stop_at: None,
            halt: Default::default(),
            txs: TxIntake::default(),
            ingress: Default::default(),
            wants: BlockWants::default(),
            mark: Mark::default(),
            bft_dropped: 0,
            bft_ahead: 0,
            bft_rate: BftRate::default(),
            #[cfg(feature = "pq-devnet")]
            tc_rate: BftRate::default(),
            #[cfg(feature = "pq-devnet")]
            att_failed: BftRate::default(),
            deferred: Vec::new(),
            sibling_asks: Default::default(),
            sibling_relays: Default::default(),
            future: FutureQueue::default(),
            #[cfg(feature = "pq-devnet")]
            sidecar_wait: SidecarWait::default(),
            clock: now,
        }
    }

    #[cfg(feature = "pq-devnet")]
    #[tokio::test]
    async fn v06_live_import_verifies_sidecar_with_sig_cache_and_rejects_forged_sigs() {
        use xone_net::pq_sidecar::{ConsensusSidecarPayload, SidecarChunk};

        let k0 = secp256k1::SecretKey::from_secret_bytes([0x11; 32]).unwrap();
        let k1 = secp256k1::SecretKey::from_secret_bytes([0x22; 32]).unwrap();
        let k_forger = secp256k1::SecretKey::from_secret_bytes([0x33; 32]).unwrap();
        let a0 = v06_ecdsa_address(&k0);
        let a1 = v06_ecdsa_address(&k1);

        let tmp = tempfile::Builder::new()
            .prefix("xone-v06-import-")
            .tempdir()
            .unwrap();
        let dir = tmp.path().to_path_buf();
        let (genesis_json, table) = crate::dev::chain_with_v2(
            &[a0, a1],
            2,
            crate::dev::CHAIN_ID,
            crate::dev::Upgrades::Devnet,
        )
        .unwrap();
        let mut spec = xone_chainspec::load_custom(&table).unwrap();
        spec.pq_v06_sidecar_block = xone_chainspec::ForkBlock::At(1);
        let genesis = xone_chainspec::Genesis::from_json(&genesis_json).unwrap();
        let core = Arc::new(Core::open(spec, &genesis, &dir.join("xone"), 0).unwrap());
        let parent = core.hist.read().tip().header.clone();
        let mut follower = v06_test_follower(core.clone());

        let block_info = xone_primitives::BlockInfo {
            hash: parent.hash(),
            round: 0,
            number: 0,
        };
        let qc_msg_hash = xone_consensus::v2::cert::vote_digest(&block_info, 0);
        let qc_sigs = vec![
            v06_sign_ecdsa(&k0, qc_msg_hash),
            v06_sign_ecdsa(&k1, qc_msg_hash),
        ];
        let bitmap = xone_primitives::encode_signer_bitmap(&[0, 1]).unwrap();

        let make_header = |sigs: &[alloy_primitives::Bytes], seal: &alloy_primitives::Bytes| {
            let extra = xone_primitives::ExtraFieldsV3 {
                round: 1,
                quorum_cert: xone_primitives::QuorumCertV3 {
                    proposed_block_info: block_info.clone(),
                    gap_number: 0,
                    signer_bitmap: bitmap,
                    sigs_root: xone_primitives::compute_sigs_root(sigs, seal),
                },
            };
            Header {
                parent_hash: parent.hash(),
                coinbase: a0,
                number: 1,
                timestamp: parent.timestamp + 2,
                extra_data: extra.encode_extra(),
                validator: alloy_primitives::Bytes::copy_from_slice(
                    xone_primitives::compute_validator_seal_hash(seal).as_slice(),
                ),
                epoch_proof_hash: Some(B256::ZERO),
                ..Header::default()
            }
        };

        let empty_body = Body {
            transactions: Vec::new(),
            uncles: Vec::new(),
            withdrawals: None,
            epoch_proof: None,
        };

        // 1. Missing sidecar is rejected on live Follower::import.
        let dummy_seal = v06_sign_ecdsa(&k0, B256::repeat_byte(0x01));
        let missing_hdr = make_header(&qc_sigs, &dummy_seal);
        let err = follower
            .import(vec![(missing_hdr, empty_body.clone())])
            .await
            .unwrap_err();
        assert!(
            err.0.contains("missing WP v0.6 consensus sidecar"),
            "unexpected error: {}",
            err.0
        );

        // 2. Forged QC signature is rejected on live Follower::import and not cached.
        let mut forged_qc = qc_sigs.clone();
        forged_qc[1] = v06_sign_ecdsa(&k_forger, qc_msg_hash);
        let forged_qc_hdr = make_header(&forged_qc, &dummy_seal);
        let forged_qc_sidecar = ConsensusSidecarPayload {
            block_hash: forged_qc_hdr.hash(),
            qc_sigs: forged_qc.clone(),
            seal_sig: dummy_seal.clone(),
            ecdsa: None,
        };
        let chunk = SidecarChunk {
            epoch: 0,
            block_hash: forged_qc_hdr.hash(),
            scheme_id: 1,
            chunk_index: 0,
            chunk_count: 1,
            payload: forged_qc_sidecar.encode().unwrap(),
        };
        follower
            .pq
            .as_mut()
            .unwrap()
            .originate_sidecar(&chunk)
            .unwrap();
        let err = follower
            .import(vec![(forged_qc_hdr, empty_body.clone())])
            .await
            .unwrap_err();
        assert!(
            err.0.contains("QC signature") || err.0.contains("sidecar verification failed"),
            "unexpected error: {}",
            err.0
        );
        assert!(!core
            .v06
            .sig_cache()
            .contains(&forged_qc[1], signer_msg(qc_msg_hash, a1, None)));

        // 3. Forged seal signature (wrong signer) is rejected on live Follower::import and not cached.
        let forged_seal_hdr = make_header(&qc_sigs, &dummy_seal);
        let forged_seal = v06_sign_ecdsa(&k_forger, forged_seal_hdr.hash_no_validator());
        let forged_seal_hdr = make_header(&qc_sigs, &forged_seal);
        let forged_seal_sidecar = ConsensusSidecarPayload {
            block_hash: forged_seal_hdr.hash(),
            qc_sigs: qc_sigs.clone(),
            seal_sig: forged_seal.clone(),
            ecdsa: None,
        };
        let chunk = SidecarChunk {
            epoch: 0,
            block_hash: forged_seal_hdr.hash(),
            scheme_id: 1,
            chunk_index: 0,
            chunk_count: 1,
            payload: forged_seal_sidecar.encode().unwrap(),
        };
        follower
            .pq
            .as_mut()
            .unwrap()
            .originate_sidecar(&chunk)
            .unwrap();
        let err = follower
            .import(vec![(forged_seal_hdr.clone(), empty_body)])
            .await
            .unwrap_err();
        assert!(
            err.0.contains("seal signature") || err.0.contains("sidecar verification failed"),
            "unexpected error: {}",
            err.0
        );
        assert!(!core.v06.sig_cache().contains(
            &forged_seal,
            signer_msg(forged_seal_hdr.hash_no_validator(), a0, None)
        ));

        // 4. Valid QC signatures populated PqVerifiedSigCache during live verification.
        assert!(core
            .v06
            .sig_cache()
            .contains(&qc_sigs[0], signer_msg(qc_msg_hash, a0, None)));
        assert!(core
            .v06
            .sig_cache()
            .contains(&qc_sigs[1], signer_msg(qc_msg_hash, a1, None)));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "pq-devnet")]
    pub(super) fn v06_hybrid_sig(
        spec: &xone_chainspec::ChainSpec,
        key: &secp256k1::SecretKey,
        pq: &xone_consensus::v2::hybrid::PqKey,
        domain: xone_primitives::Domain,
        payload: &[u8],
    ) -> (alloy_primitives::Bytes, alloy_primitives::Bytes) {
        let m = xone_consensus::v2::hybrid::message(domain, spec, payload);
        let ec = v06_sign_ecdsa(key, keccak256(&m));
        let pq_sig = alloy_primitives::Bytes::from(pq.sign(&m).unwrap());
        (ec, pq_sig)
    }

    /// A hybrid (ECDSA + post-quantum) v0.6 sidecar imports; a flipped byte in the post-quantum
    /// half of the seal or of a QC signature, with the ECDSA half still valid, is rejected on live
    /// import and never cached. The same holds for a pure-PQ seal and QC signatures.
    #[cfg(feature = "pq-devnet")]
    #[tokio::test]
    async fn v06_live_import_verifies_hybrid_and_pure_pq_sidecar_signatures() {
        use xone_consensus::v2::hybrid::PqKey;
        use xone_net::pq_sidecar::{ConsensusSidecarPayload, SidecarChunk};
        use xone_primitives::Domain;

        let k0 = secp256k1::SecretKey::from_secret_bytes([0x11; 32]).unwrap();
        let k1 = secp256k1::SecretKey::from_secret_bytes([0x22; 32]).unwrap();
        let a0 = v06_ecdsa_address(&k0);
        let a1 = v06_ecdsa_address(&k1);
        let (p0, p1) = (PqKey::from_seed(&[0x51; 32]), PqKey::from_seed(&[0x52; 32]));

        let tmp = tempfile::Builder::new()
            .prefix("xone-v06-hybrid-")
            .tempdir()
            .unwrap();
        let (genesis_json, table) = crate::dev::chain_with_v2(
            &[a0, a1],
            2,
            crate::dev::CHAIN_ID,
            crate::dev::Upgrades::Devnet,
        )
        .unwrap();
        let mut spec = xone_chainspec::load_custom(&table).unwrap();
        spec.set_pq_devnet(true);
        spec.pq_v06_sidecar_block = xone_chainspec::ForkBlock::At(1);
        let genesis = xone_chainspec::Genesis::from_json(&genesis_json).unwrap();
        let core = Arc::new(Core::open(spec, &genesis, &tmp.path().join("xone"), 0).unwrap());
        let parent = core.hist.read().tip().header.clone();
        let gap0 = core.hist.read().hash_at(0).unwrap();
        {
            let vote: std::collections::BTreeMap<Address, alloy_primitives::Bytes> =
                [(a0, p0.public_key()), (a1, p1.public_key())].into();
            let mut h = core.hist.write();
            h.pq.by_gap.insert(
                0,
                crate::services::hist::PqGap {
                    member: None,
                    hash: gap0,
                    seal: vote.clone(),
                    vote,
                    timeout: Default::default(),
                },
            );
        }
        let keys = [(a0, p0.public_key()), (a1, p1.public_key())].into();
        let by = |msg: B256, who: Address| signer_msg(msg, who, Some(&keys));
        let mut follower = v06_test_follower(core.clone());
        let spec = core.spec.clone();

        let block_info = xone_primitives::BlockInfo {
            hash: parent.hash(),
            round: 0,
            number: 0,
        };
        let qc_msg_hash = xone_consensus::v2::cert::vote_digest(&block_info, 0);
        let vote_payload = xone_consensus::v2::cert::vote_payload(&block_info, 0);
        let bitmap = xone_primitives::encode_signer_bitmap(&[0, 1]).unwrap();
        let hybrid_qc: Vec<(alloy_primitives::Bytes, alloy_primitives::Bytes)> =
            [(&k0, &p0), (&k1, &p1)]
                .iter()
                .map(|(k, p)| v06_hybrid_sig(&spec, k, p, Domain::VoteV2, &vote_payload))
                .collect();

        let make_header = |sigs_root: B256, validator: B256| Header {
            parent_hash: parent.hash(),
            coinbase: a0,
            number: 1,
            gas_limit: parent.gas_limit,
            uncle_hash: keccak256([0xc0]),
            tx_root: alloy_primitives::TxHash::from(alloy_primitives::hex!(
                "56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"
            )),
            receipt_root: alloy_primitives::TxHash::from(alloy_primitives::hex!(
                "56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"
            )),
            state_root: parent.state_root,
            validators: alloy_primitives::Bytes::from([a0.as_slice(), a1.as_slice()].concat()),
            difficulty: alloy_primitives::U256::from(1),
            timestamp: parent.timestamp + 2,
            extra_data: xone_primitives::ExtraFieldsV3 {
                round: 2,
                quorum_cert: xone_primitives::QuorumCertV3 {
                    proposed_block_info: block_info.clone(),
                    gap_number: 0,
                    signer_bitmap: bitmap,
                    sigs_root,
                },
            }
            .encode_extra(),
            validator: alloy_primitives::Bytes::copy_from_slice(validator.as_slice()),
            epoch_proof_hash: Some(B256::ZERO),
            ..Header::default()
        };
        let empty_body = Body {
            transactions: Vec::new(),
            uncles: Vec::new(),
            withdrawals: None,
            epoch_proof: None,
        };
        let store = |follower: &mut Follower, hash: B256, sidecar: &ConsensusSidecarPayload| {
            let chunk = SidecarChunk {
                epoch: 0,
                block_hash: hash,
                scheme_id: 1,
                chunk_index: 0,
                chunk_count: 1,
                payload: sidecar.encode().unwrap(),
            };
            follower
                .pq
                .as_mut()
                .unwrap()
                .originate_sidecar(&chunk)
                .unwrap();
        };
        let flip = |b: &alloy_primitives::Bytes, at: usize| {
            let mut v = b.to_vec();
            v[at] ^= 0x01;
            alloy_primitives::Bytes::from(v)
        };
        let concat = |a: &alloy_primitives::Bytes, b: &alloy_primitives::Bytes| {
            alloy_primitives::Bytes::from([a.as_ref(), b.as_ref()].concat())
        };

        // Hybrid, concatenated: qc_sigs and seal_sig are ecdsa || pq.
        let qc: Vec<alloy_primitives::Bytes> =
            hybrid_qc.iter().map(|(ec, pq)| concat(ec, pq)).collect();
        // The seal is made on the V2 header, before its extra is rewritten to ExtraFieldsV3,
        // so it signs v2_sig_hash of the V2 header rebuilt from the QC signatures.
        let seal_msg = {
            let mut v2 = make_header(B256::ZERO, B256::ZERO);
            v2.extra_data = alloy_primitives::Bytes::from(
                xone_primitives::ExtraFieldsV2 {
                    round: 2,
                    quorum_cert: xone_primitives::QuorumCert {
                        proposed_block_info: block_info.clone(),
                        signatures: qc.clone(),
                        gap_number: 0,
                    },
                }
                .encode_extra(),
            );
            spec.v2_sig_hash(&v2)
        };
        let (seal_ec, seal_pq) =
            v06_hybrid_sig(&spec, &k0, &p0, Domain::SealV2, seal_msg.as_slice());
        let seal = concat(&seal_ec, &seal_pq);
        let root = xone_primitives::compute_sigs_root(&qc, &seal);
        let hdr = make_header(root, xone_primitives::compute_validator_seal_hash(&seal));
        let good = ConsensusSidecarPayload {
            block_hash: hdr.hash(),
            qc_sigs: qc.clone(),
            seal_sig: seal.clone(),
            ecdsa: None,
        };

        // 1. Tampered post-quantum half of the seal (ECDSA half valid): rejected, not cached.
        let bad_seal = concat(&seal_ec, &flip(&seal_pq, 10));
        let bad_seal_hdr = make_header(
            xone_primitives::compute_sigs_root(&qc, &bad_seal),
            xone_primitives::compute_validator_seal_hash(&bad_seal),
        );
        let bad = ConsensusSidecarPayload {
            block_hash: bad_seal_hdr.hash(),
            qc_sigs: qc.clone(),
            seal_sig: bad_seal.clone(),
            ecdsa: None,
        };
        store(&mut follower, bad_seal_hdr.hash(), &bad);
        let err = follower
            .import(vec![(bad_seal_hdr.clone(), empty_body.clone())])
            .await
            .unwrap_err();
        assert!(err.0.contains("sidecar"), "unexpected error: {}", err.0);
        let cache = core.v06.sig_cache();
        assert!(!cache.contains(&bad_seal, by(seal_msg, a0)));
        assert!(cache.contains(&qc[0], by(qc_msg_hash, a0)));

        // 2. Tampered post-quantum half of QC signature 1 (ECDSA half valid): rejected, not cached.
        let mut bad_qc = qc.clone();
        bad_qc[1] = concat(&hybrid_qc[1].0, &flip(&hybrid_qc[1].1, 10));
        let bad_qc_hdr = make_header(
            xone_primitives::compute_sigs_root(&bad_qc, &seal),
            xone_primitives::compute_validator_seal_hash(&seal),
        );
        let bad = ConsensusSidecarPayload {
            block_hash: bad_qc_hdr.hash(),
            qc_sigs: bad_qc.clone(),
            seal_sig: seal.clone(),
            ecdsa: None,
        };
        store(&mut follower, bad_qc_hdr.hash(), &bad);
        let err = follower
            .import(vec![(bad_qc_hdr, empty_body.clone())])
            .await
            .unwrap_err();
        assert!(
            err.0.contains("QC signature"),
            "unexpected error: {}",
            err.0
        );
        assert!(!cache.contains(&bad_qc[1], by(qc_msg_hash, a1)));

        // 3. Valid hybrid sidecar: the block imports.
        store(&mut follower, hdr.hash(), &good);
        let n = follower
            .import(vec![(hdr.clone(), empty_body.clone())])
            .await
            .unwrap_or_else(|e| panic!("valid hybrid v0.6 block refused: {}", e.0));
        assert_eq!(n, 1);
        assert_eq!(core.head().0, 1);
        assert!(cache.contains(&seal, by(seal_msg, a0)));
        assert!(cache.contains(&qc[1], by(qc_msg_hash, a1)));

        // 4. Stage P1 split encoding on a fresh chain: PQ halves in qc_sigs/seal_sig, the ECDSA
        // counterparts beside them. A tampered PQ half is rejected and not cached.
        {
            let tmp = tempfile::Builder::new()
                .prefix("xone-v06-p1-")
                .tempdir()
                .unwrap();
            let mut spec = xone_chainspec::load_custom(&table).unwrap();
            spec.set_pq_devnet(true);
            spec.pq_v06_sidecar_block = xone_chainspec::ForkBlock::At(1);
            let core = Arc::new(Core::open(spec, &genesis, &tmp.path().join("xone"), 0).unwrap());
            {
                let vote: std::collections::BTreeMap<Address, alloy_primitives::Bytes> =
                    [(a0, p0.public_key()), (a1, p1.public_key())].into();
                let mut h = core.hist.write();
                h.pq.by_gap.insert(
                    0,
                    crate::services::hist::PqGap {
                        member: None,
                        hash: gap0,
                        seal: vote.clone(),
                        vote,
                        timeout: Default::default(),
                    },
                );
            }
            let mut follower = v06_test_follower(core.clone());
            let arr = |b: &alloy_primitives::Bytes| -> [u8; 65] { b.as_ref().try_into().unwrap() };
            let p1_qc: Vec<alloy_primitives::Bytes> =
                hybrid_qc.iter().map(|(_, pq)| pq.clone()).collect();
            let ec_qc: Vec<[u8; 65]> = hybrid_qc.iter().map(|(ec, _)| arr(ec)).collect();
            let root = |pq_qc: &[alloy_primitives::Bytes], pq_seal: &alloy_primitives::Bytes| {
                xone_primitives::compute_sigs_root_hybrid(pq_qc, pq_seal, &ec_qc, &arr(&seal_ec))
            };
            let vhash = |pq_seal: &alloy_primitives::Bytes| {
                xone_primitives::compute_validator_seal_hash_hybrid(pq_seal, &arr(&seal_ec))
            };
            let side = |h: &Header,
                        pq_qc: &[alloy_primitives::Bytes],
                        pq_seal: &alloy_primitives::Bytes| {
                ConsensusSidecarPayload {
                    block_hash: h.hash(),
                    qc_sigs: pq_qc.to_vec(),
                    seal_sig: pq_seal.clone(),
                    ecdsa: Some(xone_net::pq_sidecar::HybridEcdsaSigs {
                        qc_sigs: ec_qc.clone(),
                        seal_sig: arr(&seal_ec),
                    }),
                }
            };
            let cache = core.v06.sig_cache();
            let key = |pq: &alloy_primitives::Bytes, ec: &alloy_primitives::Bytes| {
                alloy_primitives::Bytes::from([pq.as_ref(), ec.as_ref()].concat())
            };
            let bad_seal_pq = flip(&seal_pq, 10);
            let h = make_header(root(&p1_qc, &bad_seal_pq), vhash(&bad_seal_pq));
            store(&mut follower, h.hash(), &side(&h, &p1_qc, &bad_seal_pq));
            let err = follower
                .import(vec![(h.clone(), empty_body.clone())])
                .await
                .unwrap_err();
            assert!(err.0.contains("seal"), "unexpected error: {}", err.0);
            assert!(!cache.contains(&key(&bad_seal_pq, &seal_ec), by(seal_msg, a0)));

            let mut bad_qc = p1_qc.clone();
            bad_qc[1] = flip(&hybrid_qc[1].1, 10);
            let h = make_header(root(&bad_qc, &seal_pq), vhash(&seal_pq));
            store(&mut follower, h.hash(), &side(&h, &bad_qc, &seal_pq));
            let err = follower
                .import(vec![(h.clone(), empty_body.clone())])
                .await
                .unwrap_err();
            assert!(
                err.0.contains("QC signature"),
                "unexpected error: {}",
                err.0
            );
            assert!(!cache.contains(&key(&bad_qc[1], &hybrid_qc[1].0), by(qc_msg_hash, a1)));

            let h = make_header(root(&p1_qc, &seal_pq), vhash(&seal_pq));
            store(&mut follower, h.hash(), &side(&h, &p1_qc, &seal_pq));
            let n = follower
                .import(vec![(h.clone(), empty_body.clone())])
                .await
                .unwrap_or_else(|e| panic!("valid P1 hybrid v0.6 block refused: {}", e.0));
            assert_eq!(n, 1);
            assert!(cache.contains(&key(&seal_pq, &seal_ec), by(seal_msg, a0)));
        }

        // 5. Pure-PQ stage (v0.5 Stage 4): QC signatures and the seal are bare PQ signatures.
        {
            let tmp = tempfile::Builder::new()
                .prefix("xone-v06-pure-")
                .tempdir()
                .unwrap();
            let mut spec0 = xone_chainspec::load_custom(&table).unwrap();
            spec0.set_pq_devnet(true);
            spec0.pq_v06_sidecar_block = xone_chainspec::ForkBlock::At(1);
            spec0.pq_v05_stage4_block = xone_chainspec::ForkBlock::At(0);
            let core = Arc::new(Core::open(spec0, &genesis, &tmp.path().join("xone"), 0).unwrap());
            {
                let vote: std::collections::BTreeMap<Address, alloy_primitives::Bytes> =
                    [(a0, p0.public_key()), (a1, p1.public_key())].into();
                let mut h = core.hist.write();
                h.pq.by_gap.insert(
                    0,
                    crate::services::hist::PqGap {
                        member: None,
                        hash: gap0,
                        seal: vote.clone(),
                        vote,
                        timeout: Default::default(),
                    },
                );
            }
            let mut follower = v06_test_follower(core.clone());
            let spec = core.spec.clone();
            let m_vote = xone_consensus::v2::hybrid::message(Domain::VoteV2, &spec, &vote_payload);
            let pure_qc: Vec<alloy_primitives::Bytes> = [&p0, &p1]
                .iter()
                .map(|p| alloy_primitives::Bytes::from(p.sign(&m_vote).unwrap()))
                .collect();
            // The rebuilt V2 header carries the pure-PQ QC signatures, so its seal digest differs.
            let pure_seal_msg = {
                let mut v2 = make_header(B256::ZERO, B256::ZERO);
                v2.extra_data = alloy_primitives::Bytes::from(
                    xone_primitives::ExtraFieldsV2 {
                        round: 2,
                        quorum_cert: xone_primitives::QuorumCert {
                            proposed_block_info: block_info.clone(),
                            signatures: pure_qc.clone(),
                            gap_number: 0,
                        },
                    }
                    .encode_extra(),
                );
                spec.v2_sig_hash(&v2)
            };
            let m_seal = xone_consensus::v2::hybrid::message(
                Domain::SealV2,
                &spec,
                pure_seal_msg.as_slice(),
            );
            let pure_seal = alloy_primitives::Bytes::from(p0.sign(&m_seal).unwrap());
            let mk = |q: &[alloy_primitives::Bytes], s: &alloy_primitives::Bytes| {
                let h = make_header(
                    xone_primitives::compute_sigs_root(q, s),
                    xone_primitives::compute_validator_seal_hash(s),
                );
                let sc = ConsensusSidecarPayload {
                    block_hash: h.hash(),
                    qc_sigs: q.to_vec(),
                    seal_sig: s.clone(),
                    ecdsa: None,
                };
                (h, sc)
            };
            let cache = core.v06.sig_cache();
            let bad_seal = flip(&pure_seal, 10);
            let (h, sc) = mk(&pure_qc, &bad_seal);
            store(&mut follower, h.hash(), &sc);
            let err = follower
                .import(vec![(h.clone(), empty_body.clone())])
                .await
                .unwrap_err();
            assert!(err.0.contains("seal"), "unexpected error: {}", err.0);
            assert!(!cache.contains(&bad_seal, by(pure_seal_msg, a0)));

            let mut bad_qc = pure_qc.clone();
            bad_qc[1] = flip(&pure_qc[1], 10);
            let (h, sc) = mk(&bad_qc, &pure_seal);
            store(&mut follower, h.hash(), &sc);
            let err = follower
                .import(vec![(h.clone(), empty_body.clone())])
                .await
                .unwrap_err();
            assert!(
                err.0.contains("QC signature"),
                "unexpected error: {}",
                err.0
            );
            assert!(!cache.contains(&bad_qc[1], by(qc_msg_hash, a1)));

            let (h, sc) = mk(&pure_qc, &pure_seal);
            store(&mut follower, h.hash(), &sc);
            let n = follower
                .import(vec![(h.clone(), empty_body.clone())])
                .await
                .unwrap_or_else(|e| panic!("valid pure-PQ v0.6 block refused: {}", e.0));
            assert_eq!(n, 1);
            assert!(cache.contains(&pure_seal, by(pure_seal_msg, a0)));

            // 6. The same block with a committed body proof: alone (control), then in a batch whose
            // second block fails.
            let proof = xone_net::pq_sidecar::BlockEpochProof {
                epoch: 0,
                proof_bytes: alloy_primitives::Bytes::from_static(&[0xe1; 32]),
            };
            let seal = {
                let mut v2 = make_header(B256::ZERO, B256::ZERO);
                v2.epoch_proof_hash = Some(proof.proof_hash());
                v2.extra_data = alloy_primitives::Bytes::from(
                    xone_primitives::ExtraFieldsV2 {
                        round: 2,
                        quorum_cert: xone_primitives::QuorumCert {
                            proposed_block_info: block_info.clone(),
                            signatures: pure_qc.clone(),
                            gap_number: 0,
                        },
                    }
                    .encode_extra(),
                );
                let m = xone_consensus::v2::hybrid::message(
                    Domain::SealV2,
                    &spec,
                    spec.v2_sig_hash(&v2).as_slice(),
                );
                alloy_primitives::Bytes::from(p0.sign(&m).unwrap())
            };
            let mut h = make_header(
                xone_primitives::compute_sigs_root(&pure_qc, &seal),
                xone_primitives::compute_validator_seal_hash(&seal),
            );
            h.epoch_proof_hash = Some(proof.proof_hash());
            let sc = ConsensusSidecarPayload {
                block_hash: h.hash(),
                qc_sigs: pure_qc.clone(),
                seal_sig: seal,
                ecdsa: None,
            };
            let body = Body {
                epoch_proof: Some(proof.encode_body_item()),
                ..empty_body.clone()
            };
            let bad = Header {
                parent_hash: h.hash(),
                number: 2,
                timestamp: h.timestamp + 2,
                ..Header::default()
            };
            let want = Some((1, proof.proof_hash()));
            for with_bad in [false, true] {
                core.unwind_to(0).unwrap();
                follower.pq_advance_head();
                let pq = follower.pq.as_mut().unwrap();
                pq.set_v06_block(1);
                assert_eq!(core.v06.committed_proof(0), None);
                assert_eq!(pq.inclusion_index().committed_proof(0), None);
                pq.on_head(1);
                pq.publish_local_proof(xone_net::pq_epoch_proof::EpochProof {
                    epoch: 0,
                    circuit_version: 1,
                    last_block_hash: B256::ZERO,
                    headers_root: B256::ZERO,
                    pq_keys_root: B256::ZERO,
                    public_inputs_hash: None,
                    proof: proof.proof_bytes.clone(),
                });
                // the previous round's commit can prune the epoch 0 sidecar
                if !pq.gossip().sidecars().is_complete(0, h.hash()) {
                    store(&mut follower, h.hash(), &sc);
                }
                let mut batch = vec![(h.clone(), body.clone())];
                if with_bad {
                    batch.push((bad.clone(), empty_body.clone()));
                }
                let r = follower.import(batch).await;
                match &r {
                    Ok(n) => assert_eq!((*n, with_bad), (1, false)),
                    Err((e, _)) => assert!(with_bad && e.starts_with("block 2:"), "{e}"),
                }
                assert_eq!(core.canonical_hash(1), Some(h.hash()), "{r:?}");
                follower.pq_advance_head();
                follower.pq_advance_head();
                let pq = follower.pq.as_ref().unwrap();
                assert_eq!(
                    (
                        core.v06.committed_proof(0),
                        pq.inclusion_index().committed_proof(0),
                    ),
                    (want, want),
                    "with_bad={with_bad} import={r:?}"
                );
            }
        }
    }

    #[cfg(feature = "pq-devnet")]
    #[test]
    fn v06_live_reorg_invalidates_core_and_pq_gossip_inclusion_index() {
        let tmp = tempfile::Builder::new()
            .prefix("xone-v06-reorg-")
            .tempdir()
            .unwrap();
        let dir = tmp.path().to_path_buf();
        let net = xone_chainspec::Network::Apothem;
        let core = Arc::new(
            Core::open(net.spec(), &net.genesis().unwrap(), &dir.join("xone"), 0).unwrap(),
        );
        {
            use std::io::BufRead;
            let path = concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../conformance/vectors/replay/apothem-0-1800.jsonl.gz"
            );
            let gz = flate2::read::GzDecoder::new(std::fs::File::open(path).unwrap());
            for line in std::io::BufReader::new(gz).lines().skip(1).take(5) {
                let v: serde_json::Value = serde_json::from_str(&line.unwrap()).unwrap();
                let raw = alloy_primitives::hex::decode(v["raw"].as_str().unwrap()).unwrap();
                let b: xone_net::eth::Block = alloy_rlp::Decodable::decode(&mut &raw[..]).unwrap();
                let body = Body {
                    transactions: b.transactions.iter().map(from_wire).collect(),
                    uncles: b.uncles.clone(),
                    withdrawals: None,
                    epoch_proof: None,
                };
                core.import(b.header, body, now()).unwrap();
            }
        }
        let mut follower = v06_test_follower(core);
        let h0 = B256::repeat_byte(0xa0);
        let h1 = B256::repeat_byte(0xa1);
        follower.core.v06.record_committed_proof(0, 2, h0);
        follower.core.v06.record_committed_proof(1, 4, h1);
        follower
            .pq
            .as_mut()
            .unwrap()
            .inclusion_index_mut()
            .record_committed_proof(0, 2, h0);
        follower
            .pq
            .as_mut()
            .unwrap()
            .inclusion_index_mut()
            .record_committed_proof(1, 4, h1);

        // Live reorg unwinds above block 3: Core::unwind_to invalidates Core.v06 and records fork 3.
        follower.core.unwind_to(3).unwrap();
        assert_eq!(follower.core.v06.committed_proof(0), Some((2, h0)));
        assert_eq!(follower.core.v06.committed_proof(1), None);

        // Follower::pq_advance_head syncs the reorg into NodePqGossip::on_reorg_v06.
        follower.pq_advance_head();
        let pq = follower.pq.as_ref().unwrap();
        assert_eq!(pq.inclusion_index().committed_proof(0), Some((2, h0)));
        assert_eq!(pq.inclusion_index().committed_proof(1), None);

        // A replacement branch re-proves epoch 1 at the orphaned height before the head advances:
        // its new hash replaces the orphaned one and survives.
        let old = xone_net::pq_sidecar::BlockEpochProof {
            epoch: 1,
            proof_bytes: alloy_primitives::Bytes::from_static(&[0xa1]),
        };
        let new = xone_net::pq_sidecar::BlockEpochProof {
            epoch: 1,
            proof_bytes: alloy_primitives::Bytes::from_static(&[0xb1]),
        };
        assert_ne!(old.proof_hash(), new.proof_hash());
        follower.pq_record_v06_commits(&[(4, Some(old))]);
        follower.core.v06.reorg_above(3);
        follower.pq_record_v06_commits(&[(4, Some(new.clone()))]);
        follower.pq_advance_head();
        let want = Some((4, new.proof_hash()));
        assert_eq!(follower.core.v06.committed_proof(1), want);
        let pq = follower.pq.as_ref().unwrap();
        assert_eq!(pq.inclusion_index().committed_proof(1), want);
        assert!(pq.inclusion_index().is_proved(0));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Blocks 1..=3 of the Apothem replay fixture, on a chain whose v0.6 fork is block 3.
    #[cfg(feature = "pq-devnet")]
    fn v06_partial_batch() -> (tempfile::TempDir, Follower, Vec<(Header, Body)>) {
        use std::io::BufRead;
        let tmp = tempfile::Builder::new()
            .prefix("xone-v06-partial-")
            .tempdir()
            .unwrap();
        let net = xone_chainspec::Network::Apothem;
        let mut spec = net.spec();
        spec.pq_v06_sidecar_block = xone_chainspec::ForkBlock::At(3);
        let core = Arc::new(
            Core::open(spec, &net.genesis().unwrap(), &tmp.path().join("xone"), 0).unwrap(),
        );
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../conformance/vectors/replay/apothem-0-1800.jsonl.gz"
        );
        let gz = flate2::read::GzDecoder::new(std::fs::File::open(path).unwrap());
        let blocks = std::io::BufReader::new(gz)
            .lines()
            .skip(1)
            .take(3)
            .map(|line| {
                let v: serde_json::Value = serde_json::from_str(&line.unwrap()).unwrap();
                let raw = alloy_primitives::hex::decode(v["raw"].as_str().unwrap()).unwrap();
                let b: xone_net::eth::Block = alloy_rlp::Decodable::decode(&mut &raw[..]).unwrap();
                let body = Body {
                    transactions: b.transactions.iter().map(from_wire).collect(),
                    uncles: b.uncles.clone(),
                    withdrawals: None,
                    epoch_proof: None,
                };
                (b.header, body)
            })
            .collect();
        let mut follower = v06_test_follower(core);
        follower.pq = None;
        (tmp, follower, blocks)
    }

    #[cfg(feature = "pq-devnet")]
    #[tokio::test]
    async fn v06_partial_batch_does_not_record_an_unimported_proof() {
        let (_tmp, mut follower, mut blocks) = v06_partial_batch();
        let proof = xone_net::pq_sidecar::BlockEpochProof {
            epoch: 0,
            proof_bytes: alloy_primitives::Bytes::from_static(&[1]),
        };
        blocks[2].1.epoch_proof = Some(proof.encode_body_item());
        follower.halt = Arc::new(crate::syncstop::Halt::new(Some(2), None));
        assert_eq!(follower.import(blocks).await.unwrap(), 2);
        assert_eq!(follower.core.head().0, 2);
        assert_eq!(follower.core.v06.committed_proof(0), None);
    }

    /// A body proof of an epoch that ends earlier in the same batch no longer fails the whole
    /// batch for want of epoch roots: the blocks before it import, then the epoch roots are
    /// recorded from the chain and the proof is checked.
    #[cfg(feature = "pq-devnet")]
    #[tokio::test]
    async fn v06_body_proof_of_an_epoch_in_the_same_batch_imports_the_blocks_before_it() {
        let proof = |epoch| xone_net::pq_sidecar::BlockEpochProof {
            epoch,
            proof_bytes: alloy_primitives::Bytes::from_static(&[1]),
        };
        // One-block PQ epochs, so epoch 1 ends at block 1 inside the batch 1..=3.
        let (_tmp, mut follower, mut blocks) = v06_partial_batch();
        follower.pq = Some(crate::services::pq_gossip::NodePqGossip::new(1, 1));
        blocks[2].1.epoch_proof = Some(proof(1).encode_body_item());
        let err = follower.import(blocks).await.unwrap_err();
        assert_eq!(follower.core.head().0, 2, "blocks 1 and 2 import first");
        // Block 3 is then checked against the epoch 1 roots read from the chain; this fixture's
        // registry holds no key root, so its junk proof is refused there.
        assert!(err.0.starts_with("block 3:"), "{}", err.0);
        assert!(err.0.contains("no committed epoch roots"), "{}", err.0);
    }

    /// An epoch that ends on a branch is not checked against recorded roots, which are of the chain
    /// that the adoption drops: the proof waits for the adoption, which reads the roots of the branch
    /// Before, the recorded roots refused a correct proof, and no roots let a bad one pass.
    #[cfg(feature = "pq-devnet")]
    #[tokio::test]
    async fn v06_branch_proof_of_an_epoch_that_ends_in_it_waits_for_the_adoption() {
        use crate::services::pq_gossip::EpochRoots;
        let proof = xone_net::pq_sidecar::BlockEpochProof {
            epoch: 1,
            proof_bytes: alloy_primitives::Bytes::from_static(&[1]),
        };
        // One-block PQ epochs: epoch 1 ends at block 1, inside the branch 1..=3.
        let (_tmp, mut follower, mut blocks) = v06_partial_batch();
        let mut pq = crate::services::pq_gossip::NodePqGossip::new(1, 1);
        let one = B256::repeat_byte(1);
        pq.record_committed_epoch(
            1,
            EpochRoots {
                last_block_hash: one,
                headers_root: one,
                pq_keys_root: one,
                min_quorum: 1,
                public_inputs_hash: None,
                stark: false,
            },
        );
        follower.pq = Some(pq);
        blocks[2].1.epoch_proof = Some(proof.encode_body_item());
        let (_, proofs) = follower.check_v06_branch_blocks(&blocks).unwrap();
        assert_eq!(proofs.len(), 1);
        assert_eq!(proofs[&blocks[2].0.hash()], proof);

        // The adoption check reads the roots from the chain as it is then: block 1 is on it, and this
        // fixture's registry holds no key root, so the proof is refused, as `import_part` refuses it.
        assert_eq!(follower.import(blocks[..2].to_vec()).await.unwrap(), 2);
        let (e, fault) =
            check_branch_epoch_proof(&follower.core, 1, &blocks[2].0, &proof).unwrap_err();
        assert!(e.contains("no committed epoch roots"), "{e}");
        assert_eq!(fault, Fault::Sender);
    }

    #[cfg(feature = "pq-devnet")]
    #[test]
    fn v06_live_drain_local_sidecars_originates_0xe5_frames_to_pq_peers() {
        use xone_net::pq_sidecar::ConsensusSidecarPayload;

        let tmp = tempfile::Builder::new()
            .prefix("xone-v06-drain-")
            .tempdir()
            .unwrap();
        let dir = tmp.path().to_path_buf();
        let net = xone_chainspec::Network::Apothem;
        let core = Arc::new(
            Core::open(net.spec(), &net.genesis().unwrap(), &dir.join("xone"), 0).unwrap(),
        );
        let mut follower = v06_test_follower(core);
        let peer = PeerId::repeat_byte(0x77);
        follower.pq.as_mut().unwrap().on_connected(peer, 111);

        let sidecar = ConsensusSidecarPayload {
            block_hash: B256::repeat_byte(0x5a),
            qc_sigs: vec![alloy_primitives::Bytes::from_static(&[0x11; 65])],
            seal_sig: alloy_primitives::Bytes::from_static(&[0x22; 65]),
            ecdsa: None,
        };
        follower.core.v06.push_local_sidecar(2, sidecar.clone());

        // Live pq_advance_head drains Core.v06 local sidecars and originates 0xe5 frames.
        follower.pq_advance_head();

        assert!(follower.core.v06.drain_local_sidecars().is_empty());
        let stored = follower
            .pq
            .as_ref()
            .unwrap()
            .gossip()
            .sidecars()
            .get(2, sidecar.block_hash)
            .expect("drained sidecar stored in NodePqGossip sidecar store");
        assert_eq!(stored, sidecar.encode().unwrap());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "pq-devnet")]
    #[test]
    fn v06_local_sidecar_that_does_not_encode_is_logged_and_does_not_stop_the_next_one() {
        use xone_net::pq_sidecar::ConsensusSidecarPayload;

        let tmp = tempfile::tempdir().unwrap();
        let net = xone_chainspec::Network::Apothem;
        let core = Arc::new(
            Core::open(
                net.spec(),
                &net.genesis().unwrap(),
                &tmp.path().join("xone"),
                0,
            )
            .unwrap(),
        );
        let mut follower = v06_test_follower(core);
        let sidecar = |hash: u8, n: usize| ConsensusSidecarPayload {
            block_hash: B256::repeat_byte(hash),
            qc_sigs: vec![alloy_primitives::Bytes::from(vec![0x11; 10_000]); n],
            seal_sig: alloy_primitives::Bytes::from_static(&[0x22; 65]),
            ecdsa: None,
        };
        follower.core.v06.push_local_sidecar(2, sidecar(0x5a, 108));
        follower.core.v06.push_local_sidecar(2, sidecar(0x5b, 2));

        let mut sent = 0;
        let log = crate::services::rpc::builder_tests::captured_lines(|| {
            sent = follower.pq_drain_local_sidecars();
        });
        assert_eq!(sent, 1);
        let store = follower.pq.as_ref().unwrap().gossip().sidecars();
        assert!(store.get(2, B256::repeat_byte(0x5a)).is_none());
        assert!(store.get(2, B256::repeat_byte(0x5b)).is_some());
        let errors: Vec<_> = log.iter().filter(|l| l.starts_with("ERROR")).collect();
        assert_eq!(errors.len(), 1, "{log:?}");
        assert!(errors[0].contains("qc_sigs=108"), "{log:?}");
    }

    #[cfg(feature = "pq-devnet")]
    #[tokio::test]
    async fn v06_import_batch_records_only_canonical_block_proofs() {
        use xone_consensus::v2::hybrid::PqKey;
        use xone_net::pq_epoch_proof::{EpochProof, CIRCUIT_VERSION_V06};
        use xone_net::pq_sidecar::{BlockEpochProof, ConsensusSidecarPayload, SidecarChunk};
        use xone_primitives::Domain;

        let build_fixture = |prefix: &str, ep0_bytes: &'static [u8], ep1_bytes: &'static [u8]| {
            let k0 = secp256k1::SecretKey::from_secret_bytes([0x11; 32]).unwrap();
            let k1 = secp256k1::SecretKey::from_secret_bytes([0x22; 32]).unwrap();
            let a0 = v06_ecdsa_address(&k0);
            let a1 = v06_ecdsa_address(&k1);
            let (p0, p1) = (PqKey::from_seed(&[0x51; 32]), PqKey::from_seed(&[0x52; 32]));

            let tmp = tempfile::Builder::new().prefix(prefix).tempdir().unwrap();
            let (genesis_json, table) = crate::dev::chain_with_v2(
                &[a0, a1],
                2,
                crate::dev::CHAIN_ID,
                crate::dev::Upgrades::Devnet,
            )
            .unwrap();
            let mut spec = xone_chainspec::load_custom(&table).unwrap();
            spec.set_pq_devnet(true);
            spec.pq_v06_sidecar_block = xone_chainspec::ForkBlock::At(1);
            let genesis = xone_chainspec::Genesis::from_json(&genesis_json).unwrap();
            let core = Arc::new(Core::open(spec, &genesis, &tmp.path().join("xone"), 0).unwrap());
            let parent = core.hist.read().tip().header.clone();
            let gap0 = core.hist.read().hash_at(0).unwrap();
            {
                let vote: std::collections::BTreeMap<Address, alloy_primitives::Bytes> =
                    [(a0, p0.public_key()), (a1, p1.public_key())].into();
                let mut h = core.hist.write();
                h.pq.by_gap.insert(
                    0,
                    crate::services::hist::PqGap {
                        member: None,
                        hash: gap0,
                        seal: vote.clone(),
                        vote,
                        timeout: Default::default(),
                    },
                );
            }
            let mut follower = v06_test_follower(core.clone());
            let spec = core.spec.clone();

            let ep0 = BlockEpochProof {
                epoch: 0,
                proof_bytes: alloy_primitives::Bytes::from_static(ep0_bytes),
            };
            let ep1 = BlockEpochProof {
                epoch: 1,
                proof_bytes: alloy_primitives::Bytes::from_static(ep1_bytes),
            };
            follower.pq.as_mut().unwrap().on_head(1);
            for ep in [&ep0, &ep1] {
                follower
                    .pq
                    .as_mut()
                    .unwrap()
                    .publish_local_proof(EpochProof {
                        epoch: ep.epoch,
                        circuit_version: CIRCUIT_VERSION_V06,
                        last_block_hash: B256::repeat_byte(0x10 + ep.epoch as u8),
                        headers_root: B256::repeat_byte(0x20 + ep.epoch as u8),
                        pq_keys_root: B256::repeat_byte(0x30 + ep.epoch as u8),
                        public_inputs_hash: Some(B256::repeat_byte(0x40 + ep.epoch as u8)),
                        proof: ep.proof_bytes.clone(),
                    });
            }

            let block_info = xone_primitives::BlockInfo {
                hash: parent.hash(),
                round: 0,
                number: 0,
            };
            let vote_payload = xone_consensus::v2::cert::vote_payload(&block_info, 0);
            let bitmap = xone_primitives::encode_signer_bitmap(&[0, 1]).unwrap();
            let hybrid_qc: Vec<(alloy_primitives::Bytes, alloy_primitives::Bytes)> =
                [(&k0, &p0), (&k1, &p1)]
                    .iter()
                    .map(|(k, p)| v06_hybrid_sig(&spec, k, p, Domain::VoteV2, &vote_payload))
                    .collect();
            let qc: Vec<alloy_primitives::Bytes> = hybrid_qc
                .iter()
                .map(|(ec, pq)| alloy_primitives::Bytes::from([ec.as_ref(), pq.as_ref()].concat()))
                .collect();

            let make_b1 = |sigs_root: B256, validator: B256| Header {
                parent_hash: parent.hash(),
                coinbase: a0,
                number: 1,
                gas_limit: parent.gas_limit,
                uncle_hash: keccak256([0xc0]),
                tx_root: alloy_primitives::TxHash::from(alloy_primitives::hex!(
                    "56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"
                )),
                receipt_root: alloy_primitives::TxHash::from(alloy_primitives::hex!(
                    "56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"
                )),
                state_root: parent.state_root,
                validators: alloy_primitives::Bytes::from([a0.as_slice(), a1.as_slice()].concat()),
                difficulty: alloy_primitives::U256::from(1),
                timestamp: parent.timestamp + 2,
                extra_data: xone_primitives::ExtraFieldsV3 {
                    round: 2,
                    quorum_cert: xone_primitives::QuorumCertV3 {
                        proposed_block_info: block_info.clone(),
                        gap_number: 0,
                        signer_bitmap: bitmap,
                        sigs_root,
                    },
                }
                .encode_extra(),
                validator: alloy_primitives::Bytes::copy_from_slice(validator.as_slice()),
                epoch_proof_hash: Some(ep0.proof_hash()),
                ..Header::default()
            };
            let seal_msg = {
                let mut v2 = make_b1(B256::ZERO, B256::ZERO);
                v2.extra_data = alloy_primitives::Bytes::from(
                    xone_primitives::ExtraFieldsV2 {
                        round: 2,
                        quorum_cert: xone_primitives::QuorumCert {
                            proposed_block_info: block_info.clone(),
                            signatures: qc.clone(),
                            gap_number: 0,
                        },
                    }
                    .encode_extra(),
                );
                spec.v2_sig_hash(&v2)
            };
            let (seal_ec, seal_pq) =
                v06_hybrid_sig(&spec, &k0, &p0, Domain::SealV2, seal_msg.as_slice());
            let seal = alloy_primitives::Bytes::from([seal_ec.as_ref(), seal_pq.as_ref()].concat());
            let b1_hdr = make_b1(
                xone_primitives::compute_sigs_root(&qc, &seal),
                xone_primitives::compute_validator_seal_hash(&seal),
            );
            let b1_sidecar = ConsensusSidecarPayload {
                block_hash: b1_hdr.hash(),
                qc_sigs: qc,
                seal_sig: seal,
                ecdsa: None,
            };
            follower
                .pq
                .as_mut()
                .unwrap()
                .originate_sidecar(&SidecarChunk {
                    epoch: 0,
                    block_hash: b1_hdr.hash(),
                    scheme_id: 1,
                    chunk_index: 0,
                    chunk_count: 1,
                    payload: b1_sidecar.encode().unwrap(),
                })
                .unwrap();
            let b1_body = Body {
                transactions: Vec::new(),
                uncles: Vec::new(),
                withdrawals: None,
                epoch_proof: Some(ep0.encode_body_item()),
            };

            // Block 2 carries an epoch 1 proof and fails inside Core::import_run (bad parent_hash
            // and no V3 extra so pre-import sidecar verification does not reject it ahead of time).
            let b2_hdr = Header {
                parent_hash: B256::repeat_byte(0xff),
                coinbase: a1,
                number: 2,
                gas_limit: parent.gas_limit,
                uncle_hash: keccak256([0xc0]),
                tx_root: b1_hdr.tx_root,
                receipt_root: b1_hdr.receipt_root,
                state_root: parent.state_root,
                difficulty: alloy_primitives::U256::from(1),
                timestamp: b1_hdr.timestamp + 2,
                epoch_proof_hash: Some(ep1.proof_hash()),
                ..Header::default()
            };
            let b2_body = Body {
                transactions: Vec::new(),
                uncles: Vec::new(),
                withdrawals: None,
                epoch_proof: Some(ep1.encode_body_item()),
            };

            (
                tmp,
                core,
                follower,
                (b1_hdr, b1_body),
                (b2_hdr, b2_body),
                ep0,
                ep1,
            )
        };

        // 1. Full batch succeeds: block 1's epoch proof is recorded in both indexes.
        {
            let (_tmp, core, mut follower, b1, _b2, ep0, _ep1) =
                build_fixture("xone-v06-batch-ok-", &[0x0a, 0x01], &[0x0b, 0x01]);
            let b1_hash = b1.0.hash();
            let n = follower.import(vec![b1]).await.unwrap();
            assert_eq!(n, 1);
            assert_eq!(core.hist.read().number_of(b1_hash), Some(1));
            assert_eq!(core.v06.committed_proof(0), Some((1, ep0.proof_hash())));
            assert_eq!(
                follower
                    .pq
                    .as_ref()
                    .unwrap()
                    .inclusion_index()
                    .committed_proof(0),
                Some((1, ep0.proof_hash()))
            );
        }

        // 2. Partial batch failure: block 1 stays canonical while block 2 fails in Core::import_run.
        // Block 1's proof must be recorded in both indexes; block 2's proof must not be recorded.
        {
            let (_tmp, core, mut follower, b1, b2, ep0, _ep1) =
                build_fixture("xone-v06-batch-partial-", &[0x0a, 0x02], &[0x0b, 0x02]);
            let b1_hash = b1.0.hash();
            let err = follower.import(vec![b1, b2]).await.unwrap_err();
            assert!(!err.0.is_empty());
            assert_eq!(core.hist.read().number_of(b1_hash), Some(1));
            assert_eq!(core.v06.committed_proof(0), Some((1, ep0.proof_hash())));
            assert_eq!(
                follower
                    .pq
                    .as_ref()
                    .unwrap()
                    .inclusion_index()
                    .committed_proof(0),
                Some((1, ep0.proof_hash()))
            );
            assert_eq!(core.v06.committed_proof(1), None);
            assert_eq!(
                follower
                    .pq
                    .as_ref()
                    .unwrap()
                    .inclusion_index()
                    .committed_proof(1),
                None
            );
        }

        // 3. Batch crossing stop_at: block 2 is not imported and its proof must not be recorded.
        {
            let (_tmp, core, mut follower, b1, b2, ep0, _ep1) =
                build_fixture("xone-v06-batch-halt-", &[0x0a, 0x03], &[0x0b, 0x03]);
            follower.halt = Arc::new(crate::syncstop::Halt::new(Some(1), None));
            let b1_hash = b1.0.hash();
            let n = follower.import(vec![b1, b2]).await.unwrap();
            assert_eq!(n, 1);
            assert_eq!(core.hist.read().number_of(b1_hash), Some(1));
            assert_eq!(core.v06.committed_proof(0), Some((1, ep0.proof_hash())));
            assert_eq!(
                follower
                    .pq
                    .as_ref()
                    .unwrap()
                    .inclusion_index()
                    .committed_proof(0),
                Some((1, ep0.proof_hash()))
            );
            assert_eq!(core.v06.committed_proof(1), None);
            assert_eq!(
                follower
                    .pq
                    .as_ref()
                    .unwrap()
                    .inclusion_index()
                    .committed_proof(1),
                None
            );
        }

        // 4. A block made canonical outside the batch path (the proposer's own seal, a branch
        // switch) takes its proof out of the proposer pool too, and a restart keeps it out: an
        // epoch's proof is committed once (5051 halts at 17,101 and 18,001).
        {
            let (tmp, core, follower, b1, _b2, ep0, _ep1) =
                build_fixture("xone-v06-own-seal-", &[0x0a, 0x04], &[0x0b, 0x04]);
            core.v06.note_verified_proof(0, ep0.proof_bytes.clone());
            assert_eq!(
                core.v06.select_oldest_unproven_proof(1).map(|p| p.epoch),
                Some(0),
                "setup: the pooled proof is attachable"
            );
            assert_eq!(
                core.import(b1.0, b1.1, now()).unwrap(),
                xone_sync::chain::Outcome::Extended
            );
            assert_eq!(core.v06.committed_proof(0), Some((1, ep0.proof_hash())));
            assert!(core.v06.select_oldest_unproven_proof(1).is_none());
            // the same proof gossiped again is still not attached
            core.v06.note_verified_proof(0, ep0.proof_bytes.clone());
            assert!(core.v06.select_oldest_unproven_proof(1).is_none());

            // A restart: the in-memory index starts empty, and the start-up scan rebuilds it.
            drop(follower);
            let Ok(mut core) = Arc::try_unwrap(core) else {
                panic!("setup: the core has one owner")
            };
            core.v06 = Arc::new(crate::services::pq_gossip::V06Coordinator::new());
            core.v06.note_verified_proof(0, ep0.proof_bytes.clone());
            assert!(
                core.v06.select_oldest_unproven_proof(1).is_some(),
                "setup: an empty index after the restart"
            );
            core.load_committed_epoch_proofs();
            assert_eq!(core.v06.committed_proof(0), Some((1, ep0.proof_hash())));
            assert!(
                core.v06.select_oldest_unproven_proof(1).is_none(),
                "a restarted proposer attaches a committed proof again"
            );
            drop(tmp);
        }
    }

    /// The historical sync scan runs on the chain task for every tick, vote and PQ message. A call
    /// at an unchanged head reads nothing, however many committed headers (one per block that
    /// repeats a proof) and pooled proofs it holds; a matching commitment is read once.
    #[cfg(feature = "pq-devnet")]
    #[test]
    fn pq_historical_scan_work_per_call_does_not_grow() {
        let reads = |entries: u64, pooled: u64| -> (u64, u64) {
            let tmp = tempfile::Builder::new()
                .prefix("xone-v06-scan-")
                .tempdir()
                .unwrap();
            let net = xone_chainspec::Network::Apothem;
            let mut spec = net.spec();
            spec.set_pq_devnet(true);
            spec.pq_v06_sidecar_block = xone_chainspec::ForkBlock::At(1);
            let core = Arc::new(
                Core::open(spec, &net.genesis().unwrap(), &tmp.path().join("xone"), 0).unwrap(),
            );
            let mut f = v06_test_follower(core);
            let mut known = B256::ZERO;
            {
                let pq = f.pq.as_mut().unwrap();
                pq.on_head(1);
                for e in 0..pooled {
                    let p = xone_net::pq_epoch_proof::EpochProof {
                        epoch: e,
                        circuit_version: 1,
                        last_block_hash: B256::ZERO,
                        headers_root: B256::ZERO,
                        pq_keys_root: B256::ZERO,
                        public_inputs_hash: None,
                        proof: alloy_primitives::Bytes::from(vec![u8::try_from(e).unwrap(); 64]),
                    };
                    known = p.proof_hash();
                    pq.note_known_proof(&p);
                    let _ = pq.publish_local_proof(p);
                    assert!(pq.pooled_proof(e).is_some(), "setup: proof {e} pooled");
                }
            }
            f.pq_historical_sync_scan();
            for n in 0..entries {
                f.pq_hist_committed
                    .insert(n, B256::from(alloy_primitives::U256::from(n + 1)));
            }
            f.pq_hist_committed.insert(entries, known);
            let r0 = f.pq_hist_reads;
            f.pq_historical_sync_scan();
            let r1 = f.pq_hist_reads;
            for _ in 0..10 {
                f.pq_historical_sync_scan();
            }
            (r1 - r0, f.pq_hist_reads - r1)
        };
        // first call: the one known commitment is read; later calls read nothing
        assert_eq!(reads(10, 1), (1, 0));
        assert_eq!(reads(5000, 64), (1, 0));
    }

    #[cfg(feature = "pq-devnet")]
    #[test]
    fn pq_stream_blocks_invalidates_epoch_and_rewinds_on_mid_epoch_reorg() {
        use std::sync::{Arc, Mutex};
        use xone_consensus::v2::pq_epoch_prover::{
            encode_option_b_batch_proof, BatchProof, BatchProofInput, EpochProofEnvelope,
            EpochProofInput, EpochProofVerifier, EpochProverBackend, EpochProverError,
            StreamingBatchConfig, EPOCH_PROOF_ENVELOPE_VERSION,
        };

        struct RecordingBackend(Arc<Mutex<Vec<BatchProofInput>>>);
        impl EpochProverBackend for RecordingBackend {
            fn prove(
                &mut self,
                input: &EpochProofInput,
            ) -> Result<EpochProofEnvelope, EpochProverError> {
                Ok(EpochProofEnvelope {
                    version: EPOCH_PROOF_ENVELOPE_VERSION,
                    epoch: input.epoch,
                    pq_keys_root: input.pq_keys_root,
                    prover_scheme_id: 1,
                    proof_bytes: vec![1u8; 32],
                })
            }
            fn prove_batch(
                &mut self,
                input: &BatchProofInput,
            ) -> Result<BatchProof, EpochProverError> {
                self.0.lock().unwrap().push(input.clone());
                encode_option_b_batch_proof(input)
            }
        }
        struct OkVerifier;
        impl EpochProofVerifier for OkVerifier {
            fn verify(&self, _e: &EpochProofEnvelope, _i: &EpochProofInput) -> bool {
                true
            }
        }

        let recorded = Arc::new(Mutex::new(Vec::<BatchProofInput>::new()));
        let rec_clone = Arc::clone(&recorded);
        let backends = super::super::pq_epoch_prover::EpochProverBackends {
            factory: Arc::new(move || Box::new(RecordingBackend(Arc::clone(&rec_clone)))),
            verifier: Arc::new(OkVerifier),
        };
        let cfg = super::super::pq_epoch_prover::EpochProverConfig {
            enabled: true,
            threads: 1,
            backend: super::super::pq_epoch_prover::EpochProverBackendKind::External,
            batch: StreamingBatchConfig {
                max_blocks_per_batch: 6,
                max_signatures_per_batch: 1_300,
            },
        };
        let prover = Arc::new(
            super::super::pq_epoch_prover::EpochProverDaemon::start(&cfg, false, Some(backends))
                .unwrap(),
        );

        let mut f = super::tests::apothem_follower("pq-reorg-invalidation", 5);
        let mut g = super::super::pq_gossip::NodePqGossip::new(0, 900)
            .with_epoch_prover(Some(Arc::clone(&prover)));
        g.on_head(5);
        f.pq = Some(g);
        f.epoch_prover = Some(Arc::clone(&prover));

        // Initial stream of blocks 0..=5 (6 blocks -> flushes 1 batch).
        f.pq_stream_blocks_to_prover(5);
        let head5_hash = f.core.chain.reader().canonical_hash(5).unwrap();
        assert_eq!(f.pq_streamed_head, Some((5, head5_hash)));
        let deadline = Instant::now() + Duration::from_secs(5);
        while recorded.lock().unwrap().is_empty() {
            assert!(Instant::now() < deadline, "initial batch was not proved");
            std::thread::sleep(Duration::from_millis(5));
        }

        // Case 1: Same-height reorg (hash mismatch at previously streamed height 5).
        // Seed an orphaned hash into epoch 0 first to prove invalidate_epoch drops it.
        f.pq_streamed_head = Some((5, B256::repeat_byte(0xee)));
        f.pq_stream_blocks_to_prover(5);
        assert_eq!(f.pq_streamed_head, Some((5, head5_hash)));
        let deadline = Instant::now() + Duration::from_secs(5);
        while recorded.lock().unwrap().len() < 2 {
            assert!(
                Instant::now() < deadline,
                "re-streamed batch after hash mismatch was not proved"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let restreamed = recorded.lock().unwrap()[1].clone();
        assert_eq!(restreamed.start_block_number, 0);
        assert_eq!(restreamed.end_block_number, 5);
        assert_eq!(restreamed.block_hashes.len(), 6);
        assert!(!restreamed.block_hashes.contains(&B256::repeat_byte(0xee)));

        // Case 2: Backward height rewind (previously streamed head 8 > canonical head 5).
        f.pq_streamed_head = Some((8, B256::repeat_byte(0xdd)));
        f.pq_stream_blocks_to_prover(5);
        assert_eq!(f.pq_streamed_head, Some((5, head5_hash)));
        let deadline = Instant::now() + Duration::from_secs(5);
        while recorded.lock().unwrap().len() < 3 {
            assert!(
                Instant::now() < deadline,
                "re-streamed batch after height rewind was not proved"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let rewound = recorded.lock().unwrap()[2].clone();
        assert_eq!(rewound.start_block_number, 0);
        assert_eq!(rewound.end_block_number, 5);
        assert_eq!(rewound.block_hashes.last().copied(), Some(head5_hash));
    }

    #[cfg(feature = "pq-devnet")]
    #[test]
    fn pq_stream_108_validator_epoch_triggers_signature_cap_and_populates_sidecar_metadata() {
        use std::sync::{Arc, Mutex};
        use xone_consensus::v2::pq_epoch_prover::{
            encode_option_b_batch_proof, BatchProof, BatchProofInput, EpochProofEnvelope,
            EpochProofInput, EpochProofVerifier, EpochProverBackend, EpochProverError,
            StreamingBatchConfig, EPOCH_PROOF_ENVELOPE_VERSION,
        };
        use xone_primitives::{encode_signer_bitmap, BlockInfo, ExtraFieldsV3, QuorumCertV3};

        struct RecordingBackend(Arc<Mutex<Vec<BatchProofInput>>>);
        impl EpochProverBackend for RecordingBackend {
            fn prove(
                &mut self,
                input: &EpochProofInput,
            ) -> Result<EpochProofEnvelope, EpochProverError> {
                Ok(EpochProofEnvelope {
                    version: EPOCH_PROOF_ENVELOPE_VERSION,
                    epoch: input.epoch,
                    pq_keys_root: input.pq_keys_root,
                    prover_scheme_id: 1,
                    proof_bytes: vec![1u8; 32],
                })
            }
            fn prove_batch(
                &mut self,
                input: &BatchProofInput,
            ) -> Result<BatchProof, EpochProverError> {
                self.0.lock().unwrap().push(input.clone());
                encode_option_b_batch_proof(input)
            }
        }
        struct OkVerifier;
        impl EpochProofVerifier for OkVerifier {
            fn verify(&self, _e: &EpochProofEnvelope, _i: &EpochProofInput) -> bool {
                true
            }
        }

        // 1. Non-checkpoint block (empty header.validators) in a 108-validator epoch uses
        //    roster_size = 108 -> quorum = 73 sigs/block so the default 1,300-sig cap flushes
        //    batch 0 at 17 blocks (17 * 73 = 1,241 <= 1,300; 18 * 73 = 1,314 > 1,300).
        let recorded = Arc::new(Mutex::new(Vec::<BatchProofInput>::new()));
        let rec_clone = Arc::clone(&recorded);
        let backends = super::super::pq_epoch_prover::EpochProverBackends {
            factory: Arc::new(move || Box::new(RecordingBackend(Arc::clone(&rec_clone)))),
            verifier: Arc::new(OkVerifier),
        };
        let cfg = super::super::pq_epoch_prover::EpochProverConfig {
            enabled: true,
            threads: 1,
            backend: super::super::pq_epoch_prover::EpochProverBackendKind::External,
            batch: StreamingBatchConfig::default(),
        };
        let prover =
            super::super::pq_epoch_prover::EpochProverDaemon::start(&cfg, false, Some(backends))
                .unwrap();

        let non_checkpoint = Header::default();
        assert!(non_checkpoint.validators.is_empty());
        let root = B256::repeat_byte(0xab);
        for n in 1..=18u64 {
            let mut hb = [0u8; 32];
            hb[..8].copy_from_slice(&n.to_be_bytes());
            hb[31] = 0x77;
            let item = Follower::pq_build_streamed_block_item(
                n,
                B256::from(hb),
                Some(&non_checkpoint),
                None,
                108,
            );
            assert_eq!(item.signature_count, 73);
            let flushed = prover.record_block(1, root, item).unwrap();
            assert_eq!(flushed, n == 18, "1,300-sig cap must flush on block 18");
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while recorded.lock().unwrap().is_empty() {
            assert!(
                Instant::now() < deadline,
                "108-validator batch was not proved"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let batch0 = recorded.lock().unwrap()[0].clone();
        assert_eq!(batch0.block_hashes.len(), 17);
        assert_eq!(batch0.signature_count, 17 * 73);

        // 2. With ExtraFieldsV3 signer_bitmap (100 signers) and a 0xe5 sidecar payload,
        //    pq_build_streamed_block_item binds the real bitmap, sidecar hash, and sig count.
        let slots: Vec<usize> = (0..100).collect();
        let bitmap = encode_signer_bitmap(&slots).unwrap();
        let extra = ExtraFieldsV3 {
            round: 42,
            quorum_cert: QuorumCertV3 {
                proposed_block_info: BlockInfo {
                    hash: B256::repeat_byte(0x11),
                    round: 42,
                    number: 901,
                },
                gap_number: 450,
                signer_bitmap: bitmap,
                sigs_root: B256::repeat_byte(0x22),
            },
        };
        let v3_header = Header {
            extra_data: extra.encode_extra(),
            ..Default::default()
        };
        let raw_sidecar = b"example-0xe5-sidecar-bytes";
        let item = Follower::pq_build_streamed_block_item(
            901,
            B256::repeat_byte(0x33),
            Some(&v3_header),
            Some(raw_sidecar),
            108,
        );
        assert_eq!(item.signer_bitmap, bitmap);
        assert_eq!(item.signature_count, 100);
        assert_eq!(
            item.sidecar_payload_hash,
            alloy_primitives::keccak256(raw_sidecar)
        );
    }

    #[cfg(feature = "pq-devnet")]
    const DEFAULT_DISK: (u64, usize) = (
        xone_net::pq_sidecar::MAX_SIDECAR_DISK_BYTES,
        xone_net::pq_sidecar::MAX_SIDECAR_DISK_ENTRIES,
    );

    #[cfg(feature = "pq-devnet")]
    #[test]
    fn pq_gossip_for_propagates_archive_retention_flag() {
        let mut spec = xone_chainspec::Network::Apothem.spec();
        spec.pq_consensus_block = xone_chainspec::ForkBlock::At(0);

        let archive_gossip = pq_gossip_for(&spec, true, None, DEFAULT_DISK).expect("pq devnet");
        assert!(archive_gossip.is_archive());

        let full_gossip = pq_gossip_for(&spec, false, None, DEFAULT_DISK).expect("pq devnet");
        assert!(!full_gossip.is_archive());

        let non_pq = xone_chainspec::Network::Apothem.spec();
        assert!(pq_gossip_for(&non_pq, true, None, DEFAULT_DISK).is_none());

        // Non-archive nodes also persist settled sidecars under <datadir>/pq-sidecars and reload
        // them across restarts.
        let tmp = tempfile::tempdir().unwrap();
        let hash = B256::repeat_byte(0x42);
        let chunk = xone_net::pq_sidecar::SidecarChunk {
            epoch: 7,
            block_hash: hash,
            scheme_id: 1,
            chunk_index: 0,
            chunk_count: 1,
            payload: Bytes::from_static(b"persisted-non-archive-sidecar"),
        };
        let mut first =
            pq_gossip_for(&spec, false, Some(tmp.path()), DEFAULT_DISK).expect("pq devnet");
        assert!(!first.is_archive());
        assert_eq!(
            first.gossip_mut().sidecars_mut().insert(chunk.clone()),
            Ok(xone_net::pq_sidecar::InsertOutcome::Complete)
        );
        drop(first);

        let reopened =
            pq_gossip_for(&spec, false, Some(tmp.path()), DEFAULT_DISK).expect("pq devnet");
        assert_eq!(
            reopened.gossip().sidecars().get(7, hash),
            Some(chunk.payload)
        );
    }

    #[cfg(feature = "pq-devnet")]
    #[test]
    fn follower_pq_advance_head_toggles_sync_mode_on_progress() {
        let mut f = super::tests::apothem_follower("pq-sync-toggle", 4);
        f.pq = Some(crate::services::pq_gossip::NodePqGossip::new_with_archive(
            0, 10, false,
        ));

        // Caught up locally (head = 4, highest = 0, no peers): not syncing.
        f.pq_advance_head();
        assert!(!f.pq_is_syncing());
        assert!(!f.pq.as_ref().unwrap().is_syncing());

        // Peer advertises a higher head (highest = 100 > 4): syncing, 0xe6..=0xe8 suppressed.
        f.progress.highest.store(100, Ordering::Relaxed);
        f.pq_advance_head();
        assert!(f.pq_is_syncing());
        assert!(f.pq.as_ref().unwrap().is_syncing());

        // Once caught up (highest <= head, confirmed): syncing clears and gossip resumes.
        f.progress.highest.store(4, Ordering::Relaxed);
        f.progress.confirmed.store(true, Ordering::Relaxed);
        f.pq_advance_head();
        assert!(!f.pq_is_syncing());
        assert!(!f.pq.as_ref().unwrap().is_syncing());
    }

    #[cfg(feature = "pq-devnet")]
    #[test]
    fn follower_connect_and_disconnect_refresh_pq_sync_mode() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut f = super::tests::apothem_follower("pq-sync-conn", 4);
        f.pq = Some(crate::services::pq_gossip::NodePqGossip::new_with_archive(
            0, 10, false,
        ));
        let p = PeerId::repeat_byte(0x33);
        f.progress.confirmed.store(false, Ordering::Relaxed);
        f.progress.highest.store(100, Ordering::Relaxed);
        assert!(!f.pq.as_ref().unwrap().is_syncing());
        // Connecting a peer before the sync proof makes the node syncing: the connect arm
        // refreshes the gossip suppression state without waiting for pq_advance_head.
        rt.block_on(f.on_event(Event::Connected {
            peer: p,
            version: 100,
            rank: 0,
            head: B256::repeat_byte(0x64),
            inbound: false,
            subs: Vec::new(),
        }));
        assert!(f.pq_is_syncing());
        assert!(
            f.pq.as_ref().unwrap().is_syncing(),
            "connect must refresh sync mode"
        );

        // Caught up, then the peer leaves: the disconnect clears the sync proof, so the node is
        // syncing again and the disconnect arm refreshes the suppression state.
        f.progress.highest.store(f.core.head().0, Ordering::Relaxed);
        f.progress.confirmed.store(true, Ordering::Relaxed);
        f.pq_advance_head();
        assert!(!f.pq.as_ref().unwrap().is_syncing());
        // A body batch is in flight (full sync) when the peer drops.
        let far = Header {
            number: 100,
            ..Default::default()
        };
        f.batch = Some(BodyBatch::new(vec![far], p));
        rt.block_on(f.on_event(Event::Disconnected {
            peer: p,
            reason: xone_net::rlpx::DisconnectReason::Requested,
        }));
        assert!(
            f.pq.as_ref().unwrap().is_syncing(),
            "disconnect must refresh sync mode"
        );
    }

    #[cfg(feature = "pq-devnet")]
    #[tokio::test]
    async fn an_import_at_the_tip_does_not_stop_epoch_proof_gossip() {
        fn connected(peer: PeerId) -> Event {
            Event::Connected {
                peer,
                version: 100,
                rank: 0,
                head: B256::repeat_byte(0x64),
                inbound: false,
                subs: Vec::new(),
            }
        }
        fn syncing(f: &mut Follower, highest: u64, confirmed: bool) -> bool {
            f.progress.highest.store(highest, Ordering::Relaxed);
            f.progress.confirmed.store(confirmed, Ordering::Relaxed);
            f.pq_advance_head();
            f.pq.as_ref().unwrap().is_syncing()
        }
        let mut f = super::tests::apothem_follower("pq-sync-tip", 4);
        f.pq = Some(crate::services::pq_gossip::NodePqGossip::new_with_archive(
            0, 10, false,
        ));
        let (p, q) = (PeerId::repeat_byte(0x33), PeerId::repeat_byte(0x34));
        assert!(!syncing(&mut f, 4, false), "alone");
        f.on_event(connected(p)).await;
        assert!(syncing(&mut f, 4, false), "not shown to be caught up");
        assert!(!syncing(&mut f, 4, true));

        assert!(!syncing(&mut f, 4, false), "after an import");
        assert!(!syncing(&mut f, 4 + PQ_TIP_LAG, false), "a few blocks");
        let next = Header {
            number: 5,
            ..Default::default()
        };
        f.batch = Some(BodyBatch::new(vec![next], p));
        assert!(!syncing(&mut f, 4, false), "the next block is fetched");
        let far = Header {
            number: 5 + PQ_TIP_LAG,
            ..Default::default()
        };
        f.batch = Some(BodyBatch::new(vec![far], p));
        assert!(syncing(&mut f, 4, true), "a long batch");
        f.batch = None;
        assert!(!syncing(&mut f, 4, true));
        f.on_event(connected(q)).await;
        f.on_event(Event::Disconnected {
            peer: q,
            reason: xone_net::rlpx::DisconnectReason::Requested,
        })
        .await;
        assert!(!syncing(&mut f, 4, false), "one peer of two left");

        assert!(syncing(&mut f, 5 + PQ_TIP_LAG, false), "behind");
        assert!(syncing(&mut f, 4, false), "caught up is shown again first");
        assert!(!syncing(&mut f, 4, true));

        f.on_event(Event::Disconnected {
            peer: p,
            reason: xone_net::rlpx::DisconnectReason::Requested,
        })
        .await;
        f.on_event(connected(q)).await;
        assert!(syncing(&mut f, 4, false), "a first peer again");
    }

    #[cfg(feature = "pq-devnet")]
    #[test]
    fn follower_pq_advance_head_runs_live_historical_sync_scan() {
        let mut f = super::tests::apothem_follower("pq-hist-live", 4);
        f.pq = Some(crate::services::pq_gossip::NodePqGossip::new_with_archive(
            0, 2, false,
        ));
        let net = xone_chainspec::Network::Apothem;
        let mut spec = net.spec();
        spec.pq_consensus_block = xone_chainspec::ForkBlock::At(0);
        spec.pq_v06_sidecar_block = xone_chainspec::ForkBlock::At(0);
        let tmp = tempfile::tempdir().unwrap();
        f.core = Arc::new(
            Core::open(spec, &net.genesis().unwrap(), &tmp.path().join("xone"), 0).unwrap(),
        );
        assert!(f.pq_hist.is_none());
        f.pq_advance_head();
        // The live scan ran from the head advance and created the historical collector.
        assert!(
            f.pq_hist.is_some(),
            "pq_advance_head must run the historical scan"
        );
        assert_eq!(f.pq_hist_next, f.core.head().0 + 1);
    }
}

#[cfg(all(test, feature = "pq-devnet"))]
mod pq_epoch_proof_cache_tests {
    use super::*;

    /// A canonical reorg evicts `Core::pq_epoch_proofs` (the `eth_getPqEpochProof`
    /// cache) from the reorged epoch on, and keeps proofs of earlier epochs.
    #[test]
    fn reorg_evicts_cached_pq_epoch_proofs_from_the_reorged_epoch() {
        use std::io::Read as _;
        let fx =
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sibling");
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let gunzip = |name: &str| {
            let mut out = String::new();
            flate2::read::GzDecoder::new(std::fs::File::open(fx.join(name)).unwrap())
                .read_to_string(&mut out)
                .unwrap();
            out
        };
        std::fs::write(dir.join("genesis.json"), gunzip("genesis.json.gz")).unwrap();
        let cfg = crate::Config {
            override_genesis: Some(dir.join("genesis.json")),
            datadir: dir.join("node"),
            ..crate::Config::default()
        };
        let (_, spec, genesis) = crate::datadir::prepare_chain(&cfg).unwrap();
        let core = Arc::new(Core::open(spec, &genesis, &dir.join("node/xone"), 0).unwrap());
        let blocks: Vec<xone_net::eth::Block> = gunzip("blocks.jsonl.gz")
            .lines()
            .take(66)
            .map(|l| {
                let v: serde_json::Value = serde_json::from_str(l).unwrap();
                let raw = alloy_primitives::hex::decode(v["raw"].as_str().unwrap()).unwrap();
                alloy_rlp::Decodable::decode(&mut &raw[..]).unwrap()
            })
            .collect();
        let import = |b: &xone_net::eth::Block| {
            core.import(
                b.header.clone(),
                Body {
                    transactions: b.transactions.iter().map(from_wire).collect(),
                    uncles: b.uncles.clone(),
                    withdrawals: b
                        .withdrawals
                        .as_ref()
                        .map(|w| w.iter().map(|r| r.0.clone()).collect()),
                    epoch_proof: None,
                },
                super::super::core::now(),
            )
            .unwrap();
        };
        for b in &blocks[1..=64] {
            import(b);
        }
        assert_eq!(core.head().0, 64);

        let mut f = Follower::for_test(core.clone());
        // Epoch length 30: blocks 0..=29 are epoch 0, 30..=59 epoch 1, 60..=64 epoch 2.
        f.pq = Some(super::super::pq_gossip::NodePqGossip::new(0, 30));
        f.pq_advance_head();
        let view = |epoch: u64| xone_rpc::api::PqEpochProofView {
            epoch,
            circuit_version: 2,
            last_block_hash: B256::repeat_byte(1),
            headers_root: B256::repeat_byte(2),
            pq_keys_root: B256::repeat_byte(3),
            proof: Bytes::from(vec![4u8; 8]),
        };
        {
            let mut cache = core.pq_epoch_proofs.write().unwrap();
            for epoch in 0..=2 {
                cache.insert(epoch, view(epoch));
            }
        }
        // Extending or staying on the same canonical chain evicts nothing.
        f.pq_advance_head();
        assert_eq!(core.pq_epoch_proofs.read().unwrap().len(), 3);

        // Unwind to block 62 (above the committed block 61): blocks 63..=64 leave the canonical
        // chain (first changed block 63, epoch 2).
        core.unwind_to(62).unwrap();
        assert_eq!(core.head().0, 62);
        f.pq_advance_head();
        let cache = core.pq_epoch_proofs.read().unwrap();
        assert!(cache.contains_key(&0), "epoch 0 proof stays cached");
        assert!(cache.contains_key(&1), "epoch 1 proof stays cached");
        assert!(!cache.contains_key(&2), "epoch 2 proof evicted");
        drop(cache);

        // The follower can miss the intermediate unwind and see two distinct heads at 64.
        import(&blocks[63]);
        import(&blocks[64]);
        f.pq_advance_head();
        let first = core.head();
        assert_eq!(f.pq_p0_sampled_head, Some(first.1));
        core.unwind_to(63).unwrap();
        import(&blocks[65]);
        assert_eq!(core.head().0, first.0);
        assert_ne!(core.head().1, first.1);
        f.pq_advance_head();
        assert_eq!(
            f.pq_p0_sampled_head,
            Some(core.head().1),
            "sample the sibling"
        );
        drop(f);
        drop(tmp);
    }
}

/// Option B epoch attestations that reach a node with the epoch prover from a peer.
#[cfg(all(test, feature = "pq-devnet"))]
mod epoch_attestation_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use crate::services::pq_epoch_prover::{
        EpochProverBackendKind, EpochProverBackends, EpochProverConfig, EpochProverDaemon,
    };
    use crate::services::pq_gossip::{EpochRoots, NodePqGossip};
    use xone_consensus::v2::hybrid::PqKey;
    use xone_consensus::v2::pq_epoch_prover::{
        encode_epoch_attestation_sidecar, EpochProofEnvelope, EpochProofInput, EpochProofVerifier,
        EpochProverBackend, EpochProverError,
    };
    use xone_consensus::v2::pq_keys_root::{pq_keys_root, ActiveKeyLeaf};
    use xone_net::pq_sidecar::{SidecarChunk, SIDECAR_CODE};

    const HONEST: PeerId = PeerId::repeat_byte(0x77);
    const BAD: PeerId = PeerId::repeat_byte(0x78);
    const EPOCH_LEN: u64 = 60;

    struct NoBackend;
    impl EpochProverBackend for NoBackend {
        fn prove(&mut self, _: &EpochProofInput) -> Result<EpochProofEnvelope, EpochProverError> {
            Err(EpochProverError::BackendFailed)
        }
    }
    struct NoVerifier;
    impl EpochProofVerifier for NoVerifier {
        fn verify(&self, _: &EpochProofEnvelope, _: &EpochProofInput) -> bool {
            false
        }
    }

    fn key(i: u8) -> PqKey {
        PqKey::from_seed(&[i; 32])
    }

    fn roster() -> Vec<ActiveKeyLeaf> {
        (1..=4)
            .map(|i| ActiveKeyLeaf {
                candidate: Address::repeat_byte(i),
                scheme_id: key(i).id(),
                active_pk: key(i).public_key().to_vec(),
            })
            .collect()
    }

    fn roots() -> EpochRoots {
        EpochRoots {
            last_block_hash: B256::repeat_byte(0x11),
            headers_root: B256::repeat_byte(0x22),
            pq_keys_root: pq_keys_root(&roster()).unwrap(),
            min_quorum: 3,
            public_inputs_hash: None,
            stark: false,
        }
    }

    fn prover_node(tag: &str) -> Follower {
        let mut f = super::tests::apothem_follower(tag, 4);
        let backends = EpochProverBackends {
            factory: Arc::new(|| Box::new(NoBackend)),
            verifier: Arc::new(NoVerifier),
        };
        let cfg = EpochProverConfig {
            enabled: true,
            threads: 1,
            backend: EpochProverBackendKind::External,
            ..Default::default()
        };
        let prover = EpochProverDaemon::start(&cfg, false, Some(backends)).unwrap();
        f.epoch_prover = Some(Arc::new(prover));
        f.pq = Some(NodePqGossip::new(0, EPOCH_LEN));
        f
    }

    /// Records `epoch` as committed. The key leaves come from the test, not from the registry.
    fn commit(f: &mut Follower, epoch: u64) {
        let r = roots();
        assert!(f.pq.as_mut().unwrap().record_committed_epoch(epoch, r));
        let (digest, _, _) = Follower::pq_epoch_digest(epoch, EPOCH_LEN, &r);
        f.epoch_attestations
            .open(epoch, r.last_block_hash, digest, roster(), None);
    }

    async fn attest(f: &mut Follower, peer: PeerId, epoch: u64, who: u8, sig: Vec<u8>) {
        attest_in(f, B256::repeat_byte(0x42), peer, epoch, who, sig).await;
    }

    /// The attestation in a chunk for `block`. One for a block not imported here goes the way of an
    /// awaited sidecar, any other one through gossip.
    async fn attest_in(
        f: &mut Follower,
        block: B256,
        peer: PeerId,
        epoch: u64,
        who: u8,
        sig: Vec<u8>,
    ) {
        let id = key(1).id();
        let payload = encode_epoch_attestation_sidecar(epoch, Address::repeat_byte(who), id, &sig);
        let chunk = SidecarChunk {
            epoch,
            block_hash: block,
            scheme_id: id,
            chunk_index: 0,
            chunk_count: 1,
            payload: payload.into(),
        };
        let msg = Message::Opaque {
            code: SIDECAR_CODE,
            item: Raw(chunk.encode().unwrap().into()),
        };
        let held = Default::default();
        f.on_event(Event::Message { peer, msg, held }).await;
    }

    fn sign(epoch: u64, who: u8) -> Vec<u8> {
        let (digest, _, _) = Follower::pq_epoch_digest(epoch, EPOCH_LEN, &roots());
        key(who).sign(digest.as_slice()).unwrap()
    }

    /// Junk before and after each honest attestation, and for far epochs, does not stop the epoch
    /// from reaching its quorum.
    #[tokio::test]
    async fn junk_attestations_do_not_stop_an_epoch_proof() {
        let mut f = prover_node("att-junk");
        commit(&mut f, 5);
        for who in 1..=3 {
            attest(&mut f, BAD, 5, who, vec![0; 3_309]).await;
            assert!(!f.epoch_proved_or_queued.contains(&5));
            attest(&mut f, HONEST, 5, who, sign(5, who)).await;
            attest(&mut f, BAD, 5, who, vec![0]).await;
            for e in 0..16 {
                attest(&mut f, BAD, u64::MAX - e, who, vec![0; 3_309]).await;
            }
        }
        assert!(f.epoch_proved_or_queued.contains(&5));
        assert!(!f.epoch_attestations.waiting(u64::MAX));
    }

    /// Attestations that come before this node recorded their epoch count once it did.
    #[tokio::test]
    async fn early_attestations_count_once_the_epoch_is_recorded() {
        let mut f = prover_node("att-early");
        for who in 1..=3 {
            attest(&mut f, BAD, 0, who, vec![0; 3_309]).await;
            attest(&mut f, HONEST, 0, who, sign(0, who)).await;
        }
        assert!(f.epoch_attestations.waiting(0));
        commit(&mut f, 0);
        f.pq_check_waiting_attestations();
        assert!(f.epoch_proved_or_queued.contains(&0));
    }

    /// After 64 bad signatures in a second a peer's attestations wait for the next one, on both ways
    /// in, and a valid one among them is not lost. Another peer's do not wait.
    #[tokio::test]
    async fn one_peer_has_a_bounded_count_of_failed_checks() {
        let stored = |f: &Follower| f.epoch_attestations.verified(5).unwrap().1.len();
        for imported in [false, true] {
            let mut f = prover_node("att-rate");
            commit(&mut f, 5);
            let block = match imported {
                true => f.core.head().1,
                false => B256::repeat_byte(0x42),
            };
            assert_eq!(f.core.chain.reader().header(block).is_some(), imported);
            f.att_failed.held = Some(Instant::now());
            for _ in 0..64 {
                attest_in(&mut f, block, BAD, 5, 1, vec![0; 3_309]).await;
            }
            attest_in(&mut f, block, BAD, 5, 2, sign(5, 2)).await;
            assert_eq!(stored(&f), 0, "checked over the limit, imported={imported}");
            attest_in(&mut f, block, HONEST, 5, 3, sign(5, 3)).await;
            assert_eq!(stored(&f), 1, "imported={imported}");
            f.pq_check_waiting_attestations();
            assert_eq!(stored(&f), 1, "checked in the same second");
            let start = &mut f.att_failed.peers.get_mut(&BAD).unwrap().0;
            *start = start.checked_sub(Duration::from_secs(1)).unwrap();
            f.pq_check_waiting_attestations();
            assert_eq!(stored(&f), 2, "a valid attestation was lost");
            assert!(!f.epoch_attestations.waiting(5));
            attest_in(&mut f, block, BAD, 5, 4, sign(5, 4)).await;
            assert!(f.epoch_proved_or_queued.contains(&5), "heard again");
        }
    }

    /// What waits from before the epoch was recorded counts against the same limit: bad signatures use
    /// it up when the epoch is recorded, and the valid one behind them is stored a second later.
    #[tokio::test]
    async fn early_attestations_share_the_limit_of_their_peer() {
        let mut f = prover_node("att-early-rate");
        f.att_failed.held = Some(Instant::now());
        for fill in 0..64 {
            attest(&mut f, BAD, 0, 1, vec![fill; 3_309]).await;
        }
        attest(&mut f, BAD, 0, 2, sign(0, 2)).await;
        commit(&mut f, 0);
        f.pq_check_waiting_attestations();
        assert!(f.epoch_attestations.verified(0).unwrap().1.is_empty());
        assert!(f.epoch_attestations.waiting(0), "dropped, not kept");

        let start = &mut f.att_failed.peers.get_mut(&BAD).unwrap().0;
        *start = start.checked_sub(Duration::from_secs(1)).unwrap();
        f.pq_check_waiting_attestations();
        let stored = f.epoch_attestations.verified(0).unwrap().1.clone();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[&Address::repeat_byte(2)], sign(0, 2));
        assert!(!f.epoch_attestations.waiting(0));
    }

    /// A node without the prover keeps no attestation.
    #[tokio::test]
    async fn a_node_without_the_prover_keeps_nothing() {
        let mut f = prover_node("att-none");
        f.epoch_prover = None;
        attest(&mut f, HONEST, 0, 1, sign(0, 1)).await;
        assert!(!f.epoch_attestations.waiting(0));
    }
}

/// The leanSig attestation record fails closed: only a first use reads as missing.
#[cfg(all(test, feature = "pq-devnet"))]
mod leansig_attestation_record_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    fn record_path(dir: &tempfile::TempDir) -> std::path::PathBuf {
        dir.path().join("leansig-attestation.json")
    }

    #[test]
    fn a_first_use_records_the_attestation_and_its_marker() {
        let dir = tempfile::tempdir().unwrap();
        let file = record_path(&dir);
        assert_eq!(read_leansig_attestation_record(&file), Ok(None));
        assert!(leansig_attestation_allowed(
            &file,
            5,
            B256::repeat_byte(1),
            8
        ));
        assert_eq!(
            read_leansig_attestation_record(&file),
            Ok(Some((5, B256::repeat_byte(1), 8)))
        );
        assert!(leansig_attestation_marker(&file).is_file());
        // the same epoch and digest sign again; another digest of it does not
        assert!(leansig_attestation_allowed(
            &file,
            5,
            B256::repeat_byte(1),
            8
        ));
        assert!(!leansig_attestation_allowed(
            &file,
            5,
            B256::repeat_byte(2),
            8
        ));
    }

    #[test]
    fn a_corrupt_record_is_an_error_and_is_not_overwritten() {
        for bad in [
            &b""[..],
            b"{",
            b"[5, \"0x01\"",
            b"not json",
            b"null",
            b"[5]",
        ] {
            let dir = tempfile::tempdir().unwrap();
            let file = record_path(&dir);
            std::fs::write(&file, bad).unwrap();
            let err = read_leansig_attestation_record(&file).unwrap_err();
            assert!(err.contains("malformed"), "{err}");
            assert!(!leansig_attestation_allowed(
                &file,
                6,
                B256::repeat_byte(2),
                12
            ));
            assert_eq!(
                std::fs::read(&file).unwrap(),
                bad,
                "corrupt record was replaced"
            );
        }
    }

    #[test]
    fn an_unreadable_record_is_an_error_distinct_from_missing() {
        let dir = tempfile::tempdir().unwrap();
        let file = record_path(&dir);
        // a directory in place of the record: reading it fails with an error other than NotFound
        std::fs::create_dir(&file).unwrap();
        let err = read_leansig_attestation_record(&file).unwrap_err();
        assert!(err.contains("cannot be read"), "{err}");
        assert!(!leansig_attestation_allowed(
            &file,
            6,
            B256::repeat_byte(2),
            12
        ));
        assert!(file.is_dir());
    }

    #[test]
    fn a_record_lost_after_the_first_signature_is_not_a_first_use() {
        let dir = tempfile::tempdir().unwrap();
        let file = record_path(&dir);
        assert!(leansig_attestation_allowed(
            &file,
            5,
            B256::repeat_byte(1),
            8
        ));
        std::fs::remove_file(&file).unwrap();
        let err = read_leansig_attestation_record(&file).unwrap_err();
        assert!(err.contains("missing"), "{err}");
        assert!(!leansig_attestation_allowed(
            &file,
            5,
            B256::repeat_byte(2),
            8
        ));
        assert!(!file.exists(), "a lost record was recreated");
    }

    #[test]
    fn a_record_from_before_the_marker_gets_one_when_read() {
        let dir = tempfile::tempdir().unwrap();
        let file = record_path(&dir);
        std::fs::write(
            &file,
            serde_json::to_vec(&(5u64, B256::repeat_byte(1), 8u32)).unwrap(),
        )
        .unwrap();
        assert!(!leansig_attestation_allowed(
            &file,
            5,
            B256::repeat_byte(2),
            8
        ));
        assert!(leansig_attestation_marker(&file).is_file());
        // the older two-field form still reads, as leaf 0
        std::fs::write(
            &file,
            serde_json::to_vec(&(5u64, B256::repeat_byte(1))).unwrap(),
        )
        .unwrap();
        assert_eq!(
            read_leansig_attestation_record(&file),
            Ok(Some((5, B256::repeat_byte(1), 0)))
        );
    }
}

#[cfg(all(test, feature = "pq-devnet"))]
mod cert_fetch_tests;

/// WP v0.6 blocks and consensus sidecars that reach a follower from a peer.
#[cfg(all(test, feature = "pq-devnet"))]
mod v06_peer_sidecar_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::pooled_answer_tests::{v06_ecdsa_address, v06_hybrid_sig, v06_test_follower};
    use super::*;
    use crate::services::pq_gossip::tests::real_wire_epoch_proof_of;
    use xone_net::pq_sidecar::{
        BlockEpochProof, ConsensusSidecarPayload, SidecarChunk, SIDECAR_CODE,
    };

    /// Chain with two masternodes a0/a1 and their hybrid PQ keys loaded for gap 0; the v0.6
    /// sidecar fork is block 1.
    pub(super) struct Fx {
        pub(super) core: Arc<Core>,
        pub(super) k0: secp256k1::SecretKey,
        pub(super) k1: secp256k1::SecretKey,
        pub(super) p0: xone_consensus::v2::hybrid::PqKey,
        pub(super) p1: xone_consensus::v2::hybrid::PqKey,
        pub(super) a0: Address,
        pub(super) a1: Address,
        pub(super) more: Vec<(secp256k1::SecretKey, xone_consensus::v2::hybrid::PqKey)>,
        pub(super) _tmp: tempfile::TempDir,
    }

    pub(super) fn fx() -> Fx {
        fx_with(|_| {})
    }

    /// [`fx`] with `edit` applied to the chain spec.
    pub(super) fn fx_with(edit: impl FnOnce(&mut xone_chainspec::ChainSpec)) -> Fx {
        fx_of(0, edit)
    }

    /// [`fx_with`] with `more` masternodes besides a0 and a1.
    pub(super) fn fx_of(more: u8, edit: impl FnOnce(&mut xone_chainspec::ChainSpec)) -> Fx {
        fx_on(more, edit, |_| {})
    }

    fn fx_on(
        more: u8,
        edit: impl FnOnce(&mut xone_chainspec::ChainSpec),
        alloc: impl FnOnce(&mut xone_chainspec::Genesis),
    ) -> Fx {
        use xone_consensus::v2::hybrid::PqKey;
        let k0 = secp256k1::SecretKey::from_secret_bytes([0x11; 32]).unwrap();
        let k1 = secp256k1::SecretKey::from_secret_bytes([0x22; 32]).unwrap();
        let a0 = v06_ecdsa_address(&k0);
        let a1 = v06_ecdsa_address(&k1);
        let (p0, p1) = (PqKey::from_seed(&[0x51; 32]), PqKey::from_seed(&[0x52; 32]));
        let more: Vec<_> = (0..more)
            .map(|i| {
                let mut seed = [0x77; 32];
                seed[31] = i;
                let k = secp256k1::SecretKey::from_secret_bytes(seed).unwrap();
                (k, PqKey::from_seed(&seed))
            })
            .collect();
        let mut masternodes = vec![a0, a1];
        masternodes.extend(more.iter().map(|(k, _)| v06_ecdsa_address(k)));
        let tmp = tempfile::Builder::new()
            .prefix("xone-v06-wait-")
            .tempdir()
            .unwrap();
        let (genesis_json, table) = crate::dev::chain_with_v2(
            &masternodes,
            2,
            crate::dev::CHAIN_ID,
            crate::dev::Upgrades::Devnet,
        )
        .unwrap();
        let mut spec = xone_chainspec::load_custom(&table).unwrap();
        spec.set_pq_devnet(true);
        // the seal covers the base fee, which a header from the wire always carries from v0.6
        spec.eip1559 = xone_chainspec::ForkBlock::At(1);
        spec.pq_v06_sidecar_block = xone_chainspec::ForkBlock::At(1);
        edit(&mut spec);
        let mut genesis = xone_chainspec::Genesis::from_json(&genesis_json).unwrap();
        alloc(&mut genesis);
        let core = Arc::new(Core::open(spec, &genesis, &tmp.path().join("xone"), 0).unwrap());
        {
            let gap0 = core.hist.read().hash_at(0).unwrap();
            let mut vote: std::collections::BTreeMap<Address, alloy_primitives::Bytes> =
                [(a0, p0.public_key()), (a1, p1.public_key())].into();
            vote.extend(
                more.iter()
                    .map(|(k, p)| (v06_ecdsa_address(k), p.public_key())),
            );
            let mut h = core.hist.write();
            h.pq.by_gap.insert(
                0,
                crate::services::hist::PqGap {
                    member: None,
                    hash: gap0,
                    seal: vote.clone(),
                    vote: vote.clone(),
                    timeout: vote,
                },
            );
        }
        Fx {
            core,
            k0,
            k1,
            p0,
            p1,
            a0,
            a1,
            more,
            _tmp: tmp,
        }
    }

    /// A valid hybrid v0.6 block and its consensus sidecar in the fixture's first epoch.
    fn v06_block(f: &Fx) -> (Header, xone_net::pq_sidecar::ConsensusSidecarPayload) {
        v06_block_with(f, 2, B256::ZERO)
    }

    fn v06_block_with(
        f: &Fx,
        gap: u64,
        epoch_proof_hash: B256,
    ) -> (Header, xone_net::pq_sidecar::ConsensusSidecarPayload) {
        use xone_primitives::Domain;
        let spec = f.core.spec.clone();
        let parent = f.core.hist.read().tip().header.clone();
        let number = parent.number + 1;
        let (parent_round, round, validators) = if parent.number == 0 {
            (
                0,
                2,
                Bytes::from([f.a0.as_slice(), f.a1.as_slice()].concat()),
            )
        } else {
            let parent_round = parent.extra_fields_v3().unwrap().round;
            (parent_round, parent_round + 1, Bytes::new())
        };
        let (coinbase, seal_key, seal_pq_key) = if round.is_multiple_of(2) {
            (f.a0, &f.k0, &f.p0)
        } else {
            (f.a1, &f.k1, &f.p1)
        };
        let block_info = xone_primitives::BlockInfo {
            hash: parent.hash(),
            round: parent_round,
            number: parent.number,
        };
        let vote_payload = xone_consensus::v2::cert::vote_payload(&block_info, 0);
        let bitmap = xone_primitives::encode_signer_bitmap(&[0, 1]).unwrap();
        let concat = |a: &alloy_primitives::Bytes, b: &alloy_primitives::Bytes| {
            alloy_primitives::Bytes::from([a.as_ref(), b.as_ref()].concat())
        };
        let qc: Vec<alloy_primitives::Bytes> = [(&f.k0, &f.p0), (&f.k1, &f.p1)]
            .iter()
            .map(|(k, p)| {
                let (ec, pq) = v06_hybrid_sig(&spec, k, p, Domain::VoteV2, &vote_payload);
                concat(&ec, &pq)
            })
            .collect();
        let make_header = |sigs_root: B256, validator: B256| Header {
            parent_hash: parent.hash(),
            coinbase,
            number,
            gas_limit: parent.gas_limit,
            uncle_hash: keccak256([0xc0]),
            tx_root: alloy_primitives::TxHash::from(alloy_primitives::hex!(
                "56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"
            )),
            receipt_root: alloy_primitives::TxHash::from(alloy_primitives::hex!(
                "56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"
            )),
            state_root: parent.state_root,
            validators: validators.clone(),
            difficulty: alloy_primitives::U256::from(1),
            timestamp: parent.timestamp + gap,
            base_fee: xone_builder::producer::gaslimit::base_fee(&f.core.spec, number)
                .map(alloy_primitives::U256::from),
            extra_data: xone_primitives::ExtraFieldsV3 {
                round,
                quorum_cert: xone_primitives::QuorumCertV3 {
                    proposed_block_info: block_info.clone(),
                    gap_number: 0,
                    signer_bitmap: bitmap,
                    sigs_root,
                },
            }
            .encode_extra(),
            validator: alloy_primitives::Bytes::copy_from_slice(validator.as_slice()),
            epoch_proof_hash: Some(epoch_proof_hash),
            ..Header::default()
        };
        let seal_msg = {
            let mut v2 = make_header(B256::ZERO, B256::ZERO);
            v2.extra_data = alloy_primitives::Bytes::from(
                xone_primitives::ExtraFieldsV2 {
                    round,
                    quorum_cert: xone_primitives::QuorumCert {
                        proposed_block_info: block_info.clone(),
                        signatures: qc.clone(),
                        gap_number: 0,
                    },
                }
                .encode_extra(),
            );
            spec.v2_sig_hash(&v2)
        };
        let (seal_ec, seal_pq) = v06_hybrid_sig(
            &spec,
            seal_key,
            seal_pq_key,
            Domain::SealV2,
            seal_msg.as_slice(),
        );
        let seal = concat(&seal_ec, &seal_pq);
        let root = xone_primitives::compute_sigs_root(&qc, &seal);
        let hdr = make_header(root, xone_primitives::compute_validator_seal_hash(&seal));
        let good = xone_net::pq_sidecar::ConsensusSidecarPayload {
            block_hash: hdr.hash(),
            qc_sigs: qc,
            seal_sig: seal,
            ecdsa: None,
        };
        (hdr, good)
    }

    fn sidecar_frame(hdr: &Header, sc: &xone_net::pq_sidecar::ConsensusSidecarPayload) -> Vec<u8> {
        xone_net::pq_sidecar::SidecarChunk {
            epoch: 0,
            block_hash: hdr.hash(),
            scheme_id: 1,
            chunk_index: 0,
            chunk_count: 1,
            payload: sc.encode().unwrap(),
        }
        .encode()
        .unwrap()
    }

    const A: PeerId = PeerId::repeat_byte(0x77);
    const B: PeerId = PeerId::repeat_byte(0x78);

    /// A follower with two PQ peers, a valid block 1 for it, and the frame of that block's sidecar.
    fn world() -> (Fx, Follower, Header, Vec<u8>) {
        let f = fx();
        let (hdr, good) = v06_block(&f);
        let mut node = v06_test_follower(f.core.clone());
        let pq = node.pq.as_mut().unwrap();
        pq.on_connected(A, 111);
        pq.on_connected(B, 111);
        let frame = sidecar_frame(&hdr, &good);
        (f, node, hdr, frame)
    }

    fn new_block(header: &Header) -> Message {
        let block = xone_net::eth::Block {
            header: header.clone(),
            transactions: Vec::new(),
            uncles: Vec::new(),
            withdrawals: None,
            epoch_proof: None,
        };
        Message::NewBlock(Box::new(xone_net::eth::NewBlock {
            block,
            td: alloy_primitives::U256::from(3),
        }))
    }

    fn sidecar(frame: &[u8]) -> Message {
        Message::Opaque {
            code: SIDECAR_CODE,
            item: Raw(frame.to_vec().into()),
        }
    }

    async fn give(node: &mut Follower, peer: PeerId, msg: Message) {
        let held = Default::default();
        node.on_event(Event::Message { peer, msg, held }).await;
    }

    /// The time since when the body batch waits for a sidecar.
    fn stopped(node: &mut Follower) -> &mut Option<(B256, Instant)> {
        &mut node.batch.as_mut().unwrap().stopped
    }

    /// Makes the wait of the body batch `secs` seconds old.
    fn age(node: &mut Follower, secs: u64) {
        let since = Instant::now().checked_sub(Duration::from_secs(secs));
        stopped(node).as_mut().unwrap().1 = since.unwrap();
    }

    /// A batch of `supplier` with the one block `hdr`, its (empty) body here or not yet.
    fn batch_of(supplier: PeerId, hdr: &Header, body: bool) -> BodyBatch {
        let mut batch = BodyBatch::new(vec![hdr.clone()], supplier);
        if body {
            batch.fill(supplier, 0, 1, vec![empty_body()]).unwrap();
        }
        batch
    }

    fn empty_body() -> BlockBody {
        BlockBody {
            transactions: Vec::new(),
            uncles: Vec::new(),
            withdrawals: None,
            epoch_proof: None,
        }
    }

    /// Whether `d` is `secs` seconds, less the moment that passed since it was set.
    fn about(d: Duration, secs: u64) -> bool {
        d <= Duration::from_secs(secs) && d + Duration::from_secs(1) > Duration::from_secs(secs)
    }

    struct Reorg {
        f: Fx,
        node: Follower,
        proof: BlockEpochProof,
    }

    /// [`fx`] whose registry holds the key root of [`real_wire_epoch_proof_of`] for epoch 0, and
    /// a follower of it whose epoch proofs are of 2 blocks.
    fn proof_fx() -> (Fx, Follower) {
        use xone_consensus::v2::pq_registry_a1::{
            mapping_u64_slot, PQ_REGISTRY_A1_ADDRESS, SLOT_PQ_KEYS_ROOT,
        };
        let keys_root = real_wire_epoch_proof_of(0, &[B256::repeat_byte(1)], None)
            .0
            .pq_keys_root;
        let f = fx_on(
            0,
            |_| {},
            |g| {
                let registry = g.alloc.entry(PQ_REGISTRY_A1_ADDRESS).or_default();
                registry
                    .storage
                    .insert(mapping_u64_slot(0, SLOT_PQ_KEYS_ROOT), keys_root);
            },
        );
        let mut node = v06_test_follower(f.core.clone());
        node.pq = Some(crate::services::pq_gossip::NodePqGossip::new(1, 2));
        (f, node)
    }

    impl Reorg {
        async fn new() -> Self {
            let (f, mut node) = proof_fx();
            node.pq.as_mut().unwrap().on_connected(A, 111);
            node.pq_advance_head();
            let mut w = Self {
                f,
                node,
                proof: BlockEpochProof {
                    epoch: 0,
                    proof_bytes: Bytes::new(),
                },
            };
            w.block(2, None).await;
            let hashes = [0, 1].map(|n| w.f.core.canonical_hash(n).unwrap());
            w.proof.proof_bytes = real_wire_epoch_proof_of(0, &hashes, None).1.proof;
            w
        }

        async fn block(&mut self, gap: u64, proof: Option<BlockEpochProof>) {
            let want = self.f.core.head().0 + 1;
            let hash = proof
                .as_ref()
                .map_or(B256::ZERO, BlockEpochProof::proof_hash);
            let (hdr, sc) = v06_block_with(&self.f, gap, hash);
            let Message::NewBlock(mut b) = new_block(&hdr) else {
                panic!("not a NewBlock");
            };
            b.block.epoch_proof = proof.map(|p| Raw(p.encode_body_item()));
            give(&mut self.node, A, Message::NewBlock(b)).await;
            give(&mut self.node, A, sidecar(&sidecar_frame(&hdr, &sc))).await;
            assert_eq!(self.f.core.head(), (want, hdr.hash()));
            self.node.pq_advance_head();
        }

        fn unwind(&mut self, to: u64) {
            self.f.core.unwind_to(to).unwrap();
            self.node.progress.highest.store(to, Ordering::Relaxed);
            self.node.pq_advance_head();
        }

        fn offered(&self) -> [Option<Bytes>; 2] {
            let gossip = self.node.pq.as_ref().unwrap().pooled_proof(0);
            [
                self.f
                    .core
                    .v06
                    .select_oldest_unproven_proof(1)
                    .map(|p| p.proof_bytes),
                gossip.map(|p| p.proof),
            ]
        }

        fn both(&self) -> [Option<Bytes>; 2] {
            [
                Some(self.proof.proof_bytes.clone()),
                Some(self.proof.proof_bytes.clone()),
            ]
        }
    }

    #[tokio::test]
    async fn a_reorg_of_the_block_with_an_epoch_proof_offers_the_proof_again() {
        let mut w = Reorg::new().await;
        w.block(2, None).await;
        w.block(2, Some(w.proof.clone())).await;
        assert_eq!(w.offered(), [None, None]);
        assert_eq!(w.f.core.v06.committed_proof(0).unwrap().0, 3);

        w.unwind(2);
        assert_eq!(w.offered(), w.both());
        let view = w.f.core.pq_epoch_proofs.read().unwrap()[&0].clone();
        assert_eq!(view.proof, w.proof.proof_bytes);
        assert_eq!(view.last_block_hash, w.f.core.canonical_hash(1).unwrap());
        let known = w.node.pq.as_ref().unwrap();
        assert_eq!(known.known_proof_epoch(w.proof.proof_hash()), Some(0));

        w.block(4, None).await;
        assert_eq!(w.offered(), w.both());
        w.block(2, Some(w.proof.clone())).await;
        assert_eq!(w.offered(), [None, None]);
        assert!(w.f.core.v06.take_reorged_proofs().is_empty());
    }

    #[tokio::test]
    async fn a_proof_put_back_on_chain_before_the_head_step_is_not_offered() {
        let mut w = Reorg::new().await;
        w.block(2, None).await;
        w.block(2, Some(w.proof.clone())).await;
        let dropped = w.f.core.unwind_to(2).unwrap();
        for s in dropped {
            w.f.core.import(s.header, s.body, now()).unwrap();
        }
        w.node.pq_advance_head();
        assert_eq!(w.offered(), [None, None]);
        assert!(w.f.core.v06.take_reorged_proofs().is_empty());
    }

    #[tokio::test]
    async fn a_peer_is_told_once_more_of_a_reorged_proof_when_the_node_is_not_behind() {
        use xone_net::pq_epoch_proof::{EpochProofMessage, NewEpochProof, NEW_EPOCH_PROOF};
        let peers = |key: u8, core: &Core| {
            let mut c = xone_net::peers::Config::new("t", core.spec.chain_id, core.genesis);
            c.versions = xone_net::eth::with_pq_wire(c.versions);
            Peers::new(
                c,
                secp256k1::SecretKey::from_secret_bytes([key; 32]).unwrap(),
            )
        };
        async fn told(events: &mut mpsc::Receiver<Event>) -> EpochProofMessage {
            let next = async {
                loop {
                    if let Event::Message {
                        msg: Message::Opaque { code, item },
                        ..
                    } = events.recv().await.unwrap()
                    {
                        if code == NEW_EPOCH_PROOF {
                            return EpochProofMessage::decode(code, &item.0).unwrap();
                        }
                    }
                }
            };
            tokio::time::timeout(Duration::from_secs(10), next)
                .await
                .unwrap()
        }
        fn quiet(w: &mut Reorg) {
            for _ in 0..3 {
                w.node.pq_advance_head();
                let tick = w.node.pq.as_mut().unwrap().on_tick();
                assert!(tick.send.is_empty(), "{:?}", tick.send);
            }
        }
        let mut w = Reorg::new().await;
        w.block(2, None).await;
        let (ours, _ours_events) = peers(4, &w.f.core);
        w.node.peers = ours;
        let (other, mut events) = peers(9, &w.f.core);
        let (a, b) = tokio::io::duplex(1 << 20);
        let to = w.node.peers.id();
        let (id, back) = tokio::join!(w.node.peers.attach(a, None), other.attach(b, Some(to)));
        back.unwrap();
        let pq = w.node.pq.as_mut().unwrap();
        pq.on_connected(id.unwrap(), 111);
        let news = EpochProofMessage::New(NewEpochProof {
            epoch: 0,
            proof_hash: w.proof.proof_hash(),
            size: u64::try_from(w.proof.proof_bytes.len()).unwrap(),
        });
        let first = [(0, w.proof.proof_bytes.clone())];
        w.f.core.v06.set_aside_proofs(first);
        w.node.pq_advance_head();
        assert_eq!(told(&mut events).await, news);
        quiet(&mut w);
        w.block(2, Some(w.proof.clone())).await;

        w.f.core.unwind_to(2).unwrap();
        w.node.progress.highest.store(7, Ordering::Relaxed);
        w.node.pq_advance_head();
        assert!(w.node.pq.as_ref().unwrap().is_syncing());
        assert_eq!(w.offered(), [None, None]);
        quiet(&mut w);
        w.node.progress.highest.store(0, Ordering::Relaxed);
        w.block(4, None).await;
        assert_eq!(w.offered(), w.both());
        assert_eq!(told(&mut events).await, news);
        quiet(&mut w);
    }

    #[tokio::test]
    async fn a_restarted_node_offers_a_proof_of_an_epoch_it_has_no_roots_of() {
        let mut w = Reorg::new().await;
        for _ in 2..=6 {
            w.block(2, None).await;
        }
        w.block(2, Some(w.proof.clone())).await;
        w.node = v06_test_follower(w.f.core.clone());
        w.node.pq = Some(crate::services::pq_gossip::NodePqGossip::new(1, 2));
        w.unwind(6);
        assert_eq!(w.offered(), w.both());
    }

    #[tokio::test]
    async fn a_proof_waits_until_its_epoch_is_complete_again() {
        let mut w = Reorg::new().await;
        w.block(2, Some(w.proof.clone())).await;
        w.unwind(1);
        assert_eq!(w.offered(), [None, None]);
        w.node.pq_advance_head();
        assert_eq!(w.offered(), [None, None]);
        w.block(4, None).await;
        assert_eq!(w.offered(), w.both());
    }

    #[tokio::test]
    async fn a_proof_of_a_replaced_epoch_is_not_offered() {
        let mut w = Reorg::new().await;
        w.block(2, None).await;
        w.block(2, Some(w.proof.clone())).await;
        w.unwind(0);
        assert_eq!(w.offered(), [None, None]);
        for gap in [4, 2, 2] {
            w.block(gap, None).await;
            assert_eq!(w.offered(), [None, None]);
        }
        assert!(w.node.pq.as_ref().unwrap().epoch_view().get(0).is_some());
        assert!(w.f.core.v06.take_reorged_proofs().is_empty());
    }

    #[tokio::test]
    async fn a_pooled_proof_leaves_the_proposer_when_its_epoch_is_replaced() {
        let mut w = Reorg::new().await;
        w.block(2, None).await;
        w.f.core
            .v06
            .set_aside_proofs([(0, w.proof.proof_bytes.clone())]);
        w.node.pq_advance_head();
        assert_eq!(w.offered(), w.both());
        w.unwind(1);
        assert_eq!(w.f.core.v06.select_oldest_unproven_proof(1), None);
        w.block(4, None).await;
        assert_eq!(w.offered(), w.both());
        w.unwind(0);
        w.block(4, None).await;
        w.block(2, None).await;
        assert_eq!(w.offered(), [None, None]);
    }

    /// A copy of the block with a wrong body does not take the place of the right one.
    #[tokio::test]
    async fn a_wrong_body_does_not_shut_out_the_block() {
        let (_f, mut node, hdr, frame) = world();
        let Message::NewBlock(mut bad) = new_block(&hdr) else {
            panic!("not a NewBlock");
        };
        bad.block.uncles = vec![Header::default()];
        give(&mut node, B, Message::NewBlock(bad)).await;
        give(&mut node, A, new_block(&hdr)).await;
        give(&mut node, A, sidecar(&frame)).await;
        assert_eq!(node.core.head().0, 1, "the right copy was shut out");
        assert!(!node.is_aside(&A));
        assert!(node.is_aside(&B), "its body is not the header's");
    }

    /// A chunk sent again while its block still waits does not add a second entry, so repeats do
    /// not push out the sidecars of other blocks.
    #[tokio::test]
    async fn a_repeated_chunk_is_ready_once() {
        let (_f, mut node, hdr, frame) = world();
        node.batch = Some(batch_of(A, &hdr, false));
        for _ in 0..3 {
            give(&mut node, B, sidecar(&frame)).await;
        }
        assert_eq!(node.core.head().0, 0, "the body is not here yet");
        assert_eq!(node.sidecar_wait.ready.len(), 1);
    }

    /// A sidecar is served to others only once its block is imported: a peer can make up a header
    /// and a sidecar that fit each other but carry a bad signature.
    #[tokio::test]
    async fn a_made_up_sidecar_is_not_served() {
        let (f, mut node, _, _) = world();
        let (mut hdr, mut sc) = v06_block(&f);
        let mut seal = sc.seal_sig.to_vec();
        *seal.last_mut().unwrap() ^= 1;
        sc.seal_sig = seal.into();
        let mut extra = hdr.extra_fields_v3().unwrap();
        extra.quorum_cert.sigs_root = xone_primitives::compute_sigs_root(&sc.qc_sigs, &sc.seal_sig);
        hdr.extra_data = extra.encode_extra();
        let seal_hash = xone_primitives::compute_validator_seal_hash(&sc.seal_sig);
        hdr.validator = alloy_primitives::Bytes::copy_from_slice(seal_hash.as_slice());
        sc.block_hash = hdr.hash();
        give(&mut node, A, new_block(&hdr)).await;
        give(&mut node, A, sidecar(&sidecar_frame(&hdr, &sc))).await;
        assert_eq!(node.core.head().0, 0);
        assert!(node.is_aside(&A), "the signature is bad");
        assert!(!node.peers.pq_sidecar_cached(0, hdr.hash()));
    }

    /// An epoch proof does not stand in for a pruned sidecar while peers may still send it: the
    /// batch stops at the block until a peer that kept the sidecar, such as an archive node, sends it.
    #[tokio::test]
    async fn a_block_with_a_pruned_sidecar_waits_for_a_peer_that_kept_it() {
        use xone_net::pq_sidecar::SidecarStore;
        let (_f, mut node, hdr, frame) = world();
        let kept = |archive: bool| {
            let mut store = SidecarStore::default().with_archive(archive);
            store.insert(SidecarChunk::decode(&frame).unwrap()).unwrap();
            store.prune_proved_epochs(&[0]);
            store.is_complete(0, hdr.hash())
        };
        assert!(!kept(false), "a full node prunes a proved epoch");
        assert!(kept(true), "an archive node keeps it");

        node.pq.as_mut().unwrap().mark_proof_on_chain(0);
        node.batch = Some(batch_of(A, &hdr, true));
        node.import_ready(A).await;
        assert_eq!(node.core.head().0, 0, "imported without its sidecar");
        age(&mut node, 16);
        node.pq_batch_sidecar_tick().await;
        assert!(node.batch.is_none() && node.is_aside(&A));
        assert!(node.peers.banned().is_empty());

        node.batch = Some(batch_of(B, &hdr, true));
        node.import_ready(B).await;
        assert_eq!(node.core.head().0, 0);
        give(&mut node, B, sidecar(&frame)).await;
        assert_eq!(node.core.head(), (1, hdr.hash()));
    }

    /// Section 6, rule 5: every peer pruned the sidecar of block 1. A fresh node waits for it as
    /// long as a peer may still send it; 2 minutes on, epoch 0 (blocks 0 and 1) imports against the
    /// proof that block 3 commits to, and the node reaches the tip. A peer that serves the proof
    /// with a byte changed (`XONE_LAB_TAMPER_EPOCH_PROOF`) does not get it passed.
    #[tokio::test]
    async fn a_pruned_sidecar_is_passed_by_the_committed_proof_of_its_epoch() {
        let mut src = Reorg::new().await;
        src.block(2, None).await;
        src.block(2, Some(src.proof.clone())).await;
        let chain: Vec<(Header, BlockBody, Vec<u8>)> = (1..=3)
            .map(|n| {
                let hash = src.f.core.canonical_hash(n).unwrap();
                let header = src.f.core.chain.reader().header(hash).unwrap();
                let body = src.f.core.body(n, hash).unwrap();
                let raw = src
                    .node
                    .pq
                    .as_ref()
                    .unwrap()
                    .gossip()
                    .sidecars()
                    .get(0, hash);
                let frame = SidecarChunk {
                    epoch: 0,
                    block_hash: hash,
                    scheme_id: 1,
                    chunk_index: 0,
                    chunk_count: 1,
                    payload: raw.unwrap(),
                };
                let body = BlockBody {
                    epoch_proof: body.epoch_proof.map(Raw),
                    ..empty_body()
                };
                (header, body, frame.encode().unwrap())
            })
            .collect();
        let tip = (3, chain[2].0.hash());

        for tamper in [false, true] {
            let (f, mut node) = proof_fx();
            assert_eq!(f.core.genesis, src.f.core.genesis);
            for p in [A, B] {
                node.pq.as_mut().unwrap().on_connected(p, 111);
            }
            let batch = || {
                let headers = chain.iter().map(|c| c.0.clone()).collect();
                let mut b = BodyBatch::new(headers, A);
                for (i, (_, body, _)) in chain.iter().enumerate() {
                    let mut body = body.clone();
                    if tamper {
                        body.epoch_proof = body.epoch_proof.map(|p| Raw(flip_last_byte(p.0)));
                    }
                    let _ = b.fill(A, i, i + 1, vec![body]);
                }
                b
            };
            // the sidecars of blocks 2 and 3 are served; the one of block 1 is pruned everywhere
            node.batch = Some(batch());
            for (_, _, frame) in &chain[1..] {
                give(&mut node, B, sidecar(frame)).await;
            }
            node.import_ready(A).await;
            assert_eq!(node.core.head().0, 0, "imported without its sidecar");
            age(&mut node, 16);
            node.pq_batch_sidecar_tick().await;
            assert!(node.batch.is_none(), "a peer may still send it");
            assert_eq!(node.core.head().0, 0);

            node.batch = Some(batch());
            node.import_ready(A).await;
            assert_eq!(node.core.head().0, 0);
            age(&mut node, 16);
            let unserved = node.sidecar_wait.unserved.as_mut().unwrap();
            assert_eq!(unserved.0, chain[0].0.hash());
            unserved.1 = Instant::now().checked_sub(SIDECAR_PROOF_AFTER).unwrap();
            node.pq_batch_sidecar_tick().await;
            if tamper {
                assert_eq!(node.core.head().0, 0, "passed by a changed proof");
                assert!(node.batch.is_none() && node.sidecar_wait.proven.is_empty());
            } else {
                assert_eq!(
                    node.core.head(),
                    tip,
                    "the fresh node did not reach the tip"
                );
                assert!(node.sidecar_wait.proven.contains(&chain[0].0.hash()));
            }
        }
    }

    /// The committing block is not in the batch (a 900-block epoch ends far from the 128 headers of
    /// a batch; here the batch is the one block 1 of a 2-block epoch, the proof is in block 3):
    /// the supplier is asked for the headers after the batch, page by page, then for the body of
    /// the block that commits to the proof; then the epoch imports as when the proof is in the
    /// batch. A supplier whose body is not its header's is set aside, and a search that finds no
    /// committing block within 4 epochs ends with the batch dropped.
    #[tokio::test]
    async fn the_committed_proof_is_fetched_when_it_is_past_the_batch() {
        let mut src = Reorg::new().await;
        src.block(2, None).await;
        src.block(2, Some(src.proof.clone())).await;
        let chain: Vec<(Header, BlockBody)> = (1..=3)
            .map(|n| {
                let hash = src.f.core.canonical_hash(n).unwrap();
                let header = src.f.core.chain.reader().header(hash).unwrap();
                let body = src.f.core.body(n, hash).unwrap();
                let body = BlockBody {
                    epoch_proof: body.epoch_proof.map(Raw),
                    ..empty_body()
                };
                (header, body)
            })
            .collect();
        let (f, mut node) = proof_fx();
        assert_eq!(f.core.genesis, src.f.core.genesis);
        // a real supplier: the requests of the node reach it
        let peers = |key: u8| {
            let mut c = xone_net::peers::Config::new("t", f.core.spec.chain_id, f.core.genesis);
            c.versions = xone_net::eth::with_pq_wire(c.versions);
            Peers::new(
                c,
                secp256k1::SecretKey::from_secret_bytes([key; 32]).unwrap(),
            )
        };
        let (ours, _events) = peers(4);
        node.peers = ours;
        let (other, _seen) = peers(9);
        let (x, y) = tokio::io::duplex(1 << 20);
        let to = node.peers.id();
        let (supplier, back) = tokio::join!(node.peers.attach(x, None), other.attach(y, Some(to)));
        back.unwrap();
        let supplier = supplier.unwrap();
        node.pq.as_mut().unwrap().on_connected(supplier, 111);

        let hash = |i: usize| chain[i].0.hash();
        let hashes: Vec<B256> = chain.iter().map(|c| c.0.hash()).collect();
        let what = |node: &Follower| match node.inflights.get(&supplier).map(|i| &i.stage) {
            Some(Stage::ProofHeaders(h)) => {
                format!("headers from {:?}", hashes.iter().position(|x| x == h))
            }
            Some(Stage::ProofBody(h)) => {
                format!("body of {:?}", hashes.iter().position(|x| x == h))
            }
            Some(_) => "another".to_string(),
            None => "nothing".to_string(),
        };
        let mut batch = BodyBatch::new(vec![chain[0].0.clone()], supplier);
        batch
            .fill(supplier, 0, 1, vec![chain[0].1.clone()])
            .unwrap();
        node.batch = Some(batch);
        node.import_ready(supplier).await;
        assert_eq!(node.core.head().0, 0, "imported without its sidecar");
        age(&mut node, 16);
        let unserved = node.sidecar_wait.unserved.as_mut().unwrap();
        unserved.1 = Instant::now().checked_sub(SIDECAR_PROOF_AFTER).unwrap();

        // 1: the headers after the batch, from its last block; one block a page
        node.pq_batch_sidecar_tick().await;
        assert_eq!(what(&node), "headers from Some(0)");
        assert!(
            node.batch.is_some(),
            "the batch is kept while the proof is looked for"
        );
        let page = |a: usize, b: usize| Message::BlockHeaders {
            id: None,
            headers: chain[a..=b].iter().map(|c| c.0.clone()).collect(),
        };
        give(&mut node, supplier, page(0, 1)).await;
        assert_eq!(node.core.head().0, 0);
        // 2: block 2 commits to nothing: the next page
        node.pq_batch_sidecar_tick().await;
        assert_eq!(what(&node), "headers from Some(1)");
        let Message::BlockHeaders { headers, .. } = page(1, 2) else {
            unreachable!()
        };
        give(
            &mut node,
            supplier,
            Message::BlockHeaders { id: None, headers },
        )
        .await;
        // 3: block 3 commits to the proof of epoch 0: its body is asked
        node.pq_batch_sidecar_tick().await;
        assert_eq!(what(&node), "body of Some(2)");
        let mut wrong = chain[2].1.clone();
        wrong.epoch_proof = wrong.epoch_proof.map(|p| Raw(flip_last_byte(p.0)));
        give(
            &mut node,
            supplier,
            Message::BlockBodies {
                id: None,
                bodies: vec![wrong],
            },
        )
        .await;
        assert!(node.is_aside(&supplier), "its body is not the header's");
        assert_eq!(node.core.head().0, 0);
        node.banned.clear();
        node.pq_batch_sidecar_tick().await;
        assert!(matches!(
            node.inflights[&supplier].stage,
            Stage::ProofBody(_)
        ));
        give(
            &mut node,
            supplier,
            Message::BlockBodies {
                id: None,
                bodies: vec![chain[2].1.clone()],
            },
        )
        .await;
        // 4: the proof verifies; epoch 0 (blocks 0 and 1) is imported without block 1's sidecar
        node.pq_batch_sidecar_tick().await;
        assert!(node.sidecar_wait.proven.contains(&hash(0)));
        assert_eq!(node.core.head(), (1, hash(0)));
    }

    /// With no block that commits to the proof within 4 epochs, the search ends and the batch is
    /// dropped as before.
    #[tokio::test]
    async fn the_proof_search_ends_after_4_epochs() {
        let (_f, mut node) = proof_fx();
        let hdr = Header {
            number: 1,
            ..Header::default()
        };
        let mut batch = BodyBatch::new(vec![hdr.clone()], A);
        batch.stopped = Some((hdr.hash(), Instant::now()));
        node.batch = Some(batch);
        node.sidecar_wait.unserved = Some((hdr.hash(), Instant::now()));
        node.sidecar_wait.tail = Some(ProofTail {
            stopped: hdr.hash(),
            since: Instant::now().checked_sub(PROOF_SCAN_MAX).unwrap(),
            until: 9,
            headers: Vec::new(),
            bodies: HashMap::new(),
        });
        let unserved = node.sidecar_wait.unserved.as_mut().unwrap();
        unserved.1 = Instant::now().checked_sub(SIDECAR_PROOF_AFTER).unwrap();
        age(&mut node, 16);
        node.pq_batch_sidecar_tick().await;
        assert!(node.batch.is_none() && node.sidecar_wait.tail.is_none());
    }

    /// A new batch does not inherit the deadline of the one before it: its own 16 s start when its
    /// first filled slot lacks a sidecar.
    #[tokio::test]
    async fn a_new_batch_has_its_own_sidecar_deadline() {
        let (_f, mut node, hdr, _) = world();
        node.batch = Some(batch_of(A, &hdr, true));
        node.import_ready(A).await;
        age(&mut node, 16);
        // an import error drops the batch of A, and B's headers start the next one before the tick
        node.batch = Some(batch_of(B, &hdr, false));
        node.pq_batch_sidecar_tick().await;
        assert!(node.batch.is_some(), "dropped by the deadline of A");
        assert!(!node.is_aside(&B));
        assert!(stopped(&mut node).is_none(), "no body is here yet");

        node.batch = Some(batch_of(B, &hdr, true));
        node.import_ready(B).await;
        assert!(stopped(&mut node).unwrap().1.elapsed() < Duration::from_secs(1));
        age(&mut node, 16);
        node.pq_batch_sidecar_tick().await;
        assert!(node.batch.is_none() && node.is_aside(&B));
    }

    /// A supplier whose batches keep failing for want of a sidecar rests longer each time, up to
    /// the normal ban, and starts again once a batch of it imports.
    #[tokio::test]
    async fn a_supplier_without_sidecars_rests_longer_each_time() {
        let (_f, mut node, hdr, frame) = world();
        for secs in [4, 8, 16, 32, 60, 60] {
            node.banned.clear();
            node.batch = Some(batch_of(A, &hdr, true));
            node.import_ready(A).await;
            age(&mut node, 16);
            node.pq_batch_sidecar_tick().await;
            let rest = node.banned[&A].duration_since(Instant::now());
            assert!(about(rest, secs), "{rest:?}, not {secs} s");
        }
        // 10 minutes after the last failure the count starts again
        let last = &mut node.sidecar_wait.failed.get_mut(&A).unwrap().1;
        *last = last.checked_sub(Duration::from_secs(600)).unwrap();
        node.banned.clear();
        node.batch = Some(batch_of(A, &hdr, true));
        node.import_ready(A).await;
        age(&mut node, 16);
        node.pq_batch_sidecar_tick().await;
        let rest = node.banned[&A].duration_since(Instant::now());
        assert!(about(rest, 4), "{rest:?} after 10 minutes");

        node.banned.clear();
        node.batch = Some(batch_of(A, &hdr, true));
        give(&mut node, A, sidecar(&frame)).await;
        assert_eq!(node.core.head().0, 1);
        assert!(node.sidecar_wait.failed.is_empty());
    }

    /// The block and its sidecar arrive in either order; the block is imported and nobody is set aside.
    #[tokio::test]
    async fn a_peer_block_imports_with_its_sidecar_in_either_order() {
        for sidecar_first in [true, false] {
            let (_f, mut node, hdr, frame) = world();
            let mut msgs = [new_block(&hdr), sidecar(&frame)];
            if sidecar_first {
                msgs.reverse();
            }
            for m in msgs {
                give(&mut node, A, m).await;
            }
            assert!(!node.is_aside(&A), "sidecar_first={sidecar_first}");
            assert_eq!(node.core.head().0, 1, "sidecar_first={sidecar_first}");
            assert!(node.peers.pq_sidecar_cached(0, hdr.hash()));
        }
    }

    /// A sidecar the header does not commit to neither blocks the real one nor counts against the peer
    /// that sent the block.
    #[tokio::test]
    async fn a_wrong_sidecar_does_not_stop_the_block() {
        for wrong_first in [true, false] {
            let (_f, mut node, hdr, frame) = world();
            let mut chunk = SidecarChunk::decode(&frame).unwrap();
            chunk.payload = vec![0x5a; 64].into();
            let wrong = sidecar(&chunk.encode().unwrap());
            if wrong_first {
                give(&mut node, B, wrong).await;
                give(&mut node, A, new_block(&hdr)).await;
            } else {
                give(&mut node, A, new_block(&hdr)).await;
                give(&mut node, B, wrong).await;
            }
            assert_eq!(node.core.head().0, 0);
            give(&mut node, A, sidecar(&frame)).await;
            assert!(!node.is_aside(&A), "wrong_first={wrong_first}");
            assert_eq!(node.core.head().0, 1, "wrong_first={wrong_first}");
        }
    }

    /// A body batch stops at a block without its sidecar, blames nobody, and goes on when it arrives.
    #[tokio::test]
    async fn a_body_batch_waits_for_a_sidecar() {
        let (_f, mut node, hdr, frame) = world();
        node.batch = Some(batch_of(A, &hdr, true));
        node.import_ready(A).await;
        assert!(!node.is_aside(&A));
        assert!(node.batch.is_some());
        give(&mut node, A, sidecar(&frame)).await;
        assert_eq!(node.core.head().0, 1);
        assert!(!node.is_aside(&A));
    }

    /// A batch whose sidecar never comes is dropped after the availability timeout. Its supplier rests
    /// for a moment and is not banned.
    #[tokio::test]
    async fn a_body_batch_without_a_sidecar_is_dropped_in_the_end() {
        let (_f, mut node, hdr, _) = world();
        node.batch = Some(batch_of(A, &hdr, true));
        node.import_ready(A).await;
        age(&mut node, 15);
        node.pq_batch_sidecar_tick().await;
        assert!(node.batch.is_some());
        age(&mut node, 16);
        node.pq_batch_sidecar_tick().await;
        assert!(node.batch.is_none());
        let rest = node.banned[&A].duration_since(Instant::now());
        assert!(about(rest, 4), "{rest:?}");
    }

    /// One peer cannot push out what another peer sent until the whole queue is full.
    #[test]
    fn waiting_blocks_and_chunks_are_bounded_per_peer() {
        let mut w = SidecarWait::default();
        let hash = |n: u64| B256::from(alloy_primitives::U256::from(n));
        w.keep_early(B, hash(0), vec![0].into());
        let Message::NewBlock(nb) = new_block(&Header::default()) else {
            panic!("not a NewBlock");
        };
        w.hold(hash(0), B, nb.clone());
        for n in 1..100 {
            w.keep_early(A, hash(n), vec![1].into());
            w.hold(hash(n), A, nb.clone());
        }
        assert_eq!(w.early.len(), 8 + 1);
        assert_eq!(w.blocks.len(), 2 + 1);
        assert!(w.block(hash(0)).is_some() && w.block(hash(99)).is_some());
        for n in 100..200 {
            let peer = PeerId::from_slice(&[u8::try_from(n).unwrap(); 64]);
            w.keep_early(peer, hash(n), vec![1].into());
            w.hold(hash(n), peer, nb.clone());
        }
        assert_eq!(w.early.len(), 32);
        assert_eq!(w.blocks.len(), 16);
    }

    /// A certificate of round 5 over `payload`, signed by both masternodes of `f`.
    fn both_sign(
        f: &Fx,
        domain: xone_primitives::Domain,
        payload: &[u8],
    ) -> Vec<alloy_primitives::Bytes> {
        [(&f.k0, &f.p0), (&f.k1, &f.p1)]
            .iter()
            .map(|(k, p)| {
                let (ec, pq) = v06_hybrid_sig(&f.core.spec, k, p, domain, payload);
                alloy_primitives::Bytes::from([ec.as_ref(), pq.as_ref()].concat())
            })
            .collect()
    }

    /// The TC sidecar, the TC answer and the QC answer of round 5 and `gap`, as 0xe5 messages; with
    /// `bad`, one signature byte is wrong.
    fn certs(f: &Fx, gap: u64, bad: bool) -> [(&'static str, Message); 3] {
        use alloy_primitives::Bytes;
        use xone_consensus::v2::cert::{timeout_payload, vote_payload};
        use xone_net::pq_sidecar::{CertByHashMsg, CertKind, TcSidecarPayload};
        use xone_primitives::{BlockInfo, Domain, QuorumCert, TimeoutCert};
        let round = 5;
        let break_one = |mut sigs: Vec<Bytes>| {
            if bad {
                let mut b = sigs[0].to_vec();
                *b.last_mut().unwrap() ^= 1;
                sigs[0] = b.into();
            }
            sigs
        };
        let tc = TimeoutCert {
            round,
            signatures: break_one(both_sign(
                f,
                Domain::TimeoutV2,
                &timeout_payload(round, gap),
            )),
            gap_number: gap,
        };
        let info = BlockInfo {
            hash: B256::repeat_byte(5),
            round,
            number: 5,
        };
        let qc = QuorumCert {
            signatures: break_one(both_sign(f, Domain::VoteV2, &vote_payload(&info, gap))),
            proposed_block_info: info,
            gap_number: gap,
        };
        let side = TcSidecarPayload {
            round,
            gap_number: gap,
            tc_hash: xone_primitives::compute_tc_sigs_root(round, gap, &tc.signatures),
            signer_bitmap: xone_primitives::encode_signer_bitmap(&[0, 1]).unwrap(),
            tc_sigs: tc.signatures.clone(),
        };
        let answer = |kind, cert_hash, payload: Vec<u8>| {
            let msg = CertByHashMsg {
                request_id: 1,
                kind,
                cert_hash,
                payload: Some(payload.into()),
            };
            sidecar(&msg.encode().unwrap())
        };
        let tc_hash = xone_primitives::timeout_cert_hash(&tc);
        let qc_hash = xone_primitives::quorum_cert_hash(&qc);
        [
            ("TC sidecar", sidecar(&side.encode().unwrap())),
            ("TC", answer(CertKind::Tc, tc_hash, alloy_rlp::encode(&tc))),
            ("QC", answer(CertKind::Qc, qc_hash, alloy_rlp::encode(&qc))),
        ]
    }

    /// Connects a peer with the key `key` to `node`. The peer stays while the first value is held.
    async fn connect(node: &mut Follower, key: u8) -> (Peers, PeerId) {
        let (sender, _events) = Peers::new(
            xone_net::peers::Config::new("t", node.core.spec.chain_id, node.core.genesis),
            secp256k1::SecretKey::from_secret_bytes([key; 32]).unwrap(),
        );
        let (a, b) = tokio::io::duplex(1 << 20);
        let to = node.peers.id();
        let (peer, other) = tokio::join!(node.peers.attach(a, None), sender.attach(b, Some(to)));
        other.unwrap();
        (sender, peer.unwrap())
    }

    /// Whether `node` keeps a connected peer that sends it `msg`.
    async fn keeps_the_sender(node: &mut Follower, msg: Message) -> bool {
        let (_sender, peer) = connect(node, 9).await;
        assert_eq!(node.peers.peer_count(), 1);
        give(node, peer, msg).await;
        node.peers.peer_count() == 1
    }

    /// A TC sidecar that was verified once is not verified again, whoever sends the copy.
    #[tokio::test]
    async fn a_repeated_tc_sidecar_is_verified_once() {
        let f = fx();
        let mut node = v06_test_follower(f.core.clone());
        let [(_, msg), ..] = certs(&f, 0, false);
        let Message::Opaque { item, .. } = msg else {
            panic!("not a sidecar");
        };
        assert_eq!(node.pq_on_tc_sidecar(A, &item.0), Judged::Valid);
        // without the keys a second check could not say Valid
        f.core.hist.write().pq.by_gap.clear();
        assert_eq!(node.pq_on_tc_sidecar(B, &item.0), Judged::Valid);
    }

    /// When a TC sidecar was already verified earlier (e.g. before the v0.6 fork or after
    /// `pq_fetched_certs` evicted it), receiving the TC sidecar again must still re-hold the TC
    /// and run `pq_try_apply_sync_refs` so a waiting `SyncInfoRef` is unblocked.
    #[tokio::test]
    async fn pq_v06_tc_sidecar_already_verified_still_unblocks_pending_sync_info_ref() {
        let f = fx();
        let mut node = v06_test_follower(f.core.clone());
        node.peers.set_pq_v06_sync_info(true);
        let [(_, msg), ..] = certs(&f, 0, false);
        let Message::Opaque { item, .. } = msg else {
            panic!("not a sidecar");
        };
        let decoded = xone_net::pq_sidecar::TcSidecarPayload::decode(&item.0).unwrap();
        let tc = xone_primitives::TimeoutCert {
            round: decoded.round,
            signatures: decoded.tc_sigs,
            gap_number: decoded.gap_number,
        };
        let tc_hash = xone_primitives::timeout_cert_hash(&tc);

        // First arrival verifies and caches the TC sidecar.
        assert_eq!(node.pq_on_tc_sidecar(A, &item.0), Judged::Valid);
        // Simulate eviction from pq_fetched_certs while NodePqGossip still remembers the verified TC.
        node.pq_fetched_certs.clear();
        node.pq_fetched_cert_order.clear();

        // A SyncInfoRef referencing this TC arrives and waits because pq_fetched_certs no longer holds it.
        node.pq_remember_sync_ref(
            A,
            xone_primitives::SyncInfoRef {
                highest_qc_round: 0,
                highest_qc_hash: B256::ZERO,
                highest_tc_round: tc.round,
                highest_tc_hash: tc_hash,
            },
        );
        assert_eq!(
            node.pq_sync_refs.len(),
            1,
            "SyncInfoRef should be waiting for the TC"
        );

        // Re-receiving the already-verified TC sidecar must re-hold it and unblock the pending SyncInfoRef.
        assert_eq!(node.pq_on_tc_sidecar(B, &item.0), Judged::Valid);
        assert!(
            node.pq_sync_refs.is_empty(),
            "already-verified TC sidecar must still unblock a pending SyncInfoRef"
        );
    }

    /// 3-validator regression test for the WP v0.6 SyncInfoRef consensus deadlock:
    /// V3 misses TC(R) sidecar, drops its first GetCertByHash fetch (4 ticks evict pending
    /// pq_sync_refs), and after REPEAT_AFTER (5 s) V1's periodic SyncInfoRef retry is accepted
    /// by V3, fetches TC(R), and advances V3 to R+1.
    #[tokio::test]
    async fn pq_v06_three_validator_sync_info_ref_retry_recovers_lagging_validator_after_fetch_timeout(
    ) {
        use xone_consensus::v2::bft::{
            Bft, Chain, Config as BftConfig, EpochFacts, Event as BftEvent, HeaderFacts,
        };
        use xone_consensus::v2::cert::{timeout_payload, Secp};
        use xone_consensus::v2::safety::SafetyRecord;
        use xone_consensus::v2::Error as BftError;
        use xone_net::pq_sidecar::CertKind;
        use xone_primitives::{BlockInfo, Domain, Durability, QuorumCert, SyncInfo, TimeoutCert};

        // Build a 3-validator PQ devnet fixture (V1, V2, V3; cert_threshold = 2).
        let f = fx();
        let k2 = secp256k1::SecretKey::from_secret_bytes([0x33u8; 32]).unwrap();
        let a2 = v06_ecdsa_address(&k2);

        let round = 5u64;
        let gap = 0u64;
        // V1 and V2 (quorum 2 of 3) form TC(R = 5).
        let tc = TimeoutCert {
            round,
            signatures: both_sign(&f, Domain::TimeoutV2, &timeout_payload(round, gap)),
            gap_number: gap,
        };
        let blank_qc = QuorumCert {
            proposed_block_info: BlockInfo {
                hash: B256::ZERO,
                round: 0,
                number: 0,
            },
            signatures: Vec::new(),
            gap_number: 0,
        };
        let sync_msg = xone_net::eth::BftMessage::SyncInfo(SyncInfo {
            highest_quorum_cert: blank_qc.clone(),
            highest_timeout_cert: tc.clone(),
        });

        // V3: real Follower + real Peers (eth/111) + real Bft channel.
        let mut v3 = v06_test_follower(f.core.clone());
        let mut v3_cfg = xone_net::peers::Config::new("v3", f.core.spec.chain_id, f.core.genesis);
        v3_cfg.versions = xone_net::eth::with_pq_wire(v3_cfg.versions);
        let (v3_peers, mut v3_ev) = Peers::new(v3_cfg, k2);
        v3_peers.set_pq_v06_sync_info(true);
        v3.peers = v3_peers;
        let (bft_tx, bft_rx) = std::sync::mpsc::sync_channel(32);
        v3.bft = Some(BftIntake::spawn(bft_tx));

        // V1: real Peers (eth/111) connected to V3 over duplex.
        let mut v1_cfg = xone_net::peers::Config::new("v1", f.core.spec.chain_id, f.core.genesis);
        v1_cfg.versions = xone_net::eth::with_pq_wire(v1_cfg.versions);
        let (v1_peers, _v1_ev) = Peers::new(v1_cfg, f.k0);
        v1_peers.set_pq_v06_sync_info(true);
        let (a, b) = tokio::io::duplex(1 << 20);
        let v3_id = v3.peers.id();
        let (v3_peer_of_v1, v1_peer_of_v3) =
            tokio::join!(v3.peers.attach(a, None), v1_peers.attach(b, Some(v3_id)));
        let _v1_id = v3_peer_of_v1.unwrap();
        v1_peer_of_v3.unwrap();
        // Drain V3's Connected event.
        let _ = tokio::time::timeout(Duration::from_secs(2), v3_ev.recv()).await;

        // V3's BFT engine starts at round R = 5 (lagging behind V1/V2 which moved to R+1 = 6).
        let (masternodes, timeout_keys, head_hash) = {
            let h = f.core.hist.read();
            let w = h.switches.last().unwrap();
            let mut mns = h.switch_masternodes(w);
            if !mns.contains(&a2) {
                mns.push(a2);
            }
            let keys = h
                .pq_keys(xone_primitives::pq_registry::Role::Timeout, gap)
                .unwrap()
                .clone();
            (mns, keys, h.tip().hash)
        };
        struct ThreeValChain {
            spec: xone_chainspec::ChainSpec,
            head: Arc<HeaderFacts>,
            epoch: Arc<EpochFacts>,
            keys: std::collections::BTreeMap<Address, alloy_primitives::Bytes>,
        }
        impl Chain for ThreeValChain {
            fn header(&self, hash: &B256) -> Option<Arc<HeaderFacts>> {
                (*hash == self.head.hash || hash.is_zero()).then(|| self.head.clone())
            }
            fn head(&self) -> Option<Arc<HeaderFacts>> {
                Some(self.head.clone())
            }
            fn epoch(&self, _hash: &B256) -> Result<Arc<EpochFacts>, BftError> {
                Ok(self.epoch.clone())
            }
            fn epoch_of_round(&self, _round: u64) -> Result<Arc<EpochFacts>, BftError> {
                Ok(self.epoch.clone())
            }
            fn candidates(&self, _gap: u64) -> Option<Arc<[Address]>> {
                Some(self.epoch.masternodes.clone().into())
            }
            fn timeout_gap(&self, _round: u64) -> Result<u64, BftError> {
                Ok(0)
            }
            fn pq_keys(
                &self,
                _role: xone_primitives::pq_registry::Role,
                _gap: u64,
            ) -> Option<(
                &xone_chainspec::ChainSpec,
                &std::collections::BTreeMap<Address, alloy_primitives::Bytes>,
            )> {
                Some((&self.spec, &self.keys))
            }
            fn pq_spec(&self) -> Option<&xone_chainspec::ChainSpec> {
                Some(&self.spec)
            }
        }
        let chain_view = ThreeValChain {
            spec: f.core.spec.clone(),
            head: Arc::new(HeaderFacts {
                number: f.core.spec.xdpos.v2.as_ref().unwrap().switch_block,
                hash: head_hash,
                parent: B256::ZERO,
                round: 0,
                qc: None,
            }),
            epoch: Arc::new(EpochFacts {
                masternodes,
                gap: 0,
                switch: head_hash,
            }),
            keys: timeout_keys,
        };
        let mut v2 = f.core.spec.xdpos.v2.clone().unwrap();
        for row in &mut v2.configs {
            row.1.cert_threshold = 0.66;
        }
        let bft_cfg = BftConfig {
            v2,
            gap: f.core.spec.xdpos.gap,
            me: Some(a2),
        };
        let mut v3_bft = Bft::new(bft_cfg, Secp, SafetyRecord::new(a2)).unwrap();
        let _ = v3_bft.step(&chain_view, Durability::Durable, BftEvent::Synced);
        assert!(
            v3_bft.initialized(),
            "V3 BFT machine must be seeded at V2 head"
        );
        assert!(v3_bft.round() < round + 1);
        // V2: a second eth/111 peer whose session drops the first GetCertByHash request.
        let (a2_io, b2_io) = tokio::io::duplex(1 << 20);
        let (v2_attach, v2_conn) = tokio::join!(v3.peers.attach(a2_io, None), async {
            let mut conn = xone_net::rlpx::Conn::connect(
                b2_io,
                f.k1,
                v3_id,
                &xone_net::rlpx::LocalHello {
                    name: "v2".into(),
                    caps: vec![xone_net::rlpx::Cap::eth(111)],
                },
            )
            .await
            .unwrap();
            let v = conn.eth_version;
            let status = alloy_rlp::encode(xone_net::eth::Status62 {
                version: u32::try_from(v).unwrap(),
                network_id: f.core.spec.chain_id,
                td: alloy_primitives::U256::from(1),
                head: f.core.genesis,
                genesis: f.core.genesis,
            });
            conn.send(xone_net::eth::codes::STATUS, &status)
                .await
                .unwrap();
            let (code, _) = conn.recv().await.unwrap();
            assert_eq!(code, xone_net::eth::codes::STATUS);
            conn
        });
        v2_attach.unwrap();
        let mut v2_conn = v2_conn;
        // Drain V2's Connected event on V3.
        let _ = tokio::time::timeout(Duration::from_secs(2), v3_ev.recv()).await;

        // Step 1: V2 sends the first SyncInfoRef over eth/111 (V3 missed TC(5) sidecar).
        let sync_ref = xone_primitives::SyncInfoRef {
            highest_qc_round: blank_qc.proposed_block_info.round,
            highest_qc_hash: xone_primitives::quorum_cert_hash(&blank_qc),
            highest_tc_round: tc.round,
            highest_tc_hash: xone_primitives::timeout_cert_hash(&tc),
        };
        v2_conn
            .send(
                xone_net::eth::codes::SYNC_INFO,
                &alloy_rlp::encode(sync_ref),
            )
            .await
            .unwrap();
        let ev1 = tokio::time::timeout(Duration::from_secs(2), v3_ev.recv())
            .await
            .expect("V3 must receive first SyncInfoRef")
            .unwrap();
        v3.on_event(ev1).await;
        assert_eq!(v3.pq_sync_refs.len(), 1, "V3 awaits TC(5) cert fetch");

        // Step 2: V2 receives V3's GetCertByHash and drops it without answering; 4 ticks of
        // pq_cert_fetch_tick expire the fetch and evict the pending SyncInfoRef from V3.
        let (req_code, _) = tokio::time::timeout(Duration::from_secs(2), v2_conn.recv())
            .await
            .expect("V2 must receive V3's GetCertByHash")
            .unwrap();
        assert_eq!(req_code, xone_net::eth::codes::GET_SIDECAR);
        for _ in 0..4 {
            for (kind, hash) in v3.peers.pq_cert_fetch_tick() {
                v3.pq_sync_refs.retain(|(_, r)| match kind {
                    CertKind::Qc => r.highest_qc_hash != hash,
                    CertKind::Tc => r.highest_tc_hash != hash,
                });
            }
        }
        assert!(
            v3.pq_sync_refs.is_empty(),
            "4 s fetch timeout must have evicted the pending SyncInfoRef"
        );
        assert!(
            bft_rx.try_recv().is_err(),
            "V3 must still be stuck before R+1"
        );

        // Step 3: After REPEAT_AFTER (5 s), V1 periodically retries SyncInfo via resend_bft.
        tokio::time::sleep(xone_net::bft_gossip::REPEAT_AFTER + Duration::from_millis(150)).await;
        assert_eq!(v1_peers.resend_bft(&sync_msg), 1);

        // V3 accepts the retried SyncInfoRef, fetches TC(5) from V1, verifies it, and forwards
        // the reconstructed SyncInfo to V3's Bft engine.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        let mut forwarded = None;
        while tokio::time::Instant::now() < deadline {
            if let Ok((_peer, msg)) = bft_rx.try_recv() {
                forwarded = Some(msg);
                break;
            }
            if let Ok(Some(ev)) =
                tokio::time::timeout(Duration::from_millis(200), v3_ev.recv()).await
            {
                v3.on_event(ev).await;
            }
        }
        let Some(xone_net::eth::BftMessage::SyncInfo(rebuilt)) = forwarded else {
            panic!("V3 did not reconstruct and forward SyncInfo after periodic SyncInfoRef retry");
        };
        assert_eq!(rebuilt.highest_timeout_cert.round, round);
        // Feed the verified SyncInfo into V3's Bft machine (as producer.rs does) -> V3 advances to R+1!
        let _ = v3_bft.step(
            &chain_view,
            Durability::Durable,
            BftEvent::SyncInfo(rebuilt, None),
        );
        assert_eq!(
            v3_bft.round(),
            round + 1,
            "lagging validator V3 must advance to round {}",
            round + 1
        );
    }

    /// The 5051 round split: a `SyncInfoRef` that names this node's own highest QC resolves it
    /// locally. Before, the QC was fetched from a peer, and a fetch that timed out dropped the
    /// reference.
    #[tokio::test]
    async fn a_sync_info_ref_resolves_its_qc_from_the_local_highest_qc() {
        use xone_net::pq_sidecar::CertKind;
        let f = fx();
        let mut node = v06_test_follower(f.core.clone());
        node.peers.set_pq_v06_sync_info(true);
        let [_, _, (_, qc_answer)] = certs(&f, 0, false);
        let payload = |m: &Message| {
            let Message::Opaque { item, .. } = m else {
                panic!("not a sidecar")
            };
            xone_net::pq_sidecar::CertByHashMsg::decode(&item.0)
                .unwrap()
                .payload
                .unwrap()
        };
        let qc = <xone_primitives::QuorumCert as alloy_rlp::Decodable>::decode(
            &mut payload(&qc_answer).as_ref(),
        )
        .unwrap();
        let qc_hash = xone_primitives::quorum_cert_hash(&qc);
        let sync_ref = xone_primitives::SyncInfoRef {
            highest_qc_round: 5,
            highest_qc_hash: qc_hash,
            highest_tc_round: 0,
            highest_tc_hash: B256::ZERO,
        };

        // the QC is this node's own highest QC: no fetch, the reference applies
        assert!(node.pq_held_cert(CertKind::Qc, qc_hash).is_none());
        node.peers.note_local_qc(&qc);
        assert!(node.pq_held_cert(CertKind::Qc, qc_hash).is_some());
        node.pq_remember_sync_ref(A, sync_ref);
        assert!(
            node.pq_sync_refs.is_empty(),
            "the local QC did not resolve it"
        );
    }

    /// One peer has 8 TC sidecars a second checked. One over that is dropped unchecked and the peer
    /// stays; another peer has its own 8.
    #[tokio::test]
    async fn one_peer_has_a_bounded_tc_check_rate() {
        let f = fx();
        {
            let mut h = f.core.hist.write();
            let next = h.pq.by_gap[&0].clone();
            h.pq.by_gap.insert(450, next);
        }
        let mut node = v06_test_follower(f.core.clone());
        let [(_, unknown), ..] = certs(&f, 450, true);
        let [(_, bad), ..] = certs(&f, 0, true);
        let (_first, a) = connect(&mut node, 9).await;
        let (_second, b) = connect(&mut node, 10).await;
        node.tc_rate.held = Some(Instant::now());
        for _ in 0..8 {
            give(&mut node, a, unknown.clone()).await;
        }
        give(&mut node, a, bad.clone()).await;
        assert_eq!(node.peers.peer_count(), 2, "checked over the limit");
        give(&mut node, b, bad).await;
        assert_eq!(node.peers.peer_count(), 1, "the other peer was not checked");
    }

    /// A TC sidecar or a fetched certificate that this node cannot judge yet is dropped, and the
    /// honest peer that sent it stays connected.
    #[tokio::test]
    async fn a_certificate_a_lagging_node_cannot_judge_keeps_its_sender() {
        let mut lost = Vec::new();
        for i in 0..3 {
            // the keys of the certificate's gap block are not loaded
            let f = fx();
            f.core.hist.write().pq.by_gap.clear();
            let mut node = v06_test_follower(f.core.clone());
            let (what, msg) = certs(&f, 0, false)[i].clone();
            if !keeps_the_sender(&mut node, msg).await {
                lost.push((what, "no keys"));
            }
            assert!(node.pq_fetched_certs.is_empty(), "{what}: kept unverified");

            // the keys of the next epoch are loaded, but its switch block is not imported: the
            // masternodes known here are still the ones before it. A wrong signature stands for one
            // of a masternode that is not known yet
            let (f, g) = (fx(), fx());
            {
                let mut h = f.core.hist.write();
                let next = h.pq.by_gap[&0].clone();
                h.pq.by_gap.insert(450, next);
                h.pq.by_gap.remove(&0);
            }
            let mut node = v06_test_follower(f.core.clone());
            let (what, msg) = certs(&g, 450, true)[i].clone();
            if !keeps_the_sender(&mut node, msg).await {
                lost.push((what, "no switch"));
            }
            assert!(node.pq_fetched_certs.is_empty(), "{what}: kept unverified");
        }
        assert!(lost.is_empty(), "disconnected an honest sender: {lost:?}");
    }

    /// A timeout that opens an epoch carries the next gap number before the switch block exists. With
    /// the keys of that gap here and signatures of masternodes known here, it is valid and used.
    #[tokio::test]
    async fn a_valid_certificate_of_the_next_gap_is_used_before_its_switch_block() {
        for i in 0..3 {
            let f = fx();
            {
                let mut h = f.core.hist.write();
                let next = h.pq.by_gap[&0].clone();
                h.pq.by_gap.insert(450, next);
            }
            let mut node = v06_test_follower(f.core.clone());
            let (what, msg) = certs(&f, 450, false)[i].clone();
            if let Message::Opaque { item, .. } = &msg {
                if i == 0 {
                    assert_eq!(node.pq_on_tc_sidecar(A, &item.0), Judged::Valid);
                }
            }
            assert!(keeps_the_sender(&mut node, msg).await, "{what}");
            assert_eq!(node.pq_fetched_certs.len(), usize::from(i > 0), "{what}");
        }
    }

    /// A node that has the keys and the switch, but not the gap snapshot or not the masternodes of
    /// the switch block, cannot judge a certificate either.
    #[tokio::test]
    async fn a_certificate_without_its_snapshot_or_masternodes_keeps_its_sender() {
        let mut lost = Vec::new();
        for i in 0..3 {
            // block 1 opens the epoch; its gap snapshot is gone
            let (f, mut node, hdr, frame) = world();
            give(&mut node, A, new_block(&hdr)).await;
            give(&mut node, A, sidecar(&frame)).await;
            {
                let mut h = f.core.hist.write();
                let w = h.switches.last().unwrap().clone();
                assert_eq!((w.number, h.switch_masternodes(&w).len()), (1, 2));
                h.spec.xdpos.epoch = 1; // so that block 1 is not of the first epoch
                h.gaps.clear();
                assert!(h.pool(1).is_err());
            }
            let (what, msg) = certs(&f, 0, false)[i].clone();
            if !keeps_the_sender(&mut node, msg).await {
                lost.push((what, "no snapshot"));
            }

            // the switch is known by its row only, without the block that lists the masternodes
            let f = fx();
            {
                let mut h = f.core.hist.write();
                let next = h.pq.by_gap[&0].clone();
                h.pq.by_gap.insert(450, next);
                h.switches.push(crate::services::hist::Switch {
                    number: 900,
                    hash: B256::repeat_byte(9),
                    round: 5,
                    epoch: 1,
                });
            }
            let mut node = v06_test_follower(f.core.clone());
            let (what, msg) = certs(&f, 450, false)[i].clone();
            if !keeps_the_sender(&mut node, msg).await {
                lost.push((what, "no masternodes"));
            }
            assert!(node.pq_fetched_certs.is_empty(), "{what}: kept unverified");
        }
        assert!(lost.is_empty(), "disconnected an honest sender: {lost:?}");
    }

    /// The same messages are taken by a node that has the keys, and with a bad signature they still
    /// disconnect the sender.
    #[tokio::test]
    async fn a_certificate_with_a_bad_signature_disconnects_its_sender() {
        for bad in [false, true] {
            for i in 0..3 {
                let f = fx();
                let mut node = v06_test_follower(f.core.clone());
                let (what, msg) = certs(&f, 0, bad)[i].clone();
                let kept = keeps_the_sender(&mut node, msg).await;
                assert_eq!(kept, !bad, "{what}, bad={bad}");
                let held = usize::from(!bad && i > 0);
                assert_eq!(node.pq_fetched_certs.len(), held, "{what}, bad={bad}");
            }
        }
    }

    pub(super) fn v06_session_peers(f: &Fx, key: u8) -> (Peers, Receiver<Event>) {
        let mut cfg = xone_net::peers::Config::new("t", f.core.spec.chain_id, f.core.genesis);
        cfg.versions = xone_net::eth::with_pq_wire(cfg.versions);
        cfg.pq_v06_sidecar_from = Some(1);
        Peers::new(
            cfg,
            secp256k1::SecretKey::from_secret_bytes([key; 32]).unwrap(),
        )
    }

    /// Sync past the serving cache's 256 entries using retained sidecars from the same peer.
    #[tokio::test]
    async fn a_follower_syncs_more_blocks_than_the_sidecar_cache_holds() {
        let f = fx();
        let mut node = v06_test_follower(f.core.clone());
        let producer_core = fx();
        let mut producer = v06_test_follower(producer_core.core.clone());
        let (ours, mut events) = v06_session_peers(&f, 4);
        let (theirs, mut producer_events) = v06_session_peers(&f, 5);
        node.peers = ours;
        producer.peers = theirs;

        const BLOCKS: u64 = 257;
        for number in 1..=BLOCKS {
            let (header, payload) = v06_block(&producer_core);
            let hash = header.hash();
            producer.core.v06.push_local_sidecar(0, payload);
            producer.pq_advance_head();
            give(&mut producer, A, new_block(&header)).await;
            assert_eq!(producer.core.head(), (number, hash));
            assert!(producer.peers.pq_sidecar_cached(0, hash));
        }
        let head = producer.core.head();
        // The cache drops its lowest key, so which block left it depends on the hashes.
        let left: Vec<B256> = (1..=BLOCKS)
            .map(|n| producer.core.chain.reader().canonical_hash(n).unwrap())
            .filter(|&hash| !producer.peers.pq_sidecar_cached(0, hash))
            .collect();
        let [evicted] = left[..] else {
            panic!("{} blocks left the cache", left.len());
        };
        assert!(producer
            .pq
            .as_ref()
            .unwrap()
            .gossip()
            .sidecars()
            .is_complete(0, evicted));

        let (a, b) = tokio::io::duplex(1 << 20);
        let (from, to) = (producer.peers.id(), node.peers.id());
        let (x, y) = tokio::join!(
            node.peers.attach(a, None),
            producer.peers.attach(b, Some(to))
        );
        assert_eq!((x.unwrap(), y.unwrap()), (from, to));
        // As in production, header and body requests go to a server and the rest to the follower.
        let server = |f: &Follower| Server {
            core: f.core.clone(),
            peers: f.peers.clone(),
            pool: f.pool.clone(),
            serving: Arc::new(Semaphore::new(SERVING)),
            jobs: ServeJobs::new(SERVING + SERVE_QUEUE),
            budget: None,
            serve_cells: false,
        };
        let mut sides = [(server(&node), node), (server(&producer), producer)];
        timeout(Duration::from_secs(120), async {
            while sides[0].1.core.head().0 < BLOCKS {
                let (side, ev) = tokio::select! {
                    ev = events.recv() => (0, ev.unwrap()),
                    ev = producer_events.recv() => (1, ev.unwrap()),
                };
                let (server, follower) = &mut sides[side];
                match ev {
                    Event::Message { peer, msg, .. } if for_server(&msg) => {
                        server.serve(&peer, &msg);
                    }
                    ev => follower.on_event(ev).await,
                }
                let [(_, node), (_, producer)] = &mut sides;
                if node.sidecar_wait.asked.is_none() {
                    continue;
                }
                // The next group is asked for once this one has arrived, not by the clock.
                node.sidecar_wait.asked = Some(Instant::now());
                if node.peers.pq_sidecar_pending_len() == 0 {
                    producer.peers.pq_sidecar_tick();
                    node.sidecar_wait.asked = Some(Instant::now() - SIDECAR_BATCH_EVERY);
                    node.pq_batch_sidecar_tick().await;
                }
            }
        })
        .await
        .expect("the follower caught up through the historical batch");
        let [(_, node), (_, producer)] = &sides;
        assert_eq!(node.core.head(), head);
        assert!(!producer.peers.pq_sidecar_cached(0, evicted));
    }

    #[tokio::test]
    async fn a_retained_sidecar_is_served_after_live_tip_pressure_and_a_restart() {
        use xone_net::{pq_sidecar::SidecarStore, pq_sidecar_avail::SidecarRequest};

        let f = fx();
        let mut node = v06_test_follower(f.core.clone());
        let (theirs, mut events) = v06_session_peers(&f, 4);
        let tmp = tempfile::tempdir().unwrap();
        const CAP: usize = 40 * 1024;
        let open =
            || SidecarStore::with_byte_budgets(10, 1024, CAP, CAP).with_archive_dir(tmp.path());
        let pq = node.pq.as_mut().unwrap();
        pq.set_v06_block(1);
        pq.on_connected(A, 111);
        *pq.gossip_mut().sidecars_mut() = open();

        let mut wanted = Vec::new();
        for number in 1..=12 {
            let (header, payload) = v06_block(&f);
            give(&mut node, A, new_block(&header)).await;
            give(&mut node, A, sidecar(&sidecar_frame(&header, &payload))).await;
            assert_eq!(
                node.core.head(),
                (number, header.hash()),
                "live tip refused"
            );
            wanted.push((header.hash(), payload.encode().unwrap()));
        }
        node.pq_advance_head();
        let store = node.pq.as_mut().unwrap().gossip_mut().sidecars_mut();
        assert!(wanted.iter().map(|(_, raw)| raw.len()).sum::<usize>() > 2 * CAP);
        assert!(store.total_bytes() <= CAP);
        for (hash, raw) in &wanted {
            assert_eq!(
                store.get(0, *hash).as_ref(),
                Some(raw),
                "lost to the live tip"
            );
        }
        *store = open();

        let (ours, mut node_events) = v06_session_peers(&f, 5);
        node.peers = ours;
        let (a, b) = tokio::io::duplex(1 << 20);
        let (to, from) = (node.peers.id(), theirs.id());
        let (x, y) = tokio::join!(theirs.attach(a, None), node.peers.attach(b, Some(from)));
        assert_eq!((x.unwrap(), y.unwrap()), (to, from));
        let (hash, raw) = &wanted[0];
        let item = Raw(SidecarRequest::new(0, *hash).encode().into());
        let code = xone_net::eth::codes::GET_SIDECAR;
        theirs.send(&to, Message::Opaque { code, item }).unwrap();
        let chunk = timeout(Duration::from_secs(10), async {
            loop {
                tokio::select! {
                    ev = node_events.recv() => node.on_event(ev.unwrap()).await,
                    ev = events.recv() => if let Event::Message { msg: Message::Opaque { code: SIDECAR_CODE, item }, .. } = ev.unwrap() {
                        break SidecarChunk::decode(&item.0).unwrap();
                    },
                }
            }
        })
        .await
        .expect("the retained sidecar was served");
        assert_eq!((chunk.block_hash, &chunk.payload), (*hash, raw));
    }

    /// A relay imports a block of another sealer and must then answer `0xec` for its sidecar.
    /// `sidecar_first`: the sealer pushes the 0xe5 chunks before NewBlock (go-ethereum's order).
    async fn relay_serves_the_sidecar_of_a_block_it_imported(sidecar_first: bool) {
        use xone_net::pq_sidecar_avail::SidecarRequest;

        let (f, mut node, hdr, frame) = world();
        node.pq.as_mut().unwrap().set_v06_block(1);
        let (theirs, mut events) = v06_session_peers(&f, 4);
        let (ours, mut node_events) = v06_session_peers(&f, 5);
        node.peers = ours;
        if sidecar_first {
            give(&mut node, A, sidecar(&frame)).await;
            give(&mut node, A, new_block(&hdr)).await;
        } else {
            give(&mut node, A, new_block(&hdr)).await;
            give(&mut node, A, sidecar(&frame)).await;
        }
        assert_eq!(node.core.head(), (1, hdr.hash()), "block 1 not imported");
        let (a, b) = tokio::io::duplex(1 << 20);
        let (to, from) = (node.peers.id(), theirs.id());
        let (x, y) = tokio::join!(theirs.attach(a, None), node.peers.attach(b, Some(from)));
        assert_eq!((x.unwrap(), y.unwrap()), (to, from));
        let item = Raw(SidecarRequest::new(0, hdr.hash()).encode().into());
        let code = xone_net::eth::codes::GET_SIDECAR;
        theirs.send(&to, Message::Opaque { code, item }).unwrap();
        let chunk = timeout(Duration::from_secs(10), async {
            loop {
                tokio::select! {
                    ev = node_events.recv() => node.on_event(ev.unwrap()).await,
                    ev = events.recv() => if let Event::Message { msg: Message::Opaque { code: SIDECAR_CODE, item }, .. } = ev.unwrap() {
                        break SidecarChunk::decode(&item.0).unwrap();
                    },
                }
            }
        })
        .await
        .expect("the relay served the sidecar");
        assert_eq!(chunk.block_hash, hdr.hash());
    }

    #[tokio::test]
    async fn a_relay_serves_a_sidecar_pushed_before_its_block() {
        relay_serves_the_sidecar_of_a_block_it_imported(true).await;
    }

    #[tokio::test]
    async fn a_relay_serves_a_sidecar_pushed_after_its_block() {
        relay_serves_the_sidecar_of_a_block_it_imported(false).await;
    }

    /// 5150, 27 Dec, block 92,891: a node holds a verified sidecar of a block it has not
    /// imported (still waiting at the tip) and must answer 0xec for it, also when the chain loop
    /// handles the request a tick after it came in (`late`).
    async fn a_held_sidecar_of_a_waiting_block_is_served(late: bool) {
        use xone_net::pq_sidecar_avail::SidecarRequest;

        let (f, mut node, hdr, frame) = world();
        node.pq.as_mut().unwrap().set_v06_block(1);
        let (theirs, mut events) = v06_session_peers(&f, 4);
        let (ours, mut node_events) = v06_session_peers(&f, 5);
        node.peers = ours;
        give(&mut node, A, new_block(&hdr)).await;
        assert_eq!(node.core.head().0, 0, "block 1 waits for its sidecar");
        let hash = hdr.hash();
        let store = node.pq.as_mut().unwrap().gossip_mut().sidecars_mut();
        store.insert(SidecarChunk::decode(&frame).unwrap()).unwrap();
        assert!(!node.peers.pq_sidecar_cached(0, hash));

        let (a, b) = tokio::io::duplex(1 << 20);
        let (to, from) = (node.peers.id(), theirs.id());
        let (x, y) = tokio::join!(theirs.attach(a, None), node.peers.attach(b, Some(from)));
        assert_eq!((x.unwrap(), y.unwrap()), (to, from));
        let item = Raw(SidecarRequest::new(0, hash).encode().into());
        let code = xone_net::eth::codes::GET_SIDECAR;
        theirs.send(&to, Message::Opaque { code, item }).unwrap();
        let chunk = timeout(Duration::from_secs(10), async {
            loop {
                tokio::select! {
                    ev = node_events.recv() => {
                        let ev = ev.unwrap();
                        if late && matches!(ev, Event::RetainedSidecarRequest { .. }) {
                            node.peers.pq_sidecar_tick();
                        }
                        node.on_event(ev).await;
                    }
                    ev = events.recv() => if let Event::Message { msg: Message::Opaque { code: SIDECAR_CODE, item }, .. } = ev.unwrap() {
                        break SidecarChunk::decode(&item.0).unwrap();
                    },
                }
            }
        })
        .await
        .expect("the held sidecar of the waiting block was served");
        assert_eq!(chunk.block_hash, hash);
    }

    #[tokio::test]
    async fn a_held_sidecar_of_a_waiting_tip_block_is_served() {
        a_held_sidecar_of_a_waiting_block_is_served(false).await;
    }

    #[tokio::test]
    async fn a_held_sidecar_is_served_when_the_request_is_handled_a_tick_late() {
        a_held_sidecar_of_a_waiting_block_is_served(true).await;
    }

    #[tokio::test]
    async fn retained_sidecar_requests_require_an_imported_block() {
        use xone_net::{eth::BlockAnnounce, pq_sidecar_avail::SidecarRequest};

        let (f, mut producer, hdr, frame) = world();
        let (requester, mut events) = v06_session_peers(&f, 4);
        let (peers, mut producer_events) = v06_session_peers(&f, 5);
        producer.peers = peers;

        let hash = hdr.hash();
        let chunk = SidecarChunk::decode(&frame).unwrap();
        let store = producer.pq.as_mut().unwrap().gossip_mut().sidecars_mut();
        store.insert(chunk).unwrap();
        assert!(store.is_complete(0, hash));
        assert!(!producer.peers.pq_sidecar_cached(0, hash));
        assert_eq!(producer.core.head().0, 0);

        let (a, b) = tokio::io::duplex(1 << 20);
        let (from, to) = (producer.peers.id(), requester.id());
        let (x, y) = tokio::join!(
            requester.attach(a, None),
            producer.peers.attach(b, Some(to))
        );
        assert_eq!((x.unwrap(), y.unwrap()), (from, to));
        requester
            .send(
                &from,
                Message::Opaque {
                    code: xone_net::eth::codes::GET_SIDECAR,
                    item: Raw(SidecarRequest::new(0, hash).encode().into()),
                },
            )
            .unwrap();
        timeout(Duration::from_secs(10), async {
            loop {
                let ev = producer_events.recv().await.unwrap();
                let requested = matches!(ev, Event::RetainedSidecarRequest { .. });
                producer.on_event(ev).await;
                if requested {
                    break;
                }
            }
        })
        .await
        .expect("the request reached the retained lookup");

        // A message on the same outbound queue marks the end of the request's response.
        let marker = Message::NewBlockHashes(vec![BlockAnnounce {
            hash: f.core.genesis,
            number: 0,
        }]);
        producer.peers.send(&to, marker.clone()).unwrap();
        timeout(Duration::from_secs(10), async {
            loop {
                if let Event::Message { msg, .. } = events.recv().await.unwrap() {
                    assert_ne!(msg.code(), SIDECAR_CODE);
                    if msg == marker {
                        break;
                    }
                }
            }
        })
        .await
        .expect("the requester received the next message");
    }

    /// Two nodes over a real session. The producer sends the block alone, so the follower has to ask
    /// for the sidecar (0xec) and import the block from the answer.
    #[tokio::test]
    async fn a_follower_fetches_the_sidecar_of_a_block_over_a_session() {
        let (f, mut node, hdr, frame) = world();
        let (ours, mut events) = v06_session_peers(&f, 4);
        node.peers = ours;
        let producer_core = fx();
        let mut producer = v06_test_follower(producer_core.core.clone());
        let (theirs, _producer_events) = v06_session_peers(&f, 5);
        producer.peers = theirs;
        // what the producer does with the sidecar of a block it sealed
        let raw = SidecarChunk::decode(&frame).unwrap().payload;
        let payload = ConsensusSidecarPayload::decode(&raw).unwrap();
        producer.core.v06.push_local_sidecar(0, payload);
        producer.pq_advance_head();

        let (a, b) = tokio::io::duplex(1 << 20);
        let (from, to) = (producer.peers.id(), node.peers.id());
        let (x, y) = tokio::join!(
            node.peers.attach(a, None),
            producer.peers.attach(b, Some(to))
        );
        assert_eq!((x.unwrap(), y.unwrap()), (from, to));
        producer.peers.send(&to, new_block(&hdr)).unwrap();
        let done = tokio::time::timeout(Duration::from_secs(20), async {
            while node.core.head().0 == 0 {
                let ev = events.recv().await.unwrap();
                node.on_event(ev).await;
            }
        });
        assert!(done.await.is_ok(), "block 1 was not imported");
        assert!(!node.is_aside(&from));
    }

    /// A vote for block 1 by masternode `i`, signed hybrid; `broken` flips a byte of its
    /// post-quantum half, so the ECDSA half still recovers the masternode.
    fn hybrid_vote(f: &Fx, hdr: &Header, i: usize, broken: bool) -> BftMessage {
        let info = xone_primitives::BlockInfo {
            hash: hdr.hash(),
            round: 2,
            number: 1,
        };
        let payload = xone_consensus::v2::cert::vote_payload(&info, 0);
        let (k, p) = [(&f.k0, &f.p0), (&f.k1, &f.p1)][i];
        let (ec, pq) = v06_hybrid_sig(
            &f.core.spec,
            k,
            p,
            xone_primitives::Domain::VoteV2,
            &payload,
        );
        let mut sig = [ec.as_ref(), pq.as_ref()].concat();
        if broken {
            let last = sig.len() - 1;
            sig[last] ^= 1;
        }
        BftMessage::Vote(xone_primitives::Vote {
            proposed_block_info: info,
            signature: sig.into(),
            gap_number: 0,
        })
    }

    /// Hand `node` its session events until one for which `last` holds has been handled.
    async fn pump_until(
        node: &mut Follower,
        events: &mut mpsc::Receiver<Event>,
        last: impl Fn(&Event) -> bool,
    ) {
        let done = tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                let ev = events.recv().await.unwrap();
                let stop = last(&ev);
                node.on_event(ev).await;
                if stop {
                    break;
                }
            }
        });
        assert!(done.await.is_ok(), "the awaited event did not come");
    }

    fn is_code(code: u64) -> impl Fn(&Event) -> bool {
        move |e| matches!(e, Event::Message { msg: Message::Opaque { code: c, .. }, .. } if *c == code)
    }

    fn announce(body: &[u8]) -> Message {
        let a = xone_net::pq_vote_wire::announcement_of(xone_net::eth::codes::VOTE, body).unwrap();
        Message::Opaque {
            code: xone_net::eth::codes::VOTE_ANNOUNCE,
            item: Raw(a.encode().into()),
        }
    }

    fn intake(node: &Follower) -> Vec<(PeerId, BftMessage)> {
        let mut q = node.bft.as_ref().unwrap().shared.queue.lock().unwrap();
        std::iter::from_fn(|| q.pop()).collect()
    }

    /// Two nodes over one eth/111 session. Before the `pqV06SidecarBlock` row (the PQ fork is
    /// already active) a vote goes whole and an announcement is not fetched. From the row an
    /// announced vote is fetched once, reaches the driver's intake, and the driver verifies its
    /// hybrid signature before it counts or is relayed; a second announcement is not fetched, and
    /// a vote with a broken post-quantum half is fetched but refused.
    #[tokio::test]
    async fn an_announced_vote_is_fetched_verified_and_counted_from_the_v06_row() {
        use xone_net::eth::codes::{VOTE, VOTE_ANNOUNCE, VOTE_BODY};
        let (f, mut node, hdr, frame) = world();
        let mut pq = crate::services::pq_gossip::NodePqGossip::new(0, f.core.spec.xdpos.epoch)
            .with_sig_cache(f.core.v06.sig_cache().clone());
        pq.on_connected(A, 111);
        node.pq = Some(pq);
        node.bft = Some(BftIntake::unpumped(BFT_QUEUE, BFT_PER_PEER_QUEUED));
        let peers = |key: u8| {
            let mut c = xone_net::peers::Config::new("t", f.core.spec.chain_id, f.core.genesis);
            c.versions = xone_net::eth::with_pq_wire(c.versions);
            c.pq_v06_sidecar_from = Some(1);
            Peers::new(
                c,
                secp256k1::SecretKey::from_secret_bytes([key; 32]).unwrap(),
            )
        };
        let (ours, mut events) = peers(4);
        node.peers = ours;
        let (sender, _sender_events) = peers(5);
        let (a, b) = tokio::io::duplex(1 << 20);
        let (from, to) = (sender.id(), node.peers.id());
        let (x, y) = tokio::join!(node.peers.attach(a, None), sender.attach(b, Some(to)));
        assert_eq!((x.unwrap(), y.unwrap()), (from, to));
        assert_eq!(node.peers.eth_version(&from), Some(111));
        pump_until(&mut node, &mut events, |e| {
            matches!(e, Event::Connected { .. })
        })
        .await;

        // before the row: flooding, and an announcement is ignored
        node.pq_advance_head();
        assert!(node.pq.as_ref().unwrap().is_active());
        assert!(!node.peers.pq_announce_fetch());
        // classical size: this process keeps the classical caps on full 0xe0 bodies
        let old = BftMessage::Vote(xone_primitives::Vote {
            proposed_block_info: xone_primitives::BlockInfo {
                hash: hdr.hash(),
                round: 2,
                number: 1,
            },
            signature: vec![1; 65].into(),
            gap_number: 0,
        });
        assert_eq!(sender.broadcast_bft(&old), 1);
        pump_until(&mut node, &mut events, |e| {
            matches!(
                e,
                Event::Message {
                    msg: Message::Bft(_),
                    ..
                }
            )
        })
        .await;
        assert_eq!(intake(&node), vec![(from, old)]);
        let vote = hybrid_vote(&f, &hdr, 0, false);
        let body = vote.encode_body();
        sender.set_pq_announce_fetch(true);
        assert!(sender.remember_bft_body(VOTE, &body));
        sender.send(&to, announce(&body)).unwrap();
        pump_until(&mut node, &mut events, is_code(VOTE_ANNOUNCE)).await;
        let votes = |n: &Follower| n.pq.as_ref().unwrap().gossip().votes().inflight_len();
        assert_eq!(votes(&node), 0, "not fetched before the row");
        assert!(intake(&node).is_empty());

        // the row: block 1 with its sidecar
        give(&mut node, A, new_block(&hdr)).await;
        give(&mut node, A, sidecar(&frame)).await;
        assert_eq!(node.core.head().0, 1);
        node.pq_advance_head();
        assert!(node.peers.pq_announce_fetch());

        // announced, fetched once, handed to the driver as a full vote from the sender
        sender.send(&to, announce(&body)).unwrap();
        pump_until(&mut node, &mut events, is_code(VOTE_BODY)).await;
        assert_eq!(votes(&node), 0);
        assert_eq!(intake(&node), vec![(from, vote.clone())]);
        // the driver's machine, seeded on a chain at the V2 switch block with the same masternodes
        // and gap 0 keys, verifies the fetched vote hybrid and pools it
        let judge = fx();
        let mut relay =
            super::super::producer::Relay::new(&judge.core.spec, node.peers.clone()).unwrap();
        assert!(
            relay.handle(&judge.core, from, &vote),
            "hybrid vote verified"
        );

        // a second announcement of a known body is not fetched
        sender.send(&to, announce(&body)).unwrap();
        pump_until(&mut node, &mut events, is_code(VOTE_ANNOUNCE)).await;
        assert_eq!(votes(&node), 0);
        assert!(intake(&node).is_empty());

        // a broken post-quantum half: fetched (the digest matches), refused by the verifier
        let bad = hybrid_vote(&f, &hdr, 1, true);
        let bad_body = bad.encode_body();
        assert!(sender.remember_bft_body(VOTE, &bad_body));
        sender.send(&to, announce(&bad_body)).unwrap();
        pump_until(&mut node, &mut events, is_code(VOTE_BODY)).await;
        assert_eq!(intake(&node), vec![(from, bad.clone())]);
        assert!(
            !relay.handle(&f.core, from, &bad),
            "broken hybrid vote refused"
        );
    }
}

/// WP v0.6 QC and seal signatures on the branch and sibling import paths.
#[cfg(all(test, feature = "pq-devnet"))]
mod v06_branch_sibling_sig_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::pooled_answer_tests::v06_test_follower;
    use super::v06_peer_sidecar_tests::*;
    use super::*;
    use alloy_primitives::U256;
    use xone_net::pq_sidecar::{ConsensusSidecarPayload, SidecarChunk};

    const P: PeerId = PeerId::repeat_byte(0x79);

    thread_local!(static CLOCK: std::cell::Cell<u64> = const { std::cell::Cell::new(0) });

    /// A valid hybrid v0.6 block on `parent`, with `round`, and its sidecar.
    pub(super) fn child(f: &Fx, parent: &Header, round: u64) -> (Header, ConsensusSidecarPayload) {
        use super::pooled_answer_tests::v06_hybrid_sig;
        use xone_primitives::Domain;
        let spec = f.core.spec.clone();
        let number = parent.number + 1;
        let parent_round = if parent.number == 0 {
            0
        } else {
            parent.extra_fields_v3().unwrap().round
        };
        let validators = if parent.number == 0 {
            Bytes::from([f.a0.as_slice(), f.a1.as_slice()].concat())
        } else {
            Bytes::new()
        };
        let (coinbase, seal_key, seal_pq_key) = if round.is_multiple_of(2) {
            (f.a0, &f.k0, &f.p0)
        } else {
            (f.a1, &f.k1, &f.p1)
        };
        let block_info = xone_primitives::BlockInfo {
            hash: parent.hash(),
            round: parent_round,
            number: parent.number,
        };
        let vote_payload = xone_consensus::v2::cert::vote_payload(&block_info, 0);
        let bitmap = xone_primitives::encode_signer_bitmap(&[0, 1]).unwrap();
        let concat = |a: &Bytes, b: &Bytes| Bytes::from([a.as_ref(), b.as_ref()].concat());
        let qc: Vec<Bytes> = [(&f.k0, &f.p0), (&f.k1, &f.p1)]
            .iter()
            .map(|(k, p)| {
                let (ec, pq) = v06_hybrid_sig(&spec, k, p, Domain::VoteV2, &vote_payload);
                concat(&ec, &pq)
            })
            .collect();
        let make_header = |sigs_root: B256, validator: B256| Header {
            parent_hash: parent.hash(),
            coinbase,
            number,
            gas_limit: parent.gas_limit,
            uncle_hash: keccak256([0xc0]),
            tx_root: alloy_primitives::TxHash::from(alloy_primitives::hex!(
                "56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"
            )),
            receipt_root: alloy_primitives::TxHash::from(alloy_primitives::hex!(
                "56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"
            )),
            state_root: parent.state_root,
            validators: validators.clone(),
            difficulty: U256::from(1),
            timestamp: parent.timestamp + 2,
            base_fee: xone_builder::producer::gaslimit::base_fee(&f.core.spec, number)
                .map(U256::from),
            extra_data: xone_primitives::ExtraFieldsV3 {
                round,
                quorum_cert: xone_primitives::QuorumCertV3 {
                    proposed_block_info: block_info.clone(),
                    gap_number: 0,
                    signer_bitmap: bitmap,
                    sigs_root,
                },
            }
            .encode_extra(),
            validator: Bytes::copy_from_slice(validator.as_slice()),
            epoch_proof_hash: Some(B256::ZERO),
            ..Header::default()
        };
        let seal_msg = {
            let mut v2 = make_header(B256::ZERO, B256::ZERO);
            v2.extra_data = Bytes::from(
                xone_primitives::ExtraFieldsV2 {
                    round,
                    quorum_cert: xone_primitives::QuorumCert {
                        proposed_block_info: block_info.clone(),
                        signatures: qc.clone(),
                        gap_number: 0,
                    },
                }
                .encode_extra(),
            );
            spec.v2_sig_hash(&v2)
        };
        let (seal_ec, seal_pq) = v06_hybrid_sig(
            &spec,
            seal_key,
            seal_pq_key,
            Domain::SealV2,
            seal_msg.as_slice(),
        );
        let seal = concat(&seal_ec, &seal_pq);
        let root = xone_primitives::compute_sigs_root(&qc, &seal);
        let hdr = make_header(root, xone_primitives::compute_validator_seal_hash(&seal));
        let sc = ConsensusSidecarPayload {
            block_hash: hdr.hash(),
            qc_sigs: qc,
            seal_sig: seal,
            ecdsa: None,
        };
        (hdr, sc)
    }

    /// The same block with one QC signature byte flipped; the header commits to the changed
    /// sidecar, so only the signature check can refuse it.
    fn forged(hdr: &Header, sc: &ConsensusSidecarPayload) -> (Header, ConsensusSidecarPayload) {
        let mut bad = sc.clone();
        let mut sig = bad.qc_sigs[1].to_vec();
        let n = sig.len();
        sig[n - 1] ^= 1;
        bad.qc_sigs[1] = Bytes::from(sig);
        let mut h = hdr.clone();
        let mut extra = h.extra_fields_v3().unwrap();
        extra.quorum_cert.sigs_root =
            xone_primitives::compute_sigs_root(&bad.qc_sigs, &bad.seal_sig);
        h.extra_data = extra.encode_extra();
        bad.block_hash = h.hash();
        (h, bad)
    }

    pub(super) fn store(node: &mut Follower, h: &Header, sc: &ConsensusSidecarPayload) {
        let chunk = SidecarChunk {
            epoch: 0,
            block_hash: h.hash(),
            scheme_id: 1,
            chunk_index: 0,
            chunk_count: 1,
            payload: sc.encode().unwrap(),
        };
        node.pq.as_mut().unwrap().originate_sidecar(&chunk).unwrap();
    }

    fn body() -> Body {
        Body {
            transactions: Vec::new(),
            uncles: Vec::new(),
            withdrawals: None,
            epoch_proof: None,
        }
    }

    fn wire_body() -> BlockBody {
        BlockBody {
            transactions: Vec::new(),
            uncles: Vec::new(),
            withdrawals: None,
            epoch_proof: None,
        }
    }

    fn push(h: &Header) -> Box<xone_net::eth::NewBlock> {
        Box::new(xone_net::eth::NewBlock {
            block: xone_net::eth::Block {
                header: h.clone(),
                transactions: Vec::new(),
                uncles: Vec::new(),
                withdrawals: None,
                epoch_proof: None,
            },
            td: U256::from(3),
        })
    }

    fn stored(core: &Core, h: &Header) -> bool {
        use xone_sync::chain::ChainRead;
        core.chain.reader().header(h.hash()).is_some()
    }

    /// Control: a forged block that extends the head is refused.
    #[tokio::test]
    async fn a_forged_block_extending_the_head_is_refused() {
        let f = fx_6689();
        let genesis = f.core.hist.read().tip().header.clone();
        let (h, sc) = child(&f, &genesis, 2);
        let (h, sc) = forged(&h, &sc);
        let mut node = v06_test_follower(f.core.clone());
        store(&mut node, &h, &sc);
        let err = node.import(vec![(h, body())]).await.unwrap_err();
        assert!(err.0.contains("sidecar verification failed"), "{}", err.0);
        assert_eq!(f.core.head().0, 0);
    }

    /// A forged sibling pushed as `NewBlock` is not executed or stored.
    #[tokio::test]
    async fn a_forged_sibling_new_block_is_refused() {
        let f = fx_6689();
        let genesis = f.core.hist.read().tip().header.clone();
        let (head, head_sc) = child(&f, &genesis, 2);
        f.core.import(head.clone(), body(), now()).unwrap();
        let (sib, sib_sc) = child(&f, &genesis, 3);
        assert!(f.core.hist.read().is_head_sibling(&sib));
        let mut node = v06_test_follower(f.core.clone());
        store(&mut node, &head, &head_sc);
        for bad in [false, true] {
            let (sib, sc) = if bad {
                forged(&sib, &sib_sc)
            } else {
                (sib.clone(), sib_sc.clone())
            };
            store(&mut node, &sib, &sc);
            node.on_new_block(P, push(&sib)).await;
            assert_eq!(
                stored(&f.core, &sib),
                !bad,
                "sibling stored={} with forged={bad}",
                stored(&f.core, &sib)
            );
        }
        assert_eq!(f.core.head().1, head.hash());
    }

    /// A forged sibling whose body is fetched after a vote is not executed or stored.
    #[tokio::test]
    async fn a_forged_sibling_body_answer_is_refused() {
        let f = fx_6689();
        let genesis = f.core.hist.read().tip().header.clone();
        let (head, _) = child(&f, &genesis, 2);
        f.core.import(head.clone(), body(), now()).unwrap();
        let (sib, sib_sc) = child(&f, &genesis, 3);
        let (sib, sc) = forged(&sib, &sib_sc);
        let mut node = v06_test_follower(f.core.clone());
        store(&mut node, &sib, &sc);
        node.inflights.insert(
            P,
            Inflight {
                peer: P,
                id: 0,
                stage: Stage::Sibling(Box::new(sib.clone())),
                deadline: Instant::now() + REQUEST_TIMEOUT,
                sent: Instant::now(),
            },
        );
        node.on_bodies(P, vec![wire_body()]).await;
        assert!(
            !stored(&f.core, &sib),
            "a sibling with no valid signature was stored"
        );
    }

    /// A branch whose blocks have no valid signature is not adopted.
    #[tokio::test]
    async fn a_forged_branch_is_not_adopted() {
        let f = fx_6689();
        let genesis = f.core.hist.read().tip().header.clone();
        let (head, _) = child(&f, &genesis, 2);
        f.core.import(head.clone(), body(), now()).unwrap();
        let (b1, s1) = child(&f, &genesis, 3);
        let (b1, s1) = forged(&b1, &s1);
        let (b2, s2) = child(&f, &b1, 4);
        let (b2, s2) = forged(&b2, &s2);
        let mut node = v06_test_follower(f.core.clone());
        store(&mut node, &b1, &s1);
        store(&mut node, &b2, &s2);
        node.on_branch_bodies(
            P,
            vec![b1.clone(), b2.clone()],
            Vec::new(),
            vec![wire_body(), wire_body()],
        )
        .await;
        assert_eq!(
            f.core.head().1,
            head.hash(),
            "the node reorged to a branch with no valid signature"
        );
        assert!(!stored(&f.core, &b2));
    }

    #[tokio::test]
    async fn an_early_signed_branch_waits_and_a_forged_one_is_refused() {
        for bad in [false, true] {
            let f = fx_6689();
            let genesis = f.core.hist.read().tip().header.clone();
            let (head, _) = child(&f, &genesis, 2);
            f.core.import(head.clone(), body(), now()).unwrap();
            let (b1, s1) = child(&f, &genesis, 3);
            let (b1, s1) = if bad { forged(&b1, &s1) } else { (b1, s1) };
            let (b2, s2) = child(&f, &b1, 4);
            let mut node = v06_test_follower(f.core.clone());
            node.clock = || CLOCK.get();
            store(&mut node, &b1, &s1);
            store(&mut node, &b2, &s2);
            CLOCK.set(b2.timestamp - 1);
            let bodies = vec![wire_body(), wire_body()];
            node.on_branch_bodies(P, vec![b1, b2.clone()], Vec::new(), bodies)
                .await;
            assert_eq!(node.is_aside(&P), bad);
            assert_eq!(f.core.head().1, head.hash());
            CLOCK.set(b2.timestamp);
            node.import_parked().await;
            assert_eq!(node.is_aside(&P), bad);
            let want = if bad { head.hash() } else { b2.hash() };
            assert_eq!(f.core.head().1, want);
        }
    }

    #[tokio::test]
    async fn a_parked_block_that_is_a_sibling_once_due_is_checked() {
        let f = fx_6689();
        let genesis = f.core.hist.read().tip().header.clone();
        let (sib, sc) = child(&f, &genesis, 3);
        for bad in [true, false] {
            let (sib, sc) = if bad {
                forged(&sib, &sc)
            } else {
                (sib.clone(), sc.clone())
            };
            let mut node = v06_test_follower(f.core.clone());
            store(&mut node, &sib, &sc);
            node.clock = || CLOCK.get();
            CLOCK.set(sib.timestamp - 1);
            node.park_early(vec![(sib.clone(), body(), P)], false);
            assert_eq!(node.future.held.len(), 1);
            CLOCK.set(sib.timestamp);
            if bad {
                let (head, _) = child(&f, &genesis, 2);
                f.core.import(head, body(), now()).unwrap();
            }
            node.import_parked().await;
            assert_eq!(stored(&f.core, &sib), !bad);
            assert_eq!(node.is_aside(&P), bad);
        }
    }

    /// A valid branch is still adopted, and a valid sibling is still stored.
    #[tokio::test]
    async fn a_valid_branch_is_adopted_and_a_valid_sibling_stored() {
        let f = fx_6689();
        let genesis = f.core.hist.read().tip().header.clone();
        let (head, _) = child(&f, &genesis, 2);
        f.core.import(head.clone(), body(), now()).unwrap();
        let (sib, sib_sc) = child(&f, &genesis, 3);
        let mut node = v06_test_follower(f.core.clone());
        store(&mut node, &sib, &sib_sc);
        node.on_new_block(P, push(&sib)).await;
        assert!(stored(&f.core, &sib), "a valid sibling was not stored");

        let f = fx_6689();
        let genesis = f.core.hist.read().tip().header.clone();
        let (head, _) = child(&f, &genesis, 2);
        f.core.import(head.clone(), body(), now()).unwrap();
        let (b1, s1) = child(&f, &genesis, 3);
        let (b2, s2) = child(&f, &b1, 4);
        let mut node = v06_test_follower(f.core.clone());
        store(&mut node, &b1, &s1);
        store(&mut node, &b2, &s2);
        node.on_branch_bodies(
            P,
            vec![b1, b2.clone()],
            Vec::new(),
            vec![wire_body(), wire_body()],
        )
        .await;
        assert_eq!(f.core.head().1, b2.hash(), "a valid branch was not adopted");
    }

    /// A valid WP v0.6 sibling NewBlock that arrives before its 0xe5 sidecar is parked in
    /// `sidecar_wait` (without setting the sender aside) and imported once the sidecar arrives.
    #[tokio::test]
    async fn sibling_new_block_waits_for_sidecar_and_imports_on_arrival() {
        let f = fx_6689();
        let genesis = f.core.hist.read().tip().header.clone();
        let (head, _) = child(&f, &genesis, 2);
        f.core.import(head.clone(), body(), now()).unwrap();
        let (sib, sib_sc) = child(&f, &genesis, 3);
        assert!(f.core.hist.read().is_head_sibling(&sib));

        let mut node = v06_test_follower(f.core.clone());
        node.pq
            .as_mut()
            .unwrap()
            .on_connected(P, xone_net::eth::codes::PQ_AF_WIRE_VERSION);

        let nb = push(&sib);
        node.pq_await_sidecar(&P, &nb);
        node.on_new_block(P, nb).await;
        assert!(
            !node.is_aside(&P),
            "peer must not be set aside while sibling waits for its sidecar"
        );
        assert!(
            node.sidecar_wait.block(sib.hash()).is_some(),
            "sibling NewBlock must be parked in sidecar_wait"
        );
        assert!(!stored(&f.core, &sib));

        let frame = Bytes::from(
            SidecarChunk {
                epoch: 0,
                block_hash: sib.hash(),
                scheme_id: 1,
                chunk_index: 0,
                chunk_count: 1,
                payload: sib_sc.encode().unwrap(),
            }
            .encode()
            .unwrap(),
        );
        assert!(
            node.pq_on_awaited_sidecar(P, xone_net::pq_sidecar::SIDECAR_CODE, &frame)
                .await
        );
        assert!(
            stored(&f.core, &sib),
            "sibling must be imported once its 0xe5 sidecar arrives"
        );
        assert!(
            node.pq
                .as_ref()
                .unwrap()
                .gossip()
                .sidecars()
                .get(0, sib.hash())
                .is_some(),
            "sibling sidecar must be stored in SidecarStore"
        );
        assert!(node.sidecar_wait.block(sib.hash()).is_none());
    }

    /// A valid WP v0.6 sibling fetched via Stage::Sibling before its sidecar arrives is parked
    /// in `sidecar_wait` and imported once the sidecar arrives.
    #[tokio::test]
    async fn sibling_body_answer_waits_for_sidecar_and_imports_on_arrival() {
        let f = fx_6689();
        let genesis = f.core.hist.read().tip().header.clone();
        let (head, _) = child(&f, &genesis, 2);
        f.core.import(head.clone(), body(), now()).unwrap();
        let (sib, sib_sc) = child(&f, &genesis, 3);
        assert!(f.core.hist.read().is_head_sibling(&sib));

        let mut node = v06_test_follower(f.core.clone());
        node.pq
            .as_mut()
            .unwrap()
            .on_connected(P, xone_net::eth::codes::PQ_AF_WIRE_VERSION);
        node.inflights.insert(
            P,
            Inflight {
                peer: P,
                id: 0,
                stage: Stage::Sibling(Box::new(sib.clone())),
                deadline: Instant::now() + REQUEST_TIMEOUT,
                sent: Instant::now(),
            },
        );
        node.on_bodies(P, vec![wire_body()]).await;
        assert!(
            !node.is_aside(&P),
            "peer must not be set aside while Stage::Sibling waits for its sidecar"
        );
        assert!(
            node.sidecar_wait.block(sib.hash()).is_some(),
            "Stage::Sibling block must be parked in sidecar_wait"
        );
        assert!(!stored(&f.core, &sib));

        let frame = Bytes::from(
            SidecarChunk {
                epoch: 0,
                block_hash: sib.hash(),
                scheme_id: 1,
                chunk_index: 0,
                chunk_count: 1,
                payload: sib_sc.encode().unwrap(),
            }
            .encode()
            .unwrap(),
        );
        assert!(
            node.pq_on_awaited_sidecar(P, xone_net::pq_sidecar::SIDECAR_CODE, &frame)
                .await
        );
        assert!(
            stored(&f.core, &sib),
            "Stage::Sibling block must be imported once its 0xe5 sidecar arrives"
        );
    }

    #[tokio::test]
    async fn the_blocks_a_rewind_removed_come_back_with_their_kept_sidecars() {
        for forge in [false, true] {
            let f = fx_6689();
            let sidecars = f._tmp.path().join("pq-sidecars");
            let node_on = |core: &Arc<Core>| {
                let mut node = v06_test_follower(core.clone());
                node.pq.as_mut().unwrap().set_archive_dir(&sidecars);
                node
            };
            let mut chain = vec![(f.core.hist.read().tip().header.clone(), None)];
            for round in 2..8 {
                let (h, sc) = child(&f, &chain.last().unwrap().0, round);
                chain.push((h, Some(sc)));
            }
            let mut node = node_on(&f.core);
            for (h, sc) in &chain[1..] {
                store(&mut node, h, sc.as_ref().unwrap());
                node.import(vec![(h.clone(), body())]).await.unwrap();
            }
            assert_eq!(f.core.chain.committed().unwrap().number, 3);
            drop(node);

            let Fx {
                core,
                k0,
                k1,
                p0,
                p1,
                a0,
                a1,
                more,
                _tmp,
            } = f;
            let (spec, keys) = (core.spec.clone(), core.hist.read().pq.by_gap[&0].clone());
            let (genesis, _) = crate::dev::chain_with_v2(
                &[a0, a1],
                2,
                crate::dev::CHAIN_ID,
                crate::dev::Upgrades::Devnet,
            )
            .unwrap();
            let genesis = xone_chainspec::Genesis::from_json(&genesis).unwrap();
            let core = Arc::try_unwrap(core).ok().expect("one owner");
            let r = core.rewind_below_committed(1).unwrap();
            assert_eq!((r.head.0, r.committed), (1, None));
            let core = Core::open(spec, &genesis, &_tmp.path().join("xone"), 0).unwrap();
            core.hist.write().pq.by_gap.insert(0, keys);
            let f = Fx {
                core: Arc::new(core),
                k0,
                k1,
                p0,
                p1,
                a0,
                a1,
                more,
                _tmp,
            };

            let (other, other_sc) = child(&f, &chain[1].0, 9);
            let mut node = node_on(&f.core);
            store(&mut node, &other, &other_sc);
            node.import(vec![(other.clone(), body())]).await.unwrap();
            assert_eq!(f.core.head(), (2, other.hash()));

            let mut back: Vec<Header> = chain[2..].iter().map(|(h, _)| h.clone()).collect();
            if forge {
                let (h, sc) = chain.last().unwrap();
                let (h, sc) = forged(h, sc.as_ref().unwrap());
                store(&mut node, &h, &sc);
                *back.last_mut().unwrap() = h;
            }
            let tip = back.last().unwrap().hash();
            let bodies = back.iter().map(|_| wire_body()).collect();
            node.on_branch_bodies(P, back, Vec::new(), bodies).await;
            let want = if forge { (2, other.hash()) } else { (6, tip) };
            assert_eq!(f.core.head(), want, "forged: {forge}");
        }
    }

    fn fx_6689() -> Fx {
        fx()
    }
}

#[cfg(all(test, feature = "pq-devnet"))]
mod v06_epoch_switch_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::pooled_answer_tests::{v06_ecdsa_address, v06_hybrid_sig, v06_test_follower};
    use super::*;
    use alloy_primitives::U256;
    use xone_consensus::v2::{
        epoch_switch::of_header_spec,
        gap_snapshot::gap_number,
        hybrid::{PqKey, ML_DSA_65},
    };
    use xone_net::pq_sidecar::{ConsensusSidecarPayload, SidecarChunk};
    use xone_primitives::pq_registry::{writes, Role, RoleKey, PQ_ROLE_REGISTRY_ADDRESS};

    mod epoch_proof_delivery;

    const P: PeerId = PeerId::repeat_byte(0x79);
    const N: usize = 3;
    type Signed = (Header, ConsensusSidecarPayload);

    #[derive(Clone, Copy, PartialEq)]
    enum Next {
        Same,
        Rotated,
        Revoked,
    }

    struct Net {
        spec: xone_chainspec::ChainSpec,
        genesis: xone_chainspec::Genesis,
        keys: Vec<(secp256k1::SecretKey, PqKey, PqKey)>,
        next: [Next; N],
        dirs: std::cell::RefCell<Vec<tempfile::TempDir>>,
    }

    #[derive(Default, Clone)]
    struct Tweak {
        lists: Option<(Vec<Address>, Vec<Address>)>,
        qc: Option<Vec<(usize, usize)>>,
        repeat_first_vote: bool,
        vote_epoch: Option<u64>,
        vote_gap: Option<u64>,
        seal_epoch: Option<u64>,
        sealer: Option<usize>,
        proof: Option<xone_net::pq_sidecar::BlockEpochProof>,
    }

    #[derive(Clone)]
    struct Epoch {
        switch: u64,
        list: Vec<Address>,
    }

    impl Net {
        fn new(first: usize, epoch: u64, next: [Next; N]) -> Self {
            let keys: Vec<_> = (1..=3u8)
                .map(|i| {
                    (
                        secp256k1::SecretKey::from_secret_bytes([0x11 * i; 32]).unwrap(),
                        PqKey::from_seed(&[0x50 + i; 32]),
                        PqKey::from_seed(&[0x70 + i; 32]),
                    )
                })
                .collect();
            let who: Vec<Address> = keys.iter().map(|k| v06_ecdsa_address(&k.0)).collect();
            let mut slots = serde_json::Map::new();
            for (i, (_, now, then)) in keys.iter().enumerate() {
                for role in [Role::Seal, Role::Vote, Role::Timeout] {
                    let key = |k: &PqKey, from, to| RoleKey {
                        alg_id: ML_DSA_65,
                        public_key: k.public_key(),
                        valid_from_epoch: from,
                        valid_to_epoch: to,
                    };
                    let end = u64::from(next[i] != Next::Same);
                    let mut w = writes(who[i], role, 0, &key(now, 0, end));
                    if next[i] == Next::Rotated {
                        w.extend(writes(who[i], role, 1, &key(then, 1, 0)));
                    }
                    for (slot, v) in w {
                        slots.insert(slot.to_string(), B256::from(v).to_string().into());
                    }
                }
            }
            let registry = serde_json::json!({
                "balance": "0x0", "nonce": "0x1", "code": "0x00", "storage": slots
            });
            let extra = crate::dev::Fixture {
                accounts: [(PQ_ROLE_REGISTRY_ADDRESS, registry)].into(),
                digest: None,
            };
            let (genesis, table) = crate::dev::chain_supplied(
                &who[..first],
                2,
                crate::dev::CHAIN_ID,
                crate::dev::Upgrades::Devnet,
                Some(0),
                &extra,
                &crate::dev::Supply::default(),
            )
            .unwrap();
            let mut spec = xone_chainspec::load_custom(&table).unwrap();
            spec.set_pq_devnet(true);
            (spec.xdpos.epoch, spec.xdpos.gap) = (epoch, epoch / 2);
            spec.eip1559 = xone_chainspec::ForkBlock::At(1);
            spec.pq_v06_sidecar_block = xone_chainspec::ForkBlock::At(1);
            Self {
                spec,
                genesis: xone_chainspec::Genesis::from_json(&genesis).unwrap(),
                keys,
                next,
                dirs: Default::default(),
            }
        }

        fn with_new_masternode(epoch: u64) -> Self {
            let mut net = Self::new(3, epoch, [Next::Same; N]);
            let mut extra = net.genesis.extra_data.to_vec();
            let late = net.who(2);
            let at = extra
                .windows(20)
                .position(|w| w == late.as_slice())
                .unwrap();
            extra.drain(at..at + 20);
            net.genesis.extra_data = extra.into();
            net
        }

        fn who(&self, i: usize) -> Address {
            v06_ecdsa_address(&self.keys[i].0)
        }

        fn id(&self, who: Address) -> usize {
            (0..N).find(|i| self.who(*i) == who).unwrap()
        }

        fn gap(&self, switch: u64) -> u64 {
            gap_number(switch, self.spec.xdpos.epoch, self.spec.xdpos.gap).unwrap()
        }

        fn pq(&self, i: usize, epoch: u64) -> &PqKey {
            if epoch > 0 && self.next[i] == Next::Rotated {
                &self.keys[i].2
            } else {
                &self.keys[i].1
            }
        }

        fn core(&self, blocks: &[Signed]) -> Arc<Core> {
            let tmp = tempfile::Builder::new()
                .prefix("xone-6722-")
                .tempdir()
                .unwrap();
            let core = Core::open(self.spec.clone(), &self.genesis, &tmp.path().join("x"), 0);
            let core = Arc::new(core.unwrap());
            self.dirs.borrow_mut().push(tmp);
            let keys: std::collections::BTreeMap<Address, Bytes> = (0..N)
                .map(|i| (self.who(i), self.keys[i].1.public_key()))
                .collect();
            let hash = core.hist.read().hash_at(0).unwrap();
            core.hist.write().pq.by_gap.insert(
                0,
                crate::services::hist::PqGap {
                    member: None,
                    hash,
                    seal: keys.clone(),
                    vote: keys.clone(),
                    timeout: keys,
                },
            );
            for (h, _) in blocks {
                core.import(h.clone(), body(), now()).unwrap();
            }
            core
        }

        fn epoch_of(&self, core: &Core) -> Epoch {
            let hist = core.hist.read();
            let w = hist.switch_of(hist.tip_number()).unwrap();
            Epoch {
                switch: w.number,
                list: hist.switch_masternodes(w),
            }
        }

        fn next(&self, core: &Core, round: u64, t: &Tweak) -> Signed {
            let parent = core.hist.read().tip().header.clone();
            self.on(core, &parent, &self.epoch_of(core), round, t)
        }

        fn on(&self, core: &Core, parent: &Header, e: &Epoch, round: u64, t: &Tweak) -> Signed {
            use xone_primitives::Domain;
            let spec = &self.spec;
            let number = parent.number + 1;
            let info = xone_primitives::BlockInfo {
                hash: parent.hash(),
                round: parent.extra_fields_v3().map_or(0, |x| x.round),
                number: parent.number,
            };
            let gap = t.vote_gap.unwrap_or_else(|| self.gap(e.switch));
            let empty_root = B256::from(alloy_primitives::hex!(
                "56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"
            ));
            let proof_hash = t.proof.as_ref().map_or(B256::ZERO, |p| p.proof_hash());
            let make =
                |lists: &(Vec<Address>, Vec<Address>), coinbase, bitmap, root, seal: B256| {
                    let join = |v: &[Address]| {
                        Bytes::from(v.iter().flat_map(|a| a.0 .0).collect::<Vec<_>>())
                    };
                    Header {
                        parent_hash: parent.hash(),
                        coinbase,
                        number,
                        gas_limit: parent.gas_limit,
                        uncle_hash: keccak256([0xc0]),
                        tx_root: empty_root,
                        receipt_root: empty_root,
                        state_root: parent.state_root,
                        validators: join(&lists.0),
                        penalties: join(&lists.1),
                        difficulty: U256::from(1),
                        timestamp: parent.timestamp + 2,
                        base_fee: xone_builder::producer::gaslimit::base_fee(spec, number)
                            .map(U256::from),
                        extra_data: xone_primitives::ExtraFieldsV3 {
                            round,
                            quorum_cert: xone_primitives::QuorumCertV3 {
                                proposed_block_info: info.clone(),
                                gap_number: gap,
                                signer_bitmap: bitmap,
                                sigs_root: root,
                            },
                        }
                        .encode_extra(),
                        validator: Bytes::copy_from_slice(seal.as_slice()),
                        epoch_proof_hash: Some(proof_hash),
                        ..Header::default()
                    }
                };
            let votes = t.qc.clone().unwrap_or_else(|| {
                (e.list.iter().enumerate())
                    .map(|(slot, a)| (slot, self.id(*a)))
                    .collect()
            });
            let slots: Vec<usize> = votes.iter().map(|v| v.0).collect();
            let bitmap = xone_primitives::encode_signer_bitmap(&slots).unwrap();
            let none = (vec![], vec![]);
            let draft = make(&none, Address::ZERO, bitmap, B256::ZERO, B256::ZERO);
            let opens = of_header_spec(spec, &draft).unwrap().0;
            let lists = match (&t.lists, opens) {
                (Some(l), _) => l.clone(),
                (None, false) => none,
                (None, true) => {
                    let hist = core.hist.read();
                    match hist.context(&draft, parent, None).unwrap() {
                        xone_consensus::verify::Context::V2(c) => (c.masternodes, c.penalties),
                        _ => unreachable!(),
                    }
                }
            };
            let own = if opens { &lists.0 } else { &e.list };
            let turn = usize::try_from(round % spec.xdpos.epoch).unwrap() % own.len();
            let sealer = t.sealer.unwrap_or_else(|| self.id(own[turn]));
            let hybrid = |i: usize, epoch: u64, domain: Domain, payload: &[u8]| {
                let (ec, pq) =
                    v06_hybrid_sig(spec, &self.keys[i].0, self.pq(i, epoch), domain, payload);
                Bytes::from([ec.as_ref(), pq.as_ref()].concat())
            };
            let vote = xone_consensus::v2::cert::vote_payload(&info, gap);
            let vote_epoch = t.vote_epoch.unwrap_or(u64::from(self.gap(e.switch) > 0));
            let mut sigs: Vec<Bytes> = votes
                .iter()
                .map(|(_, i)| hybrid(*i, vote_epoch, Domain::VoteV2, &vote))
                .collect();
            if t.repeat_first_vote {
                let first = sigs[0].clone();
                sigs.fill(first);
            }
            let digest = {
                let mut v2 = make(&lists, self.who(sealer), bitmap, B256::ZERO, B256::ZERO);
                v2.extra_data = xone_primitives::ExtraFieldsV2 {
                    round,
                    quorum_cert: xone_primitives::QuorumCert {
                        proposed_block_info: info.clone(),
                        signatures: sigs.clone(),
                        gap_number: gap,
                    },
                }
                .encode_extra()
                .into();
                spec.v2_sig_hash(&v2)
            };
            let own_gap = self.gap(if opens { number } else { e.switch });
            let seal_epoch = t.seal_epoch.unwrap_or(u64::from(own_gap > 0));
            let seal = hybrid(sealer, seal_epoch, Domain::SealV2, digest.as_slice());
            let h = make(
                &lists,
                self.who(sealer),
                bitmap,
                xone_primitives::compute_sigs_root(&sigs, &seal),
                xone_primitives::compute_validator_seal_hash(&seal),
            );
            let sc = ConsensusSidecarPayload {
                block_hash: h.hash(),
                qc_sigs: sigs,
                seal_sig: seal,
                ecdsa: None,
            };
            (h, sc)
        }

        fn chain(&self, rounds: &[u64]) -> Vec<Signed> {
            let core = self.core(&[]);
            let mut out = Vec::new();
            for r in rounds {
                let b = self.next(&core, *r, &Tweak::default());
                core.import(b.0.clone(), body(), now()).unwrap();
                out.push(b);
            }
            out
        }

        fn node(&self, core: &Arc<Core>, held: &[Signed]) -> Follower {
            let mut node = v06_test_follower(core.clone());
            for (h, sc) in held {
                let chunk = SidecarChunk {
                    epoch: h.number / self.spec.xdpos.epoch,
                    block_hash: h.hash(),
                    scheme_id: 1,
                    chunk_index: 0,
                    chunk_count: 1,
                    payload: sc.encode().unwrap(),
                };
                node.pq.as_mut().unwrap().originate_sidecar(&chunk).unwrap();
            }
            node
        }
    }

    fn body() -> Body {
        Body {
            transactions: Vec::new(),
            uncles: Vec::new(),
            withdrawals: None,
            epoch_proof: None,
        }
    }

    fn wire_body() -> BlockBody {
        BlockBody {
            transactions: Vec::new(),
            uncles: Vec::new(),
            withdrawals: None,
            epoch_proof: None,
        }
    }

    fn headers(blocks: &[Signed]) -> Vec<Header> {
        blocks.iter().map(|b| b.0.clone()).collect()
    }

    async fn sync(node: &mut Follower, blocks: &[Signed]) {
        let mut batch = BodyBatch::new(headers(blocks), P);
        let bodies = blocks.iter().map(|_| wire_body()).collect();
        batch.fill(P, 0, blocks.len(), bodies).unwrap();
        node.batch = Some(batch);
        node.import_ready(P).await;
    }

    async fn branch(node: &mut Follower, blocks: &[Signed]) {
        let bodies = blocks.iter().map(|_| wire_body()).collect();
        node.on_branch_bodies(P, headers(blocks), Vec::new(), bodies)
            .await;
    }

    fn list(core: &Core, n: u64) -> Vec<Address> {
        let hist = core.hist.read();
        hist.switch_masternodes(hist.switch_of(n).unwrap())
    }

    fn rest_left(node: &Follower) -> Duration {
        node.banned.get(&P).map_or(Duration::ZERO, |t| {
            t.saturating_duration_since(Instant::now())
        })
    }

    /// The matching xOneGo change, ported to xOneRS: a node with a state window (`--gcmode full`) and an empty
    /// epoch view (a fresh sync or a restart) records the roots of an epoch whose last block's
    /// state is pruned, from `pqKeysRoot[epoch]` at the head, so a `BlockBody.epoch_proof` of that
    /// epoch is checked instead of refused for want of roots (5051 blocks 16,200 and 16,732).
    #[test]
    fn a_pruned_epoch_end_state_still_records_the_epoch_roots() {
        use xone_consensus::v2::pq_registry_a1::{
            mapping_u64_slot, PQ_REGISTRY_A1_ADDRESS, SLOT_PQ_KEYS_ROOT,
        };
        let keys_root = B256::repeat_byte(0x5c);
        let mut net = Net::new(3, 900, [Next::Same; N]);
        net.genesis.alloc.insert(
            PQ_REGISTRY_A1_ADDRESS,
            xone_chainspec::GenesisAccount {
                nonce: 1,
                code: Bytes::from_static(&[0]),
                storage: [(mapping_u64_slot(0, SLOT_PQ_KEYS_ROOT), keys_root)].into(),
                ..Default::default()
            },
        );
        let chain = net.chain(&[1, 2, 3, 4, 5, 6, 7, 8]);
        let tmp = tempfile::tempdir().unwrap();
        let open = || {
            let o = super::super::core::Opts {
                retention: 2,
                ..Default::default()
            };
            Arc::new(
                Core::open_opts(net.spec.clone(), &net.genesis, &tmp.path().join("x"), 1, o)
                    .unwrap(),
            )
        };
        let core = open();
        for (h, _) in &chain {
            core.import(h.clone(), body(), now()).unwrap();
        }
        // epoch 0 of a 2-block epoch: blocks 0 and 1; the window holds the last 2 blocks only
        let last = chain[0].0.hash();
        let record = |core: &Arc<Core>| {
            assert!(core.owned_state(last).is_none(), "state of block 1 pruned");
            assert!(core.owned_state(core.head().1).is_some());
            let mut node = v06_test_follower(core.clone());
            node.pq = Some(crate::services::pq_gossip::NodePqGossip::new(0, 2));
            node.pq_record_completed_epoch(0);
            node.pq
                .as_ref()
                .unwrap()
                .epoch_view()
                .get(0)
                .map(|r| (r.last_block_hash, r.pq_keys_root))
        };
        assert_eq!(record(&core), Some((last, keys_root)));
        // a restart: a new node with an empty epoch view on the same datadir
        drop(core);
        let core = open();
        assert_eq!(core.head().0, 8);
        assert_eq!(record(&core), Some((last, keys_root)));
    }

    fn penalised() -> (Net, Vec<Signed>) {
        let net = Net::new(2, 900, [Next::Same; N]);
        let chain = net.chain(&[2, 3, 5, 900, 901]);
        let core = net.core(&chain);
        assert_eq!(list(&core, 3), vec![net.who(0), net.who(1)]);
        assert_eq!(list(&core, 4), vec![net.who(1)]);
        (net, chain)
    }

    #[tokio::test]
    async fn a_sync_batch_or_branch_across_a_first_masternode_penalty_imports() {
        let (net, chain) = penalised();
        let core = net.core(&chain[..3]);
        let mut node = net.node(&core, &chain[3..]);
        sync(&mut node, &chain[3..]).await;
        assert!(
            !node.is_aside(&P),
            "the supplier of valid blocks was banned"
        );
        assert_eq!(core.head(), (5, chain[4].0.hash()));

        let core = net.core(&chain[..3]);
        let orphan = net.next(&core, 7, &Tweak::default());
        core.import(orphan.0, body(), now()).unwrap();
        let mut node = net.node(&core, &chain[3..]);
        branch(&mut node, &chain[3..]).await;
        assert!(!node.is_aside(&P), "the peer of a valid branch was banned");
        assert_eq!(core.head(), (5, chain[4].0.hash()));
    }

    #[tokio::test]
    async fn a_branch_of_the_old_epoch_replaces_our_own_switch_block() {
        let (net, chain) = penalised();
        let core = net.core(&chain[..3]);
        let mut theirs = Vec::new();
        for round in [7, 8] {
            let b = net.next(&core, round, &Tweak::default());
            core.import(b.0.clone(), body(), now()).unwrap();
            theirs.push(b);
        }
        assert_eq!(list(&core, 5), vec![net.who(0), net.who(1)]);
        let core = net.core(&chain[..4]);
        let mut node = net.node(&core, &theirs);
        branch(&mut node, &theirs).await;
        assert!(!node.is_aside(&P), "the peer of a valid branch was banned");
        assert_eq!(core.head(), (5, theirs[1].0.hash()));
    }

    #[tokio::test]
    async fn the_seal_of_a_switch_block_is_checked_with_the_keys_of_its_own_epoch() {
        for next in [Next::Same, Next::Rotated, Next::Revoked] {
            let net = Net::new(2, 4, [next; N]);
            let core = net.core(&net.chain(&[1, 2, 3]));
            let new_key = net.next(&core, 4, &Tweak::default());
            let old = Tweak {
                seal_epoch: Some(0),
                ..Tweak::default()
            };
            let old_key = net.next(&core, 4, &old);
            for (b, valid) in [
                (old_key, next == Next::Same),
                (new_key, next != Next::Revoked),
            ] {
                let core = net.core(&net.chain(&[1, 2, 3]));
                let mut node = net.node(&core, std::slice::from_ref(&b));
                let r = node.import(vec![(b.0.clone(), body())]).await;
                assert_eq!(r.is_ok(), valid, "{r:?}");
                if let Err((why, fault)) = r {
                    assert!(why.contains("proposer seal signature is invalid"), "{why}");
                    assert_eq!(fault, Fault::Sender);
                }
                assert_eq!(core.head().0, if valid { 4 } else { 3 });
            }
        }
    }

    #[test]
    fn a_cached_seal_does_not_vouch_for_the_key_that_replaced_it() {
        let net = Net::new(2, 4, [Next::Rotated; N]);
        let core = net.core(&net.chain(&[1, 2, 3]));
        let old = Tweak {
            seal_epoch: Some(0),
            ..Tweak::default()
        };
        let (h, sc) = net.next(&core, 4, &old);
        let raw = sc.encode().unwrap();
        let check = || check_v06_sidecar(&core, &h, &[], Some(&raw[..]));
        let real = core.hist.read().pq.by_gap[&2].clone();
        let other = core.hist.read().pq.by_gap[&0].clone();
        core.hist.write().pq.by_gap.insert(2, other);
        assert_eq!(check(), Ok(true));
        core.hist.write().pq.by_gap.insert(2, real);
        assert_eq!(check().unwrap_err().1, Fault::Sender);
    }

    #[tokio::test]
    async fn a_switch_block_sibling_is_checked_with_the_keys_of_its_own_epoch() {
        let net = Net::new(2, 4, [Next::Rotated; N]);
        let chain = net.chain(&[1, 2, 3]);
        let core = net.core(&chain);
        let head = net.next(&core, 4, &Tweak::default());
        let old = Tweak {
            seal_epoch: Some(0),
            ..Tweak::default()
        };
        for (t, valid) in [(old, false), (Tweak::default(), true)] {
            let core = net.core(&chain);
            let sib = net.next(&core, 5, &t);
            core.import(head.0.clone(), body(), now()).unwrap();
            let mut node = net.node(&core, std::slice::from_ref(&sib));
            let nb = xone_net::eth::NewBlock {
                block: xone_net::eth::Block {
                    header: sib.0.clone(),
                    transactions: Vec::new(),
                    uncles: Vec::new(),
                    withdrawals: None,
                    epoch_proof: None,
                },
                td: U256::from(3),
            };
            node.on_new_block(P, Box::new(nb)).await;
            let stored = core.chain.reader().header(sib.0.hash()).is_some();
            assert_eq!((stored, node.is_aside(&P)), (valid, !valid));
            assert_eq!(core.head().1, head.0.hash());
        }
    }

    #[tokio::test]
    async fn a_new_masternode_opens_the_epoch_and_signs_the_next_qc() {
        let net = Net::with_new_masternode(4);
        let before = net.chain(&[1, 2, 3]);
        let core = net.core(&before);
        let new = net.who(2);
        assert!(!list(&core, 3).contains(&new));
        let round = (4..7)
            .find(|r| net.next(&core, *r, &Tweak::default()).0.coinbase == new)
            .unwrap();
        let chain = net.chain(&[1, 2, 3, round, round + 1]);
        assert_eq!(chain[3].0.coinbase, new);
        assert_eq!(chain[4].1.qc_sigs.len(), 3);
        for one_by_one in [true, false] {
            let core = net.core(&before);
            let mut node = net.node(&core, &chain[3..]);
            for part in chain[3..].chunks(if one_by_one { 1 } else { 2 }) {
                sync(&mut node, part).await;
            }
            assert!(!node.is_aside(&P), "one by one: {one_by_one}");
            assert_eq!(core.head(), (5, chain[4].0.hash()));
        }
    }

    #[tokio::test]
    async fn a_sync_batch_or_branch_with_the_gap_block_the_switch_block_and_its_child_imports() {
        let net = Net::new(2, 4, [Next::Rotated; N]);
        let chain = net.chain(&[1, 2, 3, 4, 5]);
        let core = net.core(&chain[..1]);
        let mut node = net.node(&core, &chain[1..]);
        sync(&mut node, &chain[1..]).await;
        assert!(
            !node.is_aside(&P),
            "the supplier of valid blocks was banned"
        );
        assert_eq!(core.head(), (5, chain[4].0.hash()));

        let core = net.core(&chain[..1]);
        let orphan = net.next(&core, 3, &Tweak::default());
        core.import(orphan.0, body(), now()).unwrap();
        let mut node = net.node(&core, &chain[1..]);
        branch(&mut node, &chain[1..]).await;
        assert!(!node.is_aside(&P), "the peer of a valid branch was banned");
        assert_eq!(core.head(), (5, chain[4].0.hash()));
    }

    #[tokio::test]
    async fn a_forged_block_after_the_gap_block_of_its_group_is_refused() {
        let net = Net::new(2, 4, [Next::Rotated; N]);
        let chain = net.chain(&[1, 2, 3, 4]);
        let source = net.core(&chain[..3]);
        let old_seal = Tweak {
            seal_epoch: Some(0),
            ..Tweak::default()
        };
        let switch = net.next(&source, 4, &old_seal);
        source.import(chain[3].0.clone(), body(), now()).unwrap();
        let old_votes = Tweak {
            vote_epoch: Some(0),
            ..Tweak::default()
        };
        let child = net.next(&source, 5, &old_votes);
        let long = |tail: &[Signed]| [&chain[1..3], tail].concat();
        for blocks in [long(&[switch]), long(&[chain[3].clone(), child])] {
            let core = net.core(&chain[..1]);
            let mut node = net.node(&core, &blocks);
            sync(&mut node, &blocks).await;
            assert_eq!(core.head(), (3, chain[2].0.hash()));
            assert!(rest_left(&node) > Duration::from_secs(50));

            let core = net.core(&chain[..1]);
            let orphan = net.next(&core, 3, &Tweak::default());
            core.import(orphan.0.clone(), body(), now()).unwrap();
            let mut node = net.node(&core, &blocks);
            branch(&mut node, &blocks).await;
            assert_eq!(
                core.head(),
                (2, orphan.0.hash()),
                "a part of the branch stayed"
            );
            assert!(rest_left(&node) > Duration::from_secs(50));
        }
    }

    #[tokio::test]
    async fn a_switch_block_with_a_false_list_moves_nothing() {
        let net = Net::new(2, 900, [Next::Same; N]);
        let chain = net.chain(&[2, 3, 5]);
        let core = net.core(&chain);
        let bad = net.who(1);
        let lie = Tweak {
            lists: Some((vec![bad], vec![net.who(0), net.who(2)])),
            ..Tweak::default()
        };
        let s = net.next(&core, 900, &lie);
        let alone = Epoch {
            switch: 4,
            list: vec![bad],
        };
        let child = net.on(&core, &s.0, &alone, 901, &Tweak::default());
        let forged = [s, child];
        let ctx = core
            .hist
            .read()
            .sidecar_ctx(&forged[1].0, &[(forged[0].0.clone(), body())]);
        assert_eq!(ctx.unwrap().unwrap().masternodes, vec![bad]);

        let mut node = net.node(&core, &forged);
        sync(&mut node, &forged).await;
        assert_eq!(core.head(), (3, chain[2].0.hash()));
        assert!(rest_left(&node) > Duration::from_secs(50));

        let orphan = net.next(&core, 7, &Tweak::default());
        core.import(orphan.0.clone(), body(), now()).unwrap();
        let mut node = net.node(&core, &forged);
        branch(&mut node, &forged).await;
        assert_eq!(core.head(), (4, orphan.0.hash()));
        assert!(rest_left(&node) > Duration::from_secs(50));
    }

    #[tokio::test]
    async fn a_qc_not_signed_by_the_list_of_its_epoch_is_refused() {
        let (net, chain) = penalised();
        let core = net.core(&chain[..4]);
        let old_list = Tweak {
            qc: Some(vec![(0, 0), (1, 1)]),
            ..Tweak::default()
        };
        let penalised_only = Tweak {
            qc: Some(vec![(0, 0)]),
            ..Tweak::default()
        };
        let unsigned = Tweak {
            qc: Some(vec![]),
            ..Tweak::default()
        };
        let other_gap = Tweak {
            vote_gap: Some(450),
            ..Tweak::default()
        };
        for t in [old_list, penalised_only, unsigned, other_gap] {
            let child = net.next(&core, 901, &t);
            for held in [3, 4] {
                let blocks = [&chain[held..4], std::slice::from_ref(&child)].concat();
                let core = net.core(&chain[..held]);
                let mut node = net.node(&core, &blocks);
                sync(&mut node, &blocks).await;
                assert!(core.head().0 <= 4, "a QC of the wrong list was accepted");
                assert!(rest_left(&node) > Duration::from_secs(50));
            }
        }
    }

    #[tokio::test]
    async fn one_vote_in_every_slot_is_not_a_qc() {
        let net = Net::new(2, 900, [Next::Same; N]);
        let core = net.core(&net.chain(&[2]));
        let t = Tweak {
            repeat_first_vote: true,
            ..Tweak::default()
        };
        let forged = net.next(&core, 3, &t);
        let mut node = net.node(&core, std::slice::from_ref(&forged));
        let r = node.import(vec![(forged.0, body())]).await;
        let (why, fault) = r.unwrap_err();
        assert!(why.contains("signer slot 1 is invalid"), "{why}");
        assert_eq!((fault, core.head().0), (Fault::Sender, 1));
    }

    #[tokio::test]
    async fn a_supplier_is_only_rested_while_our_registry_keys_are_missing() {
        let net = Net::new(2, 4, [Next::Rotated; N]);
        let chain = net.chain(&[1, 2, 3, 4, 5]);
        let core = net.core(&chain[..3]);
        let keys = core.hist.write().pq.by_gap.remove(&2).unwrap();
        let mut node = net.node(&core, &chain[3..]);
        let mut last = Duration::ZERO;
        for _ in 0..5 {
            node.banned.clear();
            sync(&mut node, &chain[3..]).await;
            assert!(node.batch.is_none());
            let rest = rest_left(&node);
            assert!(rest > last || rest > Duration::from_secs(59), "{rest:?}");
            assert!(last > Duration::ZERO || rest <= NOT_YET, "{rest:?}");
            last = rest;
        }
        assert_eq!(core.head().0, 3, "a block passed without its keys");

        core.hist.write().pq.by_gap.insert(2, keys);
        node.banned.clear();
        sync(&mut node, &chain[3..]).await;
        assert_eq!(core.head(), (5, chain[4].0.hash()));
    }
}

/// The sidecars asked for a branch are used when the asked peer answers.
#[cfg(all(test, feature = "pq-devnet"))]
mod branch_sidecar_answer_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::pooled_answer_tests::{v06_hybrid_sig, v06_test_follower};
    use super::v06_peer_sidecar_tests::{fx, Fx};
    use super::*;
    use alloy_primitives::{Bytes, U256};
    use xone_net::pq_sidecar::{ConsensusSidecarPayload, SidecarChunk};

    const P: PeerId = PeerId::repeat_byte(0x79);

    /// A valid hybrid v0.6 block on `parent`. `qc` is the (bitmap slot, fixture key) of each QC
    /// signer in slot order, `sealer` the fixture key of the leader, `lists` the header's
    /// `validators` and `penalties`, `proof` its `epoch_proof_hash`.
    fn block(
        f: &Fx,
        parent: &Header,
        round: u64,
        qc: &[(usize, usize)],
        sealer: usize,
        lists: (Bytes, Bytes),
        proof: B256,
    ) -> (Header, ConsensusSidecarPayload) {
        use xone_primitives::Domain;
        let spec = f.core.spec.clone();
        let keys = [(&f.k0, &f.p0), (&f.k1, &f.p1)];
        let number = parent.number + 1;
        let parent_round = if parent.number == 0 {
            0
        } else {
            parent.extra_fields_v3().unwrap().round
        };
        let info = xone_primitives::BlockInfo {
            hash: parent.hash(),
            round: parent_round,
            number: parent.number,
        };
        let hybrid = |key: usize, domain: Domain, payload: &[u8]| {
            let (k, p) = keys[key];
            let (ec, pq) = v06_hybrid_sig(&spec, k, p, domain, payload);
            Bytes::from([ec.as_ref(), pq.as_ref()].concat())
        };
        let vote = xone_consensus::v2::cert::vote_payload(&info, 0);
        let sigs: Vec<Bytes> = qc
            .iter()
            .map(|(_, key)| hybrid(*key, Domain::VoteV2, &vote))
            .collect();
        let slots: Vec<usize> = qc.iter().map(|(slot, _)| *slot).collect();
        let bitmap = xone_primitives::encode_signer_bitmap(&slots).unwrap();
        let empty_root = B256::from(alloy_primitives::hex!(
            "56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"
        ));
        let make = |sigs_root: B256, validator: B256| Header {
            parent_hash: parent.hash(),
            coinbase: [f.a0, f.a1][sealer],
            number,
            gas_limit: parent.gas_limit,
            uncle_hash: keccak256([0xc0]),
            tx_root: empty_root,
            receipt_root: empty_root,
            state_root: parent.state_root,
            validators: lists.0.clone(),
            penalties: lists.1.clone(),
            difficulty: U256::from(1),
            timestamp: parent.timestamp + 2,
            base_fee: xone_builder::producer::gaslimit::base_fee(&f.core.spec, number)
                .map(U256::from),
            extra_data: xone_primitives::ExtraFieldsV3 {
                round,
                quorum_cert: xone_primitives::QuorumCertV3 {
                    proposed_block_info: info.clone(),
                    gap_number: 0,
                    signer_bitmap: bitmap,
                    sigs_root,
                },
            }
            .encode_extra(),
            validator: Bytes::copy_from_slice(validator.as_slice()),
            epoch_proof_hash: Some(proof),
            ..Header::default()
        };
        let digest = {
            let mut v2 = make(B256::ZERO, B256::ZERO);
            v2.extra_data = Bytes::from(
                xone_primitives::ExtraFieldsV2 {
                    round,
                    quorum_cert: xone_primitives::QuorumCert {
                        proposed_block_info: info.clone(),
                        signatures: sigs.clone(),
                        gap_number: 0,
                    },
                }
                .encode_extra(),
            );
            spec.v2_sig_hash(&v2)
        };
        let seal = hybrid(sealer, Domain::SealV2, digest.as_slice());
        let h = make(
            xone_primitives::compute_sigs_root(&sigs, &seal),
            xone_primitives::compute_validator_seal_hash(&seal),
        );
        let sc = ConsensusSidecarPayload {
            block_hash: h.hash(),
            qc_sigs: sigs,
            seal_sig: seal,
            ecdsa: None,
        };
        (h, sc)
    }

    /// The first V2 block: it opens the first epoch and lists both masternodes.
    fn first_lists(f: &Fx) -> (Bytes, Bytes) {
        let both = [f.a0.as_slice(), f.a1.as_slice()].concat();
        (both.into(), Bytes::new())
    }

    fn no_lists() -> (Bytes, Bytes) {
        (Bytes::new(), Bytes::new())
    }

    fn chunk(h: &Header, sc: &ConsensusSidecarPayload) -> SidecarChunk {
        SidecarChunk {
            epoch: 0,
            block_hash: h.hash(),
            scheme_id: 1,
            chunk_index: 0,
            chunk_count: 1,
            payload: sc.encode().unwrap(),
        }
    }

    fn body() -> Body {
        Body {
            transactions: Vec::new(),
            uncles: Vec::new(),
            withdrawals: None,
            epoch_proof: None,
        }
    }

    fn wire_body() -> BlockBody {
        BlockBody {
            transactions: Vec::new(),
            uncles: Vec::new(),
            withdrawals: None,
            epoch_proof: None,
        }
    }

    /// `on_branch_bodies` asks the peer for the missing sidecars and sets it aside for 4 s. Its
    /// answer comes in that time and must not be lost. Control: the same frames from another peer.
    #[tokio::test]
    async fn the_sidecar_answer_of_the_branch_peer_is_kept() {
        const Q: PeerId = PeerId::repeat_byte(0x7a);
        for from in [Q, P] {
            let f = fx();
            let genesis = f.core.hist.read().tip().header.clone();
            let both = [(0, 0), (1, 1)];
            let (ours, _) = block(&f, &genesis, 2, &both, 0, first_lists(&f), B256::ZERO);
            f.core.import(ours.clone(), body(), now()).unwrap();
            let b1 = block(&f, &genesis, 3, &both, 1, first_lists(&f), B256::ZERO);
            let b2 = block(&f, &b1.0, 4, &both, 0, no_lists(), B256::ZERO);
            let headers = vec![b1.0.clone(), b2.0.clone()];

            let mut node = v06_test_follower(f.core.clone());
            for p in [P, Q] {
                let pq = node.pq.as_mut().unwrap();
                pq.on_connected(p, xone_net::eth::codes::PQ_AF_WIRE_VERSION);
            }
            let bodies = || vec![wire_body(), wire_body()];
            node.on_branch_bodies(P, headers.clone(), Vec::new(), bodies())
                .await;
            assert_eq!(
                f.core.head().1,
                ours.hash(),
                "the sidecars are not here yet"
            );

            // the 0xe5 answers to the requests of that call
            for (h, sc) in [&b1, &b2] {
                let frame = Bytes::from(chunk(h, sc).encode().unwrap());
                let code = xone_net::pq_sidecar::SIDECAR_CODE;
                node.pq_on_awaited_sidecar(from, code, &frame).await;
            }
            // the 4 s are over, and the next poll brings the branch again
            node.banned.clear();
            node.on_branch_bodies(P, headers, Vec::new(), bodies())
                .await;
            assert_eq!(
                f.core.head().1,
                b2.0.hash(),
                "branch not adopted, sidecars from the branch peer itself: {}",
                from == P
            );
        }
    }
    /// 5150, 24 Dec (rpc-0 at 56,329): the peer that served a branch's sidecar drops its session
    /// before the next poll, as the sessions to the validators kept doing. Its answer, held for
    /// that poll, must still complete the branch.
    #[tokio::test]
    async fn a_branch_sidecar_answer_outlives_its_session() {
        const Q: PeerId = PeerId::repeat_byte(0x7a);
        let f = fx();
        let genesis = f.core.hist.read().tip().header.clone();
        let both = [(0, 0), (1, 1)];
        let (ours, _) = block(&f, &genesis, 2, &both, 0, first_lists(&f), B256::ZERO);
        f.core.import(ours.clone(), body(), now()).unwrap();
        let b1 = block(&f, &genesis, 3, &both, 1, first_lists(&f), B256::ZERO);
        let b2 = block(&f, &b1.0, 4, &both, 0, no_lists(), B256::ZERO);
        let headers = vec![b1.0.clone(), b2.0.clone()];
        let mut node = v06_test_follower(f.core.clone());
        for p in [P, Q] {
            let pq = node.pq.as_mut().unwrap();
            pq.on_connected(p, xone_net::eth::codes::PQ_AF_WIRE_VERSION);
        }
        let bodies = || vec![wire_body(), wire_body()];
        node.on_branch_bodies(P, headers.clone(), Vec::new(), bodies())
            .await;
        for (h, sc) in [&b1, &b2] {
            let frame = Bytes::from(chunk(h, sc).encode().unwrap());
            let code = xone_net::pq_sidecar::SIDECAR_CODE;
            node.pq_on_awaited_sidecar(Q, code, &frame).await;
        }
        let _ = node.pq.as_mut().unwrap().on_disconnected(&Q);
        node.banned.clear();
        node.on_branch_bodies(P, headers, Vec::new(), bodies())
            .await;
        assert_eq!(
            f.core.head().1,
            b2.0.hash(),
            "the answer was lost with its session"
        );
    }

    /// 5150, 24 Dec: the peer that answers a branch's sidecar request may be set aside meanwhile
    /// (it supplied another branch, or timed out once); its answer is still kept.
    #[tokio::test]
    async fn the_sidecar_answer_of_a_set_aside_peer_is_kept() {
        const Q: PeerId = PeerId::repeat_byte(0x7a);
        let f = fx();
        let genesis = f.core.hist.read().tip().header.clone();
        let both = [(0, 0), (1, 1)];
        let (ours, _) = block(&f, &genesis, 2, &both, 0, first_lists(&f), B256::ZERO);
        f.core.import(ours.clone(), body(), now()).unwrap();
        let b1 = block(&f, &genesis, 3, &both, 1, first_lists(&f), B256::ZERO);
        let b2 = block(&f, &b1.0, 4, &both, 0, no_lists(), B256::ZERO);
        let headers = vec![b1.0.clone(), b2.0.clone()];
        let mut node = v06_test_follower(f.core.clone());
        for p in [P, Q] {
            let pq = node.pq.as_mut().unwrap();
            pq.on_connected(p, xone_net::eth::codes::PQ_AF_WIRE_VERSION);
        }
        let bodies = || vec![wire_body(), wire_body()];
        node.on_branch_bodies(P, headers.clone(), Vec::new(), bodies())
            .await;
        node.set_aside(Q, "request timed out", Duration::from_secs(60));
        for (h, sc) in [&b1, &b2] {
            let frame = Bytes::from(chunk(h, sc).encode().unwrap());
            let code = xone_net::pq_sidecar::SIDECAR_CODE;
            node.pq_on_awaited_sidecar(Q, code, &frame).await;
        }
        node.banned.clear();
        node.on_branch_bodies(P, headers, Vec::new(), bodies())
            .await;
        assert_eq!(
            f.core.head().1,
            b2.0.hash(),
            "the set-aside peer's answer was dropped"
        );
    }

    /// 5150, 24 Dec: a node off on a sibling asks for the sidecars of the canonical branch, and
    /// the answers wait in the early queue for the next poll. The 0xe5 pushes of the live tip
    /// (blocks it cannot place yet) from its other peers must not push those answers out.
    #[tokio::test]
    async fn branch_sidecar_answers_outlive_the_tip_pushes() {
        const Q: PeerId = PeerId::repeat_byte(0x7a);
        const R: PeerId = PeerId::repeat_byte(0x7b);
        let f = fx();
        let genesis = f.core.hist.read().tip().header.clone();
        let both = [(0, 0), (1, 1)];
        let (ours, _) = block(&f, &genesis, 2, &both, 0, first_lists(&f), B256::ZERO);
        f.core.import(ours.clone(), body(), now()).unwrap();
        let b1 = block(&f, &genesis, 3, &both, 1, first_lists(&f), B256::ZERO);
        let b2 = block(&f, &b1.0, 4, &both, 0, no_lists(), B256::ZERO);
        let headers = vec![b1.0.clone(), b2.0.clone()];

        let mut node = v06_test_follower(f.core.clone());
        for p in [P, Q, R] {
            let pq = node.pq.as_mut().unwrap();
            pq.on_connected(p, xone_net::eth::codes::PQ_AF_WIRE_VERSION);
        }
        let bodies = || vec![wire_body(), wire_body()];
        node.on_branch_bodies(P, headers.clone(), Vec::new(), bodies())
            .await;
        let code = xone_net::pq_sidecar::SIDECAR_CODE;
        for (h, sc) in [&b1, &b2] {
            let frame = Bytes::from(chunk(h, sc).encode().unwrap());
            node.pq_on_awaited_sidecar(Q, code, &frame).await;
        }
        // the tip moves on: every peer pushes the sidecars of new blocks this node cannot place
        for i in 0..64u64 {
            let mut c = chunk(&b1.0, &b1.1);
            c.block_hash = keccak256(i.to_be_bytes());
            let frame = Bytes::from(c.encode().unwrap());
            let from = if i % 2 == 0 {
                R
            } else {
                PeerId::repeat_byte(0x80 + i as u8)
            };
            node.pq_on_awaited_sidecar(from, code, &frame).await;
        }
        node.banned.clear();
        node.on_branch_bodies(P, headers, Vec::new(), bodies())
            .await;
        assert_eq!(
            f.core.head().1,
            b2.0.hash(),
            "the branch's sidecar answers were pushed out"
        );
    }
}

/// From `pqV06SealProofBlock` a relayer without a key cannot make a second valid block out
/// of a sealed one by stripping its epoch proof.
#[cfg(all(test, feature = "pq-devnet"))]
mod v06_seal_proof_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::pooled_answer_tests::{v06_hybrid_sig, v06_test_follower};
    use super::v06_peer_sidecar_tests::{fx_with, Fx};
    use super::*;
    use alloy_primitives::{Bytes, U256};
    use xone_net::pq_sidecar::{ConsensusSidecarPayload, SidecarChunk};

    const P: PeerId = PeerId::repeat_byte(0x79);

    /// A valid hybrid v0.6 block on `parent`. `qc` is the (bitmap slot, fixture key) of each QC
    /// signer in slot order, `sealer` the fixture key of the leader, `lists` the header's
    /// `validators` and `penalties`, `proof` its `epoch_proof_hash`.
    fn block(
        f: &Fx,
        parent: &Header,
        round: u64,
        qc: &[(usize, usize)],
        sealer: usize,
        lists: (Bytes, Bytes),
        proof: B256,
    ) -> (Header, ConsensusSidecarPayload) {
        use xone_primitives::Domain;
        let spec = f.core.spec.clone();
        let keys = [(&f.k0, &f.p0), (&f.k1, &f.p1)];
        let number = parent.number + 1;
        let parent_round = if parent.number == 0 {
            0
        } else {
            parent.extra_fields_v3().unwrap().round
        };
        let info = xone_primitives::BlockInfo {
            hash: parent.hash(),
            round: parent_round,
            number: parent.number,
        };
        let hybrid = |key: usize, domain: Domain, payload: &[u8]| {
            let (k, p) = keys[key];
            let (ec, pq) = v06_hybrid_sig(&spec, k, p, domain, payload);
            Bytes::from([ec.as_ref(), pq.as_ref()].concat())
        };
        let vote = xone_consensus::v2::cert::vote_payload(&info, 0);
        let sigs: Vec<Bytes> = qc
            .iter()
            .map(|(_, key)| hybrid(*key, Domain::VoteV2, &vote))
            .collect();
        let slots: Vec<usize> = qc.iter().map(|(slot, _)| *slot).collect();
        let bitmap = xone_primitives::encode_signer_bitmap(&slots).unwrap();
        let empty_root = B256::from(alloy_primitives::hex!(
            "56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"
        ));
        let make = |sigs_root: B256, validator: B256| Header {
            parent_hash: parent.hash(),
            coinbase: [f.a0, f.a1][sealer],
            number,
            gas_limit: parent.gas_limit,
            uncle_hash: keccak256([0xc0]),
            tx_root: empty_root,
            receipt_root: empty_root,
            state_root: parent.state_root,
            validators: lists.0.clone(),
            penalties: lists.1.clone(),
            difficulty: U256::from(1),
            timestamp: parent.timestamp + 2,
            base_fee: xone_builder::producer::gaslimit::base_fee(&f.core.spec, number)
                .map(U256::from),
            extra_data: xone_primitives::ExtraFieldsV3 {
                round,
                quorum_cert: xone_primitives::QuorumCertV3 {
                    proposed_block_info: info.clone(),
                    gap_number: 0,
                    signer_bitmap: bitmap,
                    sigs_root,
                },
            }
            .encode_extra(),
            validator: Bytes::copy_from_slice(validator.as_slice()),
            epoch_proof_hash: Some(proof),
            ..Header::default()
        };
        let digest = {
            let mut v2 = make(B256::ZERO, B256::ZERO);
            v2.extra_data = Bytes::from(
                xone_primitives::ExtraFieldsV2 {
                    round,
                    quorum_cert: xone_primitives::QuorumCert {
                        proposed_block_info: info.clone(),
                        signatures: sigs.clone(),
                        gap_number: 0,
                    },
                }
                .encode_extra(),
            );
            xone_net::pq_sidecar::v06_seal_binds_proof(&spec, &v2, spec.v2_sig_hash(&v2))
        };
        let seal = hybrid(sealer, Domain::SealV2, digest.as_slice());
        let h = make(
            xone_primitives::compute_sigs_root(&sigs, &seal),
            xone_primitives::compute_validator_seal_hash(&seal),
        );
        let sc = ConsensusSidecarPayload {
            block_hash: h.hash(),
            qc_sigs: sigs,
            seal_sig: seal,
            ecdsa: None,
        };
        (h, sc)
    }

    /// The first V2 block: it opens the first epoch and lists both masternodes.
    fn first_lists(f: &Fx) -> (Bytes, Bytes) {
        let both = [f.a0.as_slice(), f.a1.as_slice()].concat();
        (both.into(), Bytes::new())
    }

    fn chunk(h: &Header, sc: &ConsensusSidecarPayload) -> SidecarChunk {
        SidecarChunk {
            epoch: 0,
            block_hash: h.hash(),
            scheme_id: 1,
            chunk_index: 0,
            chunk_count: 1,
            payload: sc.encode().unwrap(),
        }
    }

    fn store(node: &mut Follower, h: &Header, sc: &ConsensusSidecarPayload) {
        let pq = node.pq.as_mut().unwrap();
        pq.originate_sidecar(&chunk(h, sc)).unwrap();
    }

    fn body() -> Body {
        Body {
            transactions: Vec::new(),
            uncles: Vec::new(),
            withdrawals: None,
            epoch_proof: None,
        }
    }

    /// Block B carries an epoch proof. A relayer drops the proof, sets `epoch_proof_hash` to
    /// `Some(0)` and relabels the sidecar. The seal must not cover both blocks.
    #[tokio::test]
    async fn a_block_with_its_epoch_proof_stripped_is_refused() {
        let f = fx_with(|s| s.pq_v06_seal_proof_block = xone_chainspec::ForkBlock::At(1));
        let genesis = f.core.hist.read().tip().header.clone();
        let proof = xone_net::pq_sidecar::BlockEpochProof {
            epoch: 0,
            proof_bytes: Bytes::from_static(&[0xe1; 32]),
        };
        let both = [(0, 0), (1, 1)];
        let (b, sc) = block(
            &f,
            &genesis,
            2,
            &both,
            0,
            first_lists(&f),
            proof.proof_hash(),
        );

        // control: the sealed block imports on a node that knows the proof
        let mut one = v06_test_follower(f.core.clone());
        let pq = one.pq.as_mut().unwrap();
        pq.set_v06_block(1);
        pq.on_head(1);
        pq.publish_local_proof(xone_net::pq_epoch_proof::EpochProof {
            epoch: 0,
            circuit_version: 1,
            last_block_hash: B256::ZERO,
            headers_root: B256::ZERO,
            pq_keys_root: B256::ZERO,
            public_inputs_hash: None,
            proof: proof.proof_bytes.clone(),
        });
        store(&mut one, &b, &sc);
        let sealed = Body {
            epoch_proof: Some(proof.encode_body_item()),
            ..body()
        };
        let n = one.import(vec![(b.clone(), sealed)]).await;
        assert_eq!(n.expect("control: the sealed block imports"), 1);

        // the relayer's copy: no key was used
        let mut twin = b.clone();
        twin.epoch_proof_hash = Some(B256::ZERO);
        let mut twin_sc = sc.clone();
        twin_sc.block_hash = twin.hash();
        assert_ne!(twin.hash(), b.hash());

        // a second validator gets the copy first, from the relayer
        let g = fx_with(|s| s.pq_v06_seal_proof_block = xone_chainspec::ForkBlock::At(1));
        let mut two = v06_test_follower(g.core.clone());
        two.pq.as_mut().unwrap().on_connected(P, 111);
        let new_block = Message::NewBlock(Box::new(xone_net::eth::NewBlock {
            block: xone_net::eth::Block {
                header: twin.clone(),
                transactions: Vec::new(),
                uncles: Vec::new(),
                withdrawals: None,
                epoch_proof: None,
            },
            td: U256::from(3),
        }));
        let sidecar = Message::Opaque {
            code: xone_net::pq_sidecar::SIDECAR_CODE,
            item: Raw(chunk(&twin, &twin_sc).encode().unwrap().into()),
        };
        for msg in [new_block, sidecar] {
            let held = Default::default();
            two.on_event(Event::Message { peer: P, msg, held }).await;
        }
        assert_ne!(
            g.core.head().1,
            twin.hash(),
            "the node made an unsealed twin of {} its head: same proposer and round, another hash",
            b.hash()
        );
    }
}
