//! Planning and assembly for the snap-sync window download.
//!
//! The header run and the body and receipt chunks of the pivot window are asked of several peers
//! at the same time. This module holds the decisions that do not touch the network: how the range
//! is split, which peer gets the next request, whether one more request fits under the bounds,
//! and whether a header answer continues the batch it was asked for. The answers are kept by
//! block number, so the order they arrive in does not matter, and the links are checked in block
//! order once every header is there.

use std::{collections::BTreeMap, time::Duration};

use alloy_primitives::B256;
use xone_net::rlpx::PeerId;
use xone_primitives::Header;

/// Header batches, or body and receipt chunks, in flight at the same time.
pub(crate) const WINDOW_INFLIGHT: usize = 8;
/// Bytes of answers held before they are checked, and of checked chunks not yet taken in order.
/// One more answer is still taken when nothing is in flight, so a single large answer cannot stall
/// the download.
pub(crate) const WINDOW_BYTES: usize = 64 * 1024 * 1024;
/// Requests one peer with request ids may hold at the same time.
pub(crate) const FRAMED_PEER_SLOTS: usize = 4;

/// The batches `(start, amount)` of `size` headers that cover `lo..=top`.
pub(crate) fn header_batches(lo: u64, top: u64, size: u64) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let mut n = lo;
    let size = size.max(1);
    while n <= top {
        let amount = size.min(top - n + 1);
        out.push((n, amount));
        n += amount;
    }
    out
}

/// The chunks `[start, end)` of `size` items that cover `len` items.
pub(crate) fn chunk_ranges(len: usize, size: usize) -> Vec<(usize, usize)> {
    let size = size.max(1);
    (0..len)
        .step_by(size)
        .map(|s| (s, (s + size).min(len)))
        .collect()
}

/// Whether one more request may go out.
pub(crate) fn can_issue(
    inflight: usize,
    held_bytes: usize,
    max_inflight: usize,
    max_bytes: usize,
) -> bool {
    inflight < max_inflight && (held_bytes < max_bytes || inflight == 0)
}

/// How many requests of one kind `peer` may hold at once: several when its answers carry a
/// request id, one when they do not (a bare answer is told apart only by its peer and kind).
pub(crate) fn peer_slots(framed: bool) -> usize {
    if framed {
        FRAMED_PEER_SLOTS
    } else {
        1
    }
}

/// A peer that may take a window request.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PeerScore {
    pub id: PeerId,
    /// Requests of this kind the peer holds now.
    pub busy: usize,
    /// Its last answer time; `None` before it answered.
    pub rtt: Option<Duration>,
    pub faults: u32,
    pub framed: bool,
}

/// The peers that can take one more request, idle ones first, then the ones that answered
/// fastest, then the ones with the fewest faults.
pub(crate) fn order_peers(mut peers: Vec<PeerScore>) -> Vec<PeerId> {
    peers.retain(|p| p.busy < peer_slots(p.framed));
    peers.sort_by(|a, b| {
        a.busy
            .cmp(&b.busy)
            .then(
                a.rtt
                    .unwrap_or(Duration::ZERO)
                    .cmp(&b.rtt.unwrap_or(Duration::ZERO)),
            )
            .then(a.faults.cmp(&b.faults))
            .then(a.id.cmp(&b.id))
    });
    peers.into_iter().map(|p| p.id).collect()
}

/// The length of the prefix of `batch` that continues a request for `amount` headers from
/// `start`: each header has the next number and links to the one before it. `Ok(0)` is an empty
/// answer. Headers past `amount` are not part of the request and are ignored.
pub(crate) fn header_prefix(start: u64, amount: u64, batch: &[Header]) -> Result<usize, String> {
    let take = usize::try_from(amount).map_or(batch.len(), |a| batch.len().min(a));
    for (i, h) in batch.iter().take(take).enumerate() {
        let want = start + u64::try_from(i).unwrap_or(u64::MAX);
        if h.number != want {
            return Err(format!("header {} where {want} was asked", h.number));
        }
        if i > 0 && h.parent_hash != batch[i - 1].hash() {
            return Err(format!("header {want} does not link"));
        }
    }
    Ok(take)
}

/// Every header of `lo..=top` is present, numbered as its key, links to the one before it, and
/// the header `top` has hash `head`. The error names the first block that fails.
pub(crate) fn link_run(
    headers: &BTreeMap<u64, Header>,
    lo: u64,
    top: u64,
    head: B256,
) -> Result<(), (u64, String)> {
    for n in lo..=top {
        let Some(h) = headers.get(&n) else {
            return Err((n, format!("header {n} not downloaded")));
        };
        if h.number != n {
            return Err((n, format!("header {} where {n} was asked", h.number)));
        }
        if n > lo {
            if let Some(p) = headers.get(&(n - 1)) {
                if h.parent_hash != p.hash() {
                    return Err((n, format!("header {n} does not link")));
                }
            }
        }
    }
    if headers.get(&top).map(Header::hash) != Some(head) {
        return Err((top, "the header run does not end at its head".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chain(lo: u64, top: u64) -> Vec<Header> {
        let mut out = Vec::new();
        let mut parent = B256::repeat_byte(1);
        for n in lo..=top {
            let h = Header {
                number: n,
                parent_hash: parent,
                extra_data: vec![n as u8].into(),
                ..Header::default()
            };
            parent = h.hash();
            out.push(h);
        }
        out
    }

    fn peer(b: u8) -> PeerId {
        PeerId::repeat_byte(b)
    }

    #[test]
    fn batches_cover_the_range_once_and_in_order() {
        assert_eq!(header_batches(10, 10, 192), vec![(10, 1)]);
        assert_eq!(
            header_batches(1, 400, 192),
            vec![(1, 192), (193, 192), (385, 16)]
        );
        assert!(header_batches(5, 4, 192).is_empty());
        assert_eq!(
            chunk_ranges(300, 128),
            vec![(0, 128), (128, 256), (256, 300)]
        );
        assert!(chunk_ranges(0, 128).is_empty());
    }

    /// Answers that arrive out of order, each from another peer, assemble into the linked run.
    #[test]
    fn out_of_order_header_batches_assemble_into_one_linked_run() {
        let c = chain(1, 500);
        let head = c.last().unwrap().hash();
        let batches = header_batches(1, 500, 192);
        let mut got = BTreeMap::new();
        // last batch first, then the middle, then the first
        for &(start, amount) in batches.iter().rev() {
            let slice = &c[(start - 1) as usize..(start - 1 + amount) as usize];
            assert_eq!(
                header_prefix(start, amount, slice).unwrap(),
                amount as usize
            );
            for h in slice {
                got.insert(h.number, h.clone());
            }
        }
        assert_eq!(link_run(&got, 1, 500, head), Ok(()));
    }

    /// A batch from a peer on another branch links inside itself but not to its neighbour: the
    /// link check names the border block.
    #[test]
    fn a_batch_from_another_branch_fails_the_link_across_batches() {
        let c = chain(1, 400);
        let mut other = chain(1, 400);
        other[191].extra_data = vec![0xaa].into();
        // rebuild the other branch after the changed header so it links inside itself
        for i in 192..other.len() {
            other[i].parent_hash = other[i - 1].hash();
        }
        let mut got = BTreeMap::new();
        for h in &c[..192] {
            got.insert(h.number, h.clone());
        }
        let mid = &other[192..384];
        assert_eq!(header_prefix(193, 192, mid).unwrap(), 192);
        for h in mid {
            got.insert(h.number, h.clone());
        }
        for h in &c[384..] {
            got.insert(h.number, h.clone());
        }
        let err = link_run(&got, 1, 400, c.last().unwrap().hash()).unwrap_err();
        assert_eq!(err.0, 193);
        assert!(err.1.contains("does not link"), "{}", err.1);
    }

    /// A prefix answer keeps what it served and the rest of the batch is asked again.
    #[test]
    fn a_prefix_answer_keeps_its_headers_and_leaves_the_rest() {
        let c = chain(100, 291);
        let part = &c[..50];
        assert_eq!(header_prefix(100, 192, part).unwrap(), 50);
        let rest_start = 100 + 50;
        let rest_amount = 192 - 50;
        assert_eq!(
            header_prefix(rest_start, rest_amount, &c[50..]).unwrap(),
            142
        );
        // a header of another number is not a prefix
        assert!(header_prefix(101, 192, part).is_err());
        // a gap inside the answer is not a prefix
        let mut gap = c.clone();
        gap.remove(3);
        assert!(header_prefix(100, 192, &gap).is_err());
        assert_eq!(header_prefix(100, 192, &[]).unwrap(), 0);
    }

    #[test]
    fn the_run_must_end_at_the_head_and_hold_every_header() {
        let c = chain(1, 10);
        let mut got: BTreeMap<u64, Header> = c.iter().map(|h| (h.number, h.clone())).collect();
        assert!(link_run(&got, 1, 10, B256::repeat_byte(9)).is_err());
        got.remove(&4);
        assert_eq!(link_run(&got, 1, 10, c[9].hash()).unwrap_err().0, 4);
    }

    #[test]
    fn idle_and_fast_peers_come_first_and_full_peers_are_left_out() {
        let s = |id, busy, rtt: Option<u64>, faults, framed| PeerScore {
            id: peer(id),
            busy,
            rtt: rtt.map(Duration::from_millis),
            faults,
            framed,
        };
        let order = order_peers(vec![
            s(1, 1, Some(5), 0, true),
            s(2, 0, Some(80), 0, false),
            s(3, 0, Some(20), 3, false),
            s(4, 0, Some(20), 0, false),
            s(5, 1, None, 0, false),
            s(6, 4, Some(1), 0, true),
        ]);
        assert_eq!(order, vec![peer(4), peer(3), peer(2), peer(1)]);
    }

    #[test]
    fn the_bounds_stop_new_requests_but_never_stall_an_idle_download() {
        assert!(can_issue(0, 0, WINDOW_INFLIGHT, WINDOW_BYTES));
        assert!(!can_issue(
            WINDOW_INFLIGHT,
            0,
            WINDOW_INFLIGHT,
            WINDOW_BYTES
        ));
        assert!(!can_issue(1, WINDOW_BYTES, WINDOW_INFLIGHT, WINDOW_BYTES));
        assert!(can_issue(
            0,
            WINDOW_BYTES * 2,
            WINDOW_INFLIGHT,
            WINDOW_BYTES
        ));
        assert_eq!(peer_slots(false), 1);
        assert!(peer_slots(true) > 1);
    }
}
