# Announce-and-Fetch Vote Gossip (eth codes 0xe9..=0xeb): Wire Format & Rules (DRAFT)

> **Status:** Internal devnet specification for the XDPoS PQ Consensus design paper v0.6, section
> 5.7. Carried only on the local devnet eth version 111. Peer sessions use it
> (`crates/xone-net/src/peers/mod.rs`, `crates/xone-node/src/services/chain.rs`) from the
> `pqV06SidecarBlock` row. Nothing here activates on any live network without a fork-block
> decision by the owner.

## 1. Version and message codes

- Eth version 111 is offered above the PQ devnet version 110 by a `pq-devnet` build on a
  `pq_devnet` chain spec. Two nodes that offer 111 negotiate 111. A node that offers only 110 or
  less negotiates 110 or its own version and never sees 0xe9..=0xec, so live v0.5 nodes are
  unchanged.
- Version 111 has message-code length 237 (0x00..=0xec); the next capability starts at 237.
- Codes: 0xe9 `VoteAnnounce`, 0xea `GetVote`, 0xeb `VoteBody`, 0xec `GetSidecar` (sidecar
  availability). Bodies are bare canonical RLP lists, as for 0xe5..=0xe8.
- Size caps, checked before the body is read: 0xe9..=0xeb at most 16 KiB + 128 bytes; 0xec at
  most 128 bytes.

## 2. Bodies

| Code | Body | Rule |
|---|---|---|
| 0xe9 | `[code, round, blockHash, gapNumber, digest]` | `code` is 0xe0 or 0xe1; `digest` = keccak256 of the full 0xe0/0xe1 body, non-zero |
| 0xea | `[digest]` | `digest` non-zero |
| 0xeb | `[code, digest, body]` | `code` is 0xe0 or 0xe1; `body` is the full body or the empty string (not held) |

Decoding is strict: non-canonical RLP, wrong list length, trailing bytes or a field outside its
rule fails closed.

## 3. Sending

From the `pqV06SidecarBlock` row (`ChainSpec::pq_v06_sidecar_block`), with the PQ consensus fork
active, a node that sends or relays a vote or timeout:

1. sends the full body to every target session that did not negotiate 111 (flooding, as before);
2. of the `N` target sessions that negotiated 111, sends the full body to `ceil(sqrt(N))` of
   them and the 0xe9 announcement to the rest. The full-body set starts at an offset taken from
   the first four bytes of the digest over the peers sorted by id, so it is deterministic and
   rotates between bodies.

Every target is marked as knowing the body, as in flooding. A peer that announced a digest, or
served its body, is marked as knowing it too, so a relay never goes back to it. A relay follows
the consensus driver's verification of the vote or timeout (the hybrid signature where its epoch
requires one), never the fetch alone. SyncInfo keeps its existing path. Before the row all
sessions get the full body, and 0xe9, 0xea and 0xeb are ignored.

## 4. Receiving

1. A 0xe9 announcement of an unknown digest is fetched once with 0xea from the announcer.
   Further announcers of the same digest are remembered as alternates (at most 8).
2. A 0xeb body is accepted only from the peer that was asked, only if keccak256 of the body
   equals the digest, and only if it decodes strictly as its code. An accepted body is handed to
   the consensus driver once, on the path of a full vote, and remembered in the BFT gossip set, so
   a later full copy from any peer is a duplicate. The driver verifies it before it counts or is
   relayed; a signature that fails scores the peer that served it.
3. A fetch that times out (4 logical ticks of 1 s), gets an empty answer, or gets an invalid body
   moves to the next alternate, at most 3 attempts per digest.
4. An invalid body, an oversized body or a malformed message scores the sender as invalid. A
   body nobody asked the sender for, and a fetch the announcer did not answer in time, score it
   as useless (the light score, 2 of the 100 points that disconnect, forgiven at 10 points a
   minute), so an honest peer that is slow once in a while stays. An empty answer is not scored.
5. A 0xea request is answered from a bounded body cache (4,096 bodies, 32 MiB). Per tick, one
   peer is sent at most `2 * masternodes` bodies that are new to it (at least 32, at most 216): a
   vote and a timeout from each masternode. A further new body gets the empty answer and no score,
   so the peer asks another announcer. A request for a body already sent to the peer in this
   session, in any tick, or for a digest that is not held counts on a second allowance of 32 per
   tick; past it a request is dropped unanswered and scores the peer as over its rate.
6. In-flight fetches are bounded per peer (8) and overall (1,024).
   An announcement over one of these limits waits in a first-in, first-out queue of its
   announcer: at most 216 digests per peer (a vote and a timeout from each of 108 masternodes)
   and 13,824 overall. A full queue refuses the new announcement and evicts nothing. The next
   fetch starts when a message of the peer frees a slot, else at the next tick. If another peer
   announces a queued digest and has a free slot, it is fetched from that peer at once; if not, it
   waits in both queues and the first free slot takes it. A digest leaves the queue when it becomes
   known, after 30 ticks, and when its last announcer leaves. A fetch that times out or gets an
   empty answer, with no other announcer left, waits 2 ticks, so the budget of rule 5 is new, and
   is asked once more from the same peer, within the 3 attempts of rule 3. An invalid body is not
   asked for again from its sender.

## 5. Side-channel notes

Votes, timeouts, announcements and digests are public gossip data; no secret key material is
handled.
