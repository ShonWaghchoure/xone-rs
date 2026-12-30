# Sidecar Availability (WP v0.6): Missing, Late or Withheld Sidecars, Request, Timeout and DoS Limits (DRAFT)

> **Status:** Internal devnet specification for the XDPoS PQ Consensus design paper v0.6
> (operational companion, "Sidecar availability"). Implemented as a library in
> `crates/xone-net/src/pq_sidecar_avail.rs` behind the `pq-devnet` feature. Peer
> sessions and block import use it: `crates/xone-node/src/services/chain.rs` keeps a block that
> waits for its sidecar (section 6). Nothing here activates on any live network without a
> fork-block decision by the owner.

## 1. Scope

From the v0.6 sidecar block fork, the header commits to the consensus sidecar by `SigsRoot`
(see the v0.6 block format). A node cannot check such a block until it holds the sidecar. This
page fixes what a node does while the sidecar is missing, how it asks for it, and how it limits
sidecar requests and answers. Blocks from before the fork are not affected.

## 2. Availability States

| State | Condition | Vote for the block | Fork choice | Final |
|---|---|---|---|---|
| NotRequired | block from before the v0.6 sidecar fork | as today | as today | no |
| Available | complete sidecar held and it matches the header commitment | yes | counts | no |
| Pending | sidecar missing or incomplete, fewer than 16 ticks since the block arrived | no | does not count | no |
| Withheld | sidecar still missing 16 ticks after the block arrived | no | does not count | no |
| Invalid | complete sidecar held and it does not match the header commitment | no | does not count | yes |

Rules:

1. A missing or late sidecar never makes a block invalid. Validity is decided by the sidecar
   content against the header commitment, never by timing alone.
2. A Pending or Withheld block is kept. A valid sidecar that arrives later, even after the
   availability timeout, makes it Available.
3. A node does not vote for a Pending, Withheld or Invalid block, and fork choice does not count
   it. Honest nodes that hold the same sidecar reach the same state, so a withheld sidecar can
   delay a block but cannot split honest nodes once the sidecar is delivered.
4. Invalid means a complete sidecar failed its commitment. The block stays unusable while only
   that sidecar is held; if a sidecar that matches the commitment arrives later, the block
   becomes Available. The peer that delivered a mismatching sidecar gets an offence.
5. One logical tick is 1 s. The availability timeout is 16 ticks.

## 3. Sidecar Request (0xec)

- Code 0xec `GetSidecar`, on the announce-and-fetch devnet eth version. Body: canonical RLP list
  `[version, epoch, blockHash]`, `version` = 1, `blockHash` non-zero.
- The body is at most 128 bytes, checked before RLP decoding. Decoding is strict: non-canonical
  RLP, wrong list length, trailing bytes or a field outside its rule fails closed.
- Answers carry 0xe5 chunks, using a complete stored sidecar matching a canonical header on a
  cache miss. If no answer arrives, the requester times out and tries another peer.

## 4. Fetch, Timeout and Peer Fallback

1. When a v0.6 block arrives without its sidecar, the node asks the peer that sent the block,
   then up to 7 other candidate peers, in order.
2. The first request times out after 4 ticks; each retry waits twice as long as the request
   before it (4, 8, then 16 ticks). On timeout, on an answer that does not match, or on a bad
   answer, the node asks the next candidate it has not asked.
3. At most 3 peers are asked per block (the first peer and two fallbacks).
4. An answer frame is accepted only for a pending block with the same epoch and only from a peer
   that was asked for that block. A frame from another peer is ignored without an offence.
5. At most 1,024 blocks wait for a sidecar at once; a new block above that bound is not tracked.
6. The withheld state is reported once per block when the availability timeout passes. The block
   is then parked: kept, not imported, not voted for, and imported when a matching sidecar arrives
   while it is kept (section 6). Nobody is banned for it.
7. Withholding: a peer that sent the block (`NewBlock`) and lets the request for its sidecar time
   out gets one withholding point, at most one per tick. A peer that served the body in sync gets
   none, since a full node may have pruned the sidecars of a proved epoch (section 6, rule 5), and
   neither does a fallback peer that never claimed the block. A late valid answer from a penalised
   peer refunds its point (slow, not withholding). Points decay by 1 every 64 ticks. A peer at 4
   points is disconnected once.

## 5. DoS Limits

- Sidecar frames keep the existing caps: 128 KiB per chunk plus framing, 8 chunks. An answer
  frame above the frame cap is refused before decoding and scores the sender.
- Existing store limits stay: 16,384 entries, 32 MiB store, 4 MiB per peer.
- One peer is served at most 8 sidecar requests per tick and at most 4 MiB of sidecar payload
  per tick. Requests above either budget are dropped unanswered, without an offence.
- A malformed or oversized request, an oversized or malformed answer frame, an answer for
  another epoch, and a sidecar that fails its commitment each count as one offence. A sidecar is
  assembled from chunks that may come from several peers, so a mismatch is an offence of the peer
  that completed it rather than proof on its own. A peer that
  reaches 8 offences is disconnected once.
- A TC sidecar or a fetched QC or TC that is malformed or wrongly signed disconnects the sender.
  One whose keys are not here is dropped without an offence. While the switch block of its epoch
  is not here, it is checked against the masternodes known so far: when it verifies it is used
  (a timeout that opens an epoch carries the next gap number before that block exists), and when
  it does not it is dropped without an offence.
- The signatures of at most 8 TC sidecars per peer and second are checked. One over that is dropped
  without an offence. A copy of a verified TC sidecar is not checked again.
- The pending set, the candidate list per block (8) and the attempts per block (3) are bounded.

## 6. Block Import While a Sidecar Is Missing

1. A block that extends the head and lacks its sidecar is kept, and its sender is not set aside.
   At most 16 such blocks are kept, 2 per peer. The block is imported when its sidecar is stored.
   A block whose body is not the one its header commits to is not kept, and its sender is banned.
2. A chunk for a block not seen yet is kept but not stored or relayed: at most 32 chunks, 8 per
   peer. It is used when the block arrives.
3. The sidecar of a kept block is relayed, and served over `0xec`, only after the block is
   imported: until then its signatures are not verified. A complete sidecar that does not match
   the header is dropped, so it cannot hold the place of the real one.
4. In sync, a batch of bodies stops at the first block without its sidecar. The node asks for at
   most 6 sidecars every 2 ticks. After 16 ticks at one block it drops the batch and rests the
   peer that sent the headers for 4 s, so that another peer's chain gets a turn. The rest doubles
   each time in a row, up to the normal 60 s ban, and is 4 s again once a batch of that peer
   imports or 10 minutes after its last failure. Each batch has its own 16 ticks.
5. A full node may prune the sidecars of a proved epoch, so block-by-block sync through that epoch
   needs a peer that kept them, such as an archive node. A sidecar that no peer has cannot be made
   again: the header commits to a hedged ML-DSA seal. On 26-27 Dec chain 5150 lost the sidecar of
   block 78,508 this way, and a follower stopped there. Such a block may be imported against the
   committed epoch proof of its epoch (epoch = number / epochLen) when all of these are true:
   - The block waited 120 s for its sidecar while it was asked of every eth/111 peer. A real
     sidecar that arrives is always used first.
   - The proof is committed: a later block of the same linked run of blocks (parent hashes, the
     first parent canonical here), after the last block of the epoch, has a non-zero
     `epochProofHash` equal to keccak256 of the proof that its body carries for this epoch. A
     header that commits to a proof its body does not carry, or to a different one, stops the
     attempt.
   - The Option B proof verifies against values computed here, never taken from the proof: the
     headers root over all epochLen block hashes of the epoch, the epoch's `pqKeysRoot` from the
     PQRegistry state, and a quorum of at least floor(2m/3)+1 of the m masternodes of the epoch.
     Each Merkle path, each PQ signature over the digest, the transcript hash and the signer
     bitmap are checked as for a body proof.
   - The epoch is not the tip epoch. The tip epoch has no committed proof.
   Only the sidecar QC and seal signature check is replaced. Header rules, the leader, the QC gap
   number, execution and the state root are checked as usual. Each use is logged as a warning;
   a refused proof is logged and the block keeps waiting. Without a committed proof that
   verifies, sync stops at the first such block as in rule 4. Port note and golden vector:
   xOneRattle d501539 (`Chain::prove_epoch`; 5150 epoch 872, blocks 78,480-78,569, proof
   committed in block 78,572).
6. When a gap block fixes the registry keys of a later block of the same group, the later block is
   checked after the gap block is executed. A sync batch is cut there. A branch is checked up to
   there before our own blocks are taken off; the rest is checked block by block during the
   adoption, and one refused block puts all our own blocks back.
7. When the masternodes or registry keys of a block's epoch are not known here, the block is not
   imported and the supplier is not banned. It is rested as in rule 4: 4 s, doubled each time in a
   row up to 60 s, so that another peer gets a turn.

## 7. Side-Channel Notes

Sidecars, block hashes and requests are public gossip data; no secret key material is handled.
