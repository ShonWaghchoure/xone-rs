# xpre/3: compressed, hash-checked bulk state chunks

Code: `xone_snap::chunks` (codec and checks), `xone_snap::chunksync` (client loop), `xone_node::services::snap` (`SnapServer::answer_chunks`), `xone_sync::mdbx::{snapserve, rowsnap}` (`state_chunk`), `xone_net::rlpx::Sub::Xpre3`.

snap/1 moves state in ranges, each cut range carrying Merkle proof nodes and RLP framing. Synced xOne peers that share `xpre/3` can instead stream large, compressed, hash-checked chunks of accounts and their storage slots in key order, keeping `snap/1` as the interoperable path and fallback.

## Capability

Name `xpre`, version 3, four codes (`0x00`..`0x03`). Version 3 extends `xpre/1` in place (`0x00` `GetPreimages`, `0x01` `Preimages`) and adds `0x02` `GetStateChunks` and `0x03` `StateChunks`. Version 2 is not reused because older nodes may still advertise it.

An xOne node advertises both `xpre/3` and `xpre/1`. Capability negotiation selects the highest shared version:

- Both offer `xpre/3`: share `xpre/3` (4 codes) after `eth` and `snap`.
- Remote offers `xpre/1` (with or without old `xpre/2`): share `xpre/1` (2 codes); `eth` and `snap` codes do not move.
- Remote offers only `xpre/2` or no `xpre`: no `xpre` capability is shared; `eth` and `snap` codes do not move.

## Messages

| code | message | body |
| --- | --- | --- |
| 0x00 | GetPreimages | `[id, [hash, ...]]` (same as `xpre/1`) |
| 0x01 | Preimages | `[id, [preimage, ...]]` (same as `xpre/1`) |
| 0x02 | GetStateChunks | `[id, root, start, end, bytes, [codec, ...]]` |
| 0x03 | StateChunks | `[id, codec, uncompressed_len, content_hash, payload]` |

- `start` is 32 bytes (first account hash) or 64 bytes (account hash + first slot hash to resume unfinished storage for that account).
- `end` is the inclusive last account hash of the requested span.
- `codecs` lists accepted compression codecs (`0` raw, `1` Zstd, `2` LZ4 block), up to 16 entries.
- An empty `payload` in `StateChunks` means the peer does not serve `root` (outside its retained window, admission refused, or upload budget exhausted), matching `snap/1` empty answers.
- Wire messages are bounded by `MAX_MESSAGE` (10 MiB) and uncompressed chunk payloads by `MAX_CHUNK` (8 MiB).

## Payload

Uncompressed `payload` is canonical RLP:

`[done, next_account, next_slot, [[account_hash, slim_account, slots_done, [[slot_hash, value], ...]], ...]]`

- Accounts are strictly ascending within `[start, end]`.
- Slots within each account are strictly ascending and non-zero.
- Only the last account in a chunk may have `slots_done = 0`, in which case `done = 0`, `next_account = account_hash`, and `next_slot` names the next slot hash strictly greater than the last emitted slot.

## Trust and Fallback

A content hash (`keccak256` of the uncompressed payload) checks wire integrity, not membership in the pivot state. Before decoding, the client checks wire size, declared uncompressed length (before allocation), codec, exact decompressed length, content hash, canonical RLP, key order, span bounds, and forward continuation. Rows are written through the existing snap store paths (`put_account_range`, `put_slots`) so cursors and resume stay intact.

The client always keeps the final state root check against the pivot root. Any peer that answers empty, times out, or sends an invalid chunk is excluded from chunk requests for the run and falls back to `snap/1`. If the final state root does not match the pivot root after chunk download, the client discards the downloaded state and re-downloads purely over `snap/1` with Merkle range proofs.

`--snap.xpre3 off` (the default) keeps a snap download on snap/1 even when a peer shares xpre/3. `--snap.xpre3 on` uses chunks when a connected peer shares xpre/3. The node still advertises xpre/3 and still answers `GetStateChunks` while the flag is off.
