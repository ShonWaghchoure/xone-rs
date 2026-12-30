# WP v0.6 Timeout Certificate Sidecar and Hash-Referenced SyncInfo

> **Status:** Devnet-only specification implementing XDPoS Post-Quantum Consensus White Paper v0.6
> section 5.4. Gated behind the same devnet-only fork row `pqV06SidecarBlock` as
> the [compact block format](pq-v06-block-format.md). See that specification for the built-in network schedules.

## 1. Timeout Certificate (TC) Sidecar Payload

When a round times out after `pqV06SidecarBlock`, the 73 post-quantum TC signatures are carried in
a separate `0xe5` sidecar payload rather than inline in every `SyncInfo`:

```text
"XONETC06" || rlp([round, gap_number, tc_hash, signer_bitmap, tc_sigs])
```

Rules:
- Bounded before decoding to one `0xe5` frame (`MAX_TC_SIDECAR_BYTES`, 131,200 bytes) and
  `tc_sigs.len() <= 108`.
- A TC that does not fit one frame is not sent as a sidecar. The `SyncInfoRef` names it, and the
  receiver fetches it by hash in chunks (section 3).
- `signer_bitmap` is 14 bytes (108 slots; top 4 bits of byte 13 MUST be zero) and
  `tc_sigs.len() == popcount(signer_bitmap)`.
- `tc_hash == compute_tc_sigs_root(round, gap_number, &tc_sigs)` with domain
  `"XDC-PQ-V06-TC-SIGS-ROOT-V1"`.
- **Ephemeral verification (no retention, no epoch proof coverage):** Upon receipt, the node
  verifies the TC signatures via `TcSidecarPayload::verify_and_drop` and immediately drops the
  payload. TC signatures are NEVER inserted into `SidecarStore` and NEVER included in
  `EpochProofInput` or `compute_epoch_sidecar_commitment`.
- **Keyed by certificate hash:** after `pqV06SidecarBlock`, a verified TC sidecar is rebuilt as
  `TimeoutCert { round, signatures: tc_sigs, gap_number }` and held under
  `timeout_cert_hash` of that TC in the bounded in-memory certificate cache (64 entries, oldest
  first out), the same cache that holds a TC fetched by hash. A `SyncInfoRef` that names this
  hash resolves from it without a fetch. Before the fork the sidecar is verified and dropped only.
- The sidecar check is the inline check: `verify_tc` on the rebuilt TC, plus the slot binding
  of each signature to its bitmap slot.
- A sender sends the TC sidecar before the `SyncInfoRef` it belongs to. Receivers do not rely on
  this order: a reference that arrives first fetches its TC, and a later sidecar still completes it.

## 2. SyncInfo by Certificate Hash (`SyncInfoRef`)

After `pqV06SidecarBlock`, `SyncInfoRef` replaces inline QC and TC bodies (~454 KB with PQ
signatures) with compact references (~70 bytes):

```text
SyncInfoRef = rlp([highest_qc_round, highest_qc_hash, highest_tc_round, highest_tc_hash])
```

- `highest_qc_hash = quorum_cert_hash(&highest_qc)` (domain `"XDC-PQ-V06-QC-HASH-V1"`).
- `highest_tc_hash = timeout_cert_hash(&highest_tc)` (domain `"XDC-PQ-V06-TC-HASH-V1"`, or
  `B256::ZERO` when no TC exists). The hash is over the RLP of the TC with its signatures sorted
  in byte order, so the inline TC (arrival order) and the TC rebuilt from its sidecar (slot
  order) have one hash. A different signature set is a different hash.
- A receiver fetches by hash only a QC or TC it does not hold.
- Pre-fork nodes continue to originate and verify inline `SyncInfo` unchanged.

## 3. Bounded Certificate Fetch for Missing References

When a receiver sees a newer `SyncInfoRef` referencing a QC or TC hash it does not yet hold, it
issues a bounded fetch via `CertRefFetcher`:

- `GetCertByHash { request_id, kind, cert_hash }`
- `CertByHashMsg { request_id, kind, cert_hash, payload: Option<Bytes> }`
- Limits: `MAX_CERT_FETCH_BYTES = 1 MiB`, `MAX_INFLIGHT_CERT_FETCHES = 32`,
  `CERT_FETCH_TIMEOUT_TICKS = 4`, `MAX_CERT_FETCH_TICKS = 12` (one tick is one second).
- An answer that fits one `0xe5` frame is one message, `"XONECR06" || rlp([request_id, kind,
  cert_hash, payload])`. A larger one is sent as 2 to 8 messages:

```text
"XONECC06" || rlp([request_id, kind, cert_hash, index, count, payload])
```

- Every chunk but the last carries exactly 128 KiB; the last carries 1 byte to 128 KiB. A chunk
  outside these rules is `Malformed`. The hash is checked over the whole payload, after the last chunk.
- A chunk is held only for the open fetch of that peer with that `request_id`. With 4 fetches for
  each peer and 32 in all, partial certificates take at most 4 MiB for each peer and 32 MiB in all. A
  chunk that no open fetch asked for is dropped without a score: an honest slow peer sends the same.
- A changed `count`, or other bytes for an index already held, is `Malformed`: the chunks are dropped
  and the next peer is asked. The same chunk again is ignored.
- A new chunk starts the 4-tick wait again. The whole fetch ends after 12 ticks whatever arrives.
- The two certificate caches hold 64 certificates and 16 MiB each, oldest out first.
- The number of signatures that fits one frame, and the frames of 108 signatures (each signature
  with its ECDSA half):

| Scheme | One frame | Frames for 108 |
|---|---|---|
| ML-DSA-65 | 38 | 3 |
| ML-DSA-87 | 27 | 4 |
| SLH-DSA backup | 16 | 7 |
| leanXMSS `0x0016` | 56 | 2 |
| leanSig `0x0017` | 50 | 3 |

- **Upgrade rule:** there is no negotiation. A node without `XONECC06` cannot use a chunk and may
  score its sender; it could not receive so large a certificate before either. All nodes of a chain
  must run a build with chunks before a quorum needs more signatures than one frame holds (39 or more
  for ML-DSA-65, 17 or more for the backup family). Smaller answers keep their bytes, so mixed nodes
  work below that size.
- Deduplication: at most one in-flight fetch per `(kind, cert_hash)`.
- Shares of the 32 slots: a peer holds at most `MAX_CERT_FETCHES_PER_PEER = 4`, and all untrusted
  peers together hold at most 24. The other `RESERVED_CERT_FETCHES = 8` are only for trusted peers.
- A trusted peer is one whose node id the operator put in the static or trusted list; the RLPx
  handshake proves that id. The protocol does not tie a masternode address to a node id, so an operator
  lists the nodes of the masternodes. With no such peer the 8 slots stay empty and all peers share 24.
- A certificate that finds no free slot waits. The node remembers up to
  `MAX_NAMED_CERTS_PER_PEER = 8` certificates that each session named, and a free slot goes to the peer
  that was asked least recently, trusted peers first.
- Alternates: every peer that names a hash can be asked for it, also when its `SyncInfoRef` is a
  duplicate. The next one is asked when a fetch times out, or at once after an empty or bad answer.
  Trusted peers go first, then peers with fewer timeouts. Only a peer that was asked can answer;
  its answer is still used after the timeout while the certificate is missing.
- Rate: `MAX_SYNC_REFS_PER_PEER_PER_TICK = 32` references of one peer in one tick. More are dropped
  before the duplicate check, without a score, so a later copy is accepted.
- Pending references: 64 in total and 4 per peer. When the table is full, the peer that holds the most
  loses its oldest one.
- Scoring: after `MAX_SILENT_CERT_FETCHES = 16` timeouts in a row without any answer, each further
  timeout counts as `Useless`. An answer in time, an empty answer or a late answer ends the row. A
  request that did not leave our own queue does not count.
- Fail-closed validation: oversized payloads, unknown `request_id` / hash responses, or payloads
  whose hash does not match `cert_hash` are refused.
- Liveness: when no peer is left to ask, the certificate and the references that need it are dropped,
  and normal round-timeout recovery proceeds. If another peer names it within 6 ticks, it is fetched again.
