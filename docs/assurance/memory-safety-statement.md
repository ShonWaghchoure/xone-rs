# Memory safety of the shipped node

The project checks source rules and selected executions. No current check establishes
memory safety for every execution of the packaged `xone` binary. The owner has yet to
decide whether a whole-executable proof should be a project goal.

## What the checks establish

- The [binary entry point](../../bin/xone/src/main.rs) forbids unsafe Rust. The
  [workspace lint](../../Cargo.toml) also applies to crates that inherit it.
  The [fixture runner](../../ci/check-fixtures.sh) checks that the rule crates enforce
  their lints. This guarantee ends at the crate boundary.
- [Miri](README.md#miri) checks the Rust operations it interprets for undefined behavior.
  The job covers primitives unit tests and embedded snap vectors. Isolation excludes
  tests that open fixture files at runtime. The pinned interpreter also lacks an ARM
  instruction used by Keccak on Apple Silicon. The snap job targets x86-64 Linux.
- [Kani](../../ci/kani.sh) checks individual harnesses subject to their assumptions
  and bounds. [TLA+](../../verify/tla/) checks model properties such as fork choice
  and the commit pipeline. Both leave the final machine code outside their scope.
- [Fuzz targets](../../fuzz/fuzz_targets/), [EEST fixtures](../../conformance/eest/)
  and [Hive scenarios](../../.github/workflows/hive.yml) exercise particular inputs
  and behaviors. Coverage depends on the cases actually run. [Artifact qualification](README.md#packaged-bytes)
  connects recorded checks to specific packaged bytes by digest.

## What remains trusted

The executable depends on rustc, LLVM, the Rust standard library, dependency internals
and native libraries. The December [source audit](unsafe-ffi-audit.md) also identifies
two local packages with unsafe operations. Database code handles table deletion and
database identifiers in [MDBX](../../crates/xone-db/src/mdbx.rs) and maps files in
[segments](../../crates/xone-db/src/segments.rs). The [AVX2 Keccak implementation](../../crates/xone-keccak/src/avx2.rs)
uses processor intrinsics for four messages at a time.

For the 22 December 2026 snapshot, the [audit script](../../ci/unsafe-audit.sh) finds
412 package versions for `xone` on `x86_64-unknown-linux-gnu`. Of these, 340 remain when
Cargo follows only normal dependencies and excludes procedural macros. The other 72
carry the label `build only`, including 37 with unsafe tokens and five with an FFI flag.
For example, `alloy-rlp-derive` executes during compilation. Its generated code can
still run in the node. A package used in both trees stays in the normal group.
Cargo membership alone cannot show which functions survive linking or receive input.

## Input paths checked in source

An input label in the [audit](unsafe-ffi-audit.md) identifies one way external data
reaches a package. The label applies to the listed version only. It leaves open whether
any particular unsafe operation handles that data. Owner review is a separate decision.

For RPC, start with [the transport](../../crates/xone-rpc/src/transport.rs).
The dependency files below are relative to each package's source directory.
Use the versions in the audit when following these calls.

- **Connection.** `serve_http_tls` accepts a TCP connection through `tokio`.
  On Linux, `mio` calls `libc::accept4` in `src/sys/unix/tcp.rs` to receive the
  socket and peer address. Tokio wraps the resulting `mio::net::TcpStream` in
  `src/net/tcp/stream.rs`. Both plain and TLS connections reach the HTTP server
  through `hyper-util`'s `TokioIo` adapter in `src/rt/tokio.rs`.
- **TLS records.** [The TLS acceptor](../../crates/xone-rpc/src/tls.rs) calls
  `tokio-rustls`, whose `src/common/mod.rs` passes incoming records to `rustls`
  through `read_tls` and `process_new_packets`. [The shared TLS policy](../../crates/xone-tls/src/lib.rs)
  selects the AWS-LC provider. For TLS 1.3 with AES-256-GCM, `GcmMessageDecrypter`
  in `rustls` calls `aws-lc-rs`'s `TlsRecordOpeningKey::open_in_place`. The wrapper
  in `src/aead/unbound_key.rs` passes the record payload to the native
  `EVP_AEAD_CTX_open` function through `aws-lc-sys`.
- **Client certificates.** When the listener requires mutual TLS, `rustls` reads
  the client certificate bytes in `src/msgs/base.rs` and wraps them in
  `CertificateDer` from `rustls-pki-types` before verifying the chain.
- **HTTP request.** The HTTP/1 server in `hyper` calls
  `httparse::ParserConfig::parse_request_with_uninit_headers` in `src/proto/h1/role.rs`.
  It constructs an `http::Method` from the parsed method bytes. The RPC handler
  reads the method, URI and headers from the resulting `http::Request`.
- **Authorization.** With JWT authentication enabled, [the RPC policy](../../crates/xone-rpc/src/policy.rs)
  passes the encoded parts of the bearer token to `base64` through
  `URL_SAFE_NO_PAD.decode` in `decode_jwt`.
- **HTTP body.** Hyper wraps incoming chunks in `http-body` data frames
  (`src/body/incoming.rs`). The handler uses `http-body-util` to limit and collect
  the body, then converts the collected `bytes::Bytes` to a vector.
- **JSON.** [Rpc::serve](../../crates/xone-rpc/src/server.rs) parses the body with
  `serde_json::from_slice`. For a JSON object, `src/value/de.rs` reads subsequent
  keys as strings through `serde_core`'s `StringVisitor` in `src/de/impls.rs`.
  When reporting a parse error, `SliceRead::position_of_index` in `serde_json`'s
  `src/read.rs` uses `memchr` to locate newlines in the request.
- **Queued RPC jobs.** For an admitted single `net_peerCount` request,
  `Rpc::serve` selects the live pool and skips the inline handler. The job
  captures an `Arc` to the parsed JSON value. When the pool is available,
  `spawn_rpc_job` passes a boxed closure to `Sender::try_send` in
  `crossbeam-channel` 0.5.17. The 64-slot queue created by `start_named_pool`
  uses the array channel (`src/channel.rs`). On a successful send,
  `src/flavors/array.rs` writes the box into a slot. A worker receives the
  box and runs the job. The channel transports the closure without parsing
  the JSON. An inline call such as `eth_blockNumber` at cost C0 skips this queue.
- **Numeric request IDs.** For a single request with an unknown method,
  [Rpc::one_bytes](../../crates/xone-rpc/src/server.rs) copies the caller's
  numeric `id` into the error reply and calls `serde_json::to_vec`. In
  `serde_json`, `src/number.rs` selects the serializer for the parsed number.
  For `7`, `write_u64` in `src/ser.rs` calls `itoa::Buffer::format`. For
  `1.5`, which `valid_id` also accepts, `write_f64` calls
  `zmij::Buffer::format_finite`. Both formatters receive the numeric value
  after parsing. The audit lists a shortest Cargo path to `itoa` through
  `alloy-primitives`. The reply uses the same version through `serde_json`.
- **Block hash lookup.** For [eth_getBlockByHash](../../crates/xone-rpc/src/eth.rs),
  `selector` parses the first argument as a 32-byte hash. `block_of` passes
  it to [the node's block reader](../../crates/xone-node/src/services/rpc.rs),
  which looks up the header first. When the hash is outside the in-memory
  window and a store is attached, [HistInner::number_of](../../crates/xone-node/src/services/hist.rs)
  calls [StoreReader::number](../../crates/xone-sync/src/mdbx/mod.rs).
  The key in `HeaderNumbers` is the hash itself.
  On an overlay miss, [Tx::base_get_in](../../crates/xone-db/src/mdbx.rs)
  uses an ordinary lookup because this table does not use duplicate keys.
  In `libmdbx` 0.6.6, `Transaction::get` in `src/transaction.rs` passes the
  key pointer and length in an `MDBX_val` to `ffi::mdbx_get`. The manifest
  names `mdbx-sys` 13.11.0 as `ffi`. Its `src/lib.rs` includes generated
  bindings from `OUT_DIR`, outside the audit's Rust source count.
- **Call data.** For `eth_call`, [call_request](../../crates/xone-rpc/src/eth.rs)
  passes the first argument to [call_args::parse_at](../../crates/xone-rpc/src/call_args.rs).
  For an `input` of `"0xab"`, the `bytes` helper strips the prefix, checks the
  length and hex digits, and passes `"ab"` to `alloy_primitives::hex::decode`.
  The `alloy-primitives` manifest names `const-hex` as `hex`, and `src/lib.rs`
  re-exports it.
- **WebSocket upgrade.** On a standalone listener with compression disabled,
  `serve_ws_tls` calls `tokio_tungstenite::accept_hdr_async_with_config`.
  In `tungstenite` 0.30.0, `src/handshake/server.rs` builds the response
  before invoking the RPC callback. For a 24-byte `Sec-WebSocket-Key`,
  `is_valid_sec_websocket_key` calls `data_encoding::BASE64.decode` and
  checks that the result is 16 bytes long.
- **WebSocket reply.** Both `create_parts` in that server and the HTTP
  upgrade path in `finish_ws_upgrade` pass the original header bytes to
  `derive_accept_key` in `tungstenite`'s `src/handshake/mod.rs`. It feeds
  those bytes to `sha1` and uses `data-encoding` to encode the digest.
  In `sha1` 0.11.0, `src/lib.rs` uses the `buffer_fixed!` macro from
  `digest` 0.11.3. Its `Update` implementation in `src/buffer_macros/fixed.rs`
  passes the bytes to `BlockBuffer::digest_blocks` in `block-buffer` 0.12.1.
  The audit lists a shorter dependency path to that version through `sha3`.
- **WebSocket RPC.** The transport uses `StreamExt::next` from `futures-util` to
  receive `tungstenite` text and binary messages from `tokio_tungstenite::WebSocketStream`
  before forwarding the text to the RPC handler.

The Linux target selects packages. The audit then counts all Rust source files
under each package's `src/` and any top-level `build.rs`. For example, the
11,254 `unsafe` tokens in `aws-lc-sys` 0.47.0 include bindings for several
platforms. The file `src/x86_64_unknown_linux_gnu_crypto.rs` accounts for 846.
The count excludes the native library and the build script in `builder/main.rs`.

### Other network and execution inputs

- **Beacon header roots.** With `--beacon.light`, [the follower](../../crates/xone-node/src/services/beacon_follow.rs)
  passes the finality endpoint's `data` to [Store::apply_finality_update](../../crates/xone-sync/src/beacon_light.rs)
  when it can select a fork version. In `verify_finality_update`, the finality
  branch check uses `BeaconHeader::hash_tree_root` on the finalized header.
  The `sha` helper feeds the decoded parent root and state root to
  `sha2` 0.10.9 as two 32-byte updates. In `digest` 0.10.7,
  `CoreWrapper::update` calls `digest_blocks` in `block-buffer` 0.10.4.
  Its 64-byte buffer is a `GenericArray` from `generic-array` 0.14.9.
  The second update takes a mutable slice of the buffer containing the
  parent root, fills the other half and passes the block to the hash core.
- **Beacon committee signatures.** After the finality branch check,
  `json::aggregate` decodes `sync_committee_signature` into 96 bytes.
  Once the participation and committee key checks pass, `verify_sync_aggregate`
  calls `blst::min_pk::Signature::from_bytes` in `blst` 0.3.17. For a
  compressed signature, `Signature::deserialize` in `src/lib.rs` passes a
  pointer to these bytes to the native `blst_p2_deserialize` function.
  The audit counts Rust source tokens and excludes the native implementation.
- **Discovery sessions.** When [`start_discv5`](../../crates/xone-node/src/services/net.rs)
  starts discovery, an incoming `Message` packet that passes receive checks
  reaches `process_inbound_packet` in `discv5` 0.12.0 (`src/handler/mod.rs`).
  It pairs the UDP source address with the packet's source node ID in a
  `NodeAddress`. Before decrypting the message, `handle_message` looks up this
  key with `LruTimeCache::get_mut` (`src/lru_time_cache.rs`). Even a cache miss
  calls `LinkedHashMap::raw_entry_mut().from_key` in `hashlink` 0.12.2.
  Its `hash_key` uses the default builder from `hashbrown` 0.17.1, which
  forwards the key fields to `foldhash` 0.2.0 through `fast::RandomState`
  (`src/hasher.rs` in `hashbrown`). The map passes the resulting hash and a
  key comparison to `hashbrown::HashTable::find_entry`.
- **Discovery pings.** In `discv5` 0.12.0, `handle_auth_message` reports
  an incoming session after checking the challenge response and node record.
  In `src/service.rs`, `inject_session_established` requires a contactable
  address and takes the node ID from that record. When the routing table
  inserts a new peer, `connection_updated` schedules its ID in `peers_to_ping`.
  For an ID without a timer, `HashSetDelay::insert_at` in `delay_map` 0.4.1
  passes a copy of the ID to `tokio_util::time::DelayQueue::insert`.
  In `tokio-util` 0.7.20 (`src/time/delay_queue.rs`), `insert_at` wraps
  the ID and deadline in a `Data` entry. `SlabStorage::insert` stores that
  entry through `Slab::insert` in `slab` 0.4.12. An existing timer only resets.
- **Discovery logs.** For a contactable peer, `inject_session_established`
  in `discv5` 0.12.0 emits a debug event with the node ID and socket address
  before calling `connection_updated`. When enabled, `debug!` in `tracing`
  0.1.44 wraps both fields for display. `Event::dispatch` in `tracing-core`
  0.1.36 passes the event to the subscriber. The [node subscriber](../../crates/xone-node/src/observe/logs.rs)
  uses `tracing-subscriber` 0.3.23, where `Layered::event` calls the layers.
  On Linux, the [journal option](../../bin/xone/src/flags.rs) also requires
  a working journal socket and a filter that admits this event. For example,
  `--log.journald --log.journald.filter debug` admits it. The default journal
  filter is `warn`. In `tracing-journald` 0.3.2, `Layer::on_event` records
  the fields through `EventVisitor` before attempting to send the formatted
  record. These fields describe the peer and contain no packet payload.
- **Peer frames.** [decode_frame](../../crates/xone-net/src/rlpx.rs) uses the `snap`
  crate to check the decompressed length and expand Snappy-compressed peer messages.
  The crate name here refers to compression.
- **Transactions and blocks.** [decode_rules](../../crates/xone-executor/src/tx.rs)
  uses `alloy-rlp` to decode typed transaction payloads. [Header::decode_layout](../../crates/xone-primitives/src/header.rs)
  and the [snap message codec](../../crates/xone-snap/src/codec.rs) also use it for incoming fields.
- **Snap proofs.** [Range verification](../../crates/xone-snap/src/proof.rs) decodes
  proof nodes with `alloy-trie` and reconstructs the root with its `HashBuilder`.
- **Snap account keys.** Consider an `AccountRange` reply with one valid account,
  an empty proof and a request origin of zero. The [snap client](../../crates/xone-snap/src/client.rs)
  passes the peer's 32-byte account hash from `commit_account_range` to `verify_range`.
  Before comparing roots, the verifier unpacks the key into 64 nibbles, calls
  `add_leaf` and asks for the root. In `alloy-trie` 0.9.9, `HashBuilder::update`
  encodes the lone leaf through `LeafNodeRef::rlp` in `src/nodes/leaf.rs`.
  The encoder calls `encode_path_leaf` in `src/nodes/mod.rs`. It puts `0x20`
  and the 32 key bytes in a 36-byte buffer and passes it with length 33 to
  `SmallVec::from_buf_and_len` in `smallvec` 1.16.5. That constructor checks
  the length against the buffer capacity before calling its unchecked variant.
- **Compressed state chunks.** When a peer supplies a nonempty `xpre/3` reply
  with the requested ID, [the downloader](../../crates/xone-snap/src/chunksync.rs)
  calls `check`, then [StateChunks::open](../../crates/xone-snap/src/chunks.rs).
  It bounds the payload and requires a declared output size of 1 byte to 8 MiB.
  For a Zstandard frame, it passes the peer's payload and that size to
  `zstd::bulk::decompress`. A frame that fits reaches the same
  `zstd-safe` and `zstd-sys` call described under **Frozen frames** below.
  The client checks the actual length and content hash after decompression.
- **EVM execution.** [Code::analyse](../../crates/xone-evm/src/code.rs) passes deployed
  bytes to `revm-bytecode`. The [frame instruction handlers](../../crates/xone-evm/src/frame_ops.rs)
  call `revm-interpreter` for operations including `CALL` and `SSTORE`. When the node
  selects the [evm2 backend](../../crates/xone-evm/src/evm2_engine.rs), `attempt` passes
  the transaction to `evm2` for execution.

### State changes from blocks

- **Keys and values.** [The block store](../../crates/xone-sync/src/mdbx/mod.rs)
  writes nonzero storage values as 32 big-endian bytes in `write_diff_keys`.
  The `U256` alias in `alloy-primitives` uses `ruint`'s `to_be_bytes`
  (`src/bytes.rs`). When [the state provider](../../crates/xone-state/src/provider.rs)
  applies a written diff, [StateDiff::key_hashes](../../crates/xone-state/src/changeset.rs)
  passes account addresses and slot keys to `alloy_primitives::keccak256`.
- **Shared snapshots.** [CowFlat](../../crates/xone-state/src/flat.rs) can write
  directly to its base. When a snapshot shares the base and the delta is within
  its size limit, it instead inserts account or storage rows into an `imbl::OrdMap`.
  In `imbl`, `src/ord/map.rs` calls the B-tree insertion code in
  `src/nodes/btree.rs`. That code uses `archery::SharedPointer::make_mut` to
  obtain a writable node. A new key in a leaf with room goes into
  `imbl-sized-chunks` via `Chunk::insert` in `src/sized_chunk/mod.rs`.
- **Trie nodes.** [Trie::set](../../crates/xone-state/src/mpt.rs) splits the
  hashed key into nibbles with `nybbles::Nibbles::unpack`, re-exported by
  `alloy-trie`. With batched hashing enabled, `seal_children` passes encoded
  child nodes of at least 32 bytes to [xone-keccak](../../crates/xone-keccak/src/lib.rs)
  through `keccak256_many`. Shorter encodings stay inline.

The Cargo path through `imbl` also lists `wide`, `safe_arch` and `bytemuck`.
In `imbl` 7.0.2 the use of `wide::u8x16` is in the hash trie
(`src/nodes/hamt.rs`). The ordered map trace above leaves all three
packages unclassified.

### File inputs

These paths start with an operator-supplied archive or a file in the local data
directory. Their presence in the audit does not imply direct access from a peer.

- **Block import.** [The CLI](../../bin/xone/src/cmd/mod.rs) calls
  [`open_block_file`](../../crates/xone-sync/src/archive.rs). When the first two
  bytes identify gzip, `open_spooled_in` uses `flate2::read::MultiGzDecoder` to
  expand the archive into a temporary file. In the audited Linux build, `flate2`
  uses `miniz_oxide` for decompression. The `flate2` reader in `src/crc.rs` feeds
  decompressed bytes to `crc32fast::Hasher` before the importer decodes blocks.
- **Segment reads.** [The segment reader](../../crates/xone-db/src/segments.rs)
  in `xone-db` can map a closed chunk through `memmap2::Mmap::map`. Both mapped
  reads and ordinary file reads reach `read_from`, which checks frame bounds and
  CRC32C before decompressing a frozen frame.
- **Frozen frames.** [`unwrap_zstd`](../../crates/xone-db/src/segments/freeze.rs)
  bounds the declared output length and passes the remaining payload to `zstd`,
  with a dictionary when the segment supplies one. Both paths use
  `Decompressor::decompress_to_buffer` in `src/bulk/decompressor.rs`.
  The `zstd-safe` wrapper calls `ZSTD_decompressDCtx` through `zstd-sys`.
  The audit counts `unsafe` tokens in Rust sources, including bindings. Its
  count excludes the native Zstandard implementation.

### Operator inputs

- **Command line.** [The CLI](../../bin/xone/src/main.rs) normalises the process
  arguments and passes them to `try_get_matches_from`. In `clap_builder`,
  `src/builder/command.rs` constructs `clap_lex::RawArgs` from those arguments.
  For `completions`, [the flag handler](../../bin/xone/src/flags.rs) maps
  `bash`, `zsh` or `fish` to a `clap_complete::Shell` and rejects other values.
  Only the selected enum reaches `clap_complete::generate` as the shell choice.
- **CLI diagnostics.** For an unknown option such as `--audit-é`, `run` calls
  `clap_builder`'s `Error::exit`. The error includes the option name.
  `Colorizer::print` writes the formatted message to standard error through
  `anstream::AutoStream` 1.0.0. Flags handled by `unsupported_geth_xdc`
  instead use the CLI's own diagnostic.
  - With automatic color selection, `choice` in `anstream`'s `src/auto.rs`
    calls `anstyle_query::no_color` in `anstyle-query` 1.1.5. It reads the
    operator's `NO_COLOR` environment variable. A nonempty value selects
    `StripStream`. This query receives no argument text.
  - With color disabled, `StripStream::write_all` passes the message bytes
    to `StripBytes::strip_next`. In `src/adapter/strip.rs`, `next_bytes`
    passes the leading byte of `é` to `anstyle-parse` 1.0.0 through
    `state_change`. The resulting UTF-8 state sends both bytes of `é` to
    `utf8parse::Parser::advance` in `utf8parse` 0.2.2. ASCII option names
    need no UTF-8 decoding. The Linux color passthrough skips this strip step.
- **Configuration file.** [Config::from_file](../../crates/xone-node/src/config.rs)
  reads text and passes it to `Config::from_toml`. The `toml` crate constructs a
  `toml_parser::Source` in `src/de/parser/detable.rs` and lexes it in
  `src/de/parser/mod.rs`. In `toml_parser`, `src/parser/document.rs` wraps the
  tokens in a `winnow::stream::TokenSlice` and consumes them with `next_token`.
- **Data directory.** [Node startup](../../crates/xone-node/src/services/mod.rs)
  gives the configured data directory to the [disk guard](../../crates/xone-node/src/diskguard.rs).
  Its free-space probe passes the path to `rustix::fs::statvfs`. On the Linux
  raw backend, `src/backend/linux_raw/fs/syscalls.rs` calls `statfs` and translates
  the result. This probe takes a path and reads filesystem statistics. It does
  not parse block files.

### Remaining work

Normal dependencies without a label remain unclassified. Other indirect dependencies
and PQ verifier paths still need review. On a dependency change, [refresh the audit](README.md#unsafe-and-ffi-audit),
check these paths against the new source and preserve only review decisions that still apply.
