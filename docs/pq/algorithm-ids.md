# Algorithm ids and domain tags

`xone_primitives::crypto::AlgorithmId` has a stable `u16` representation. The [`AlgorithmId::from_id` parser](../../crates/xone-primitives/src/crypto.rs) accepts only `1`. In the table, "reserved, refused" describes that parser. Devnet verifiers use the scheme registry and the fork rules for the selected chain.

Every signature row below is one row of `xone_primitives::pq_scheme::SCHEMES` (sizes, state, account use, devnet verify gas). `RESERVED_PQ`, `pq_sizes`, the transaction account rule and the devnet verifiers read that table; see [scheme-registry.md](scheme-registry.md).

| Id | Scheme | Status | Source |
|---|---|---|---|
| `0` | none | invalid | |
| `1` | secp256k1 ECDSA, recoverable, over a Keccak-256 digest | **active** | SEC 2; geth `crypto.Ecrecover` |
| `2` | ML-DSA-65 | reserved, refused (`CryptoError::Reserved`) | FIPS 204, security category 3; NIST IR 8547 Table 3. The hybrid path signs the whole preimage (pure ML-DSA, option A): [hybrid.md](hybrid.md#digest-category-decision-record) |
| `3` | ML-DSA-87 | reserved, refused | FIPS 204, category 5; IR 8547 Table 3. The hybrid path signs the whole preimage, as id `2` |
| `4` | SLH-DSA-SHA2-128s | reserved, refused | FIPS 205 section 11 (SHA2 set), category 1; IR 8547 Table 3. Same sizes as the SHAKE set (32 B public key, 7,856 B signature) |
| `5` | ML-KEM-768 | reserved, refused; no consumer (a KEM is a key-establishment scheme, not a signature; TLS and the lab RLPx design name it by group code point, and the keystore refuses it) | FIPS 203, category 3; IR 8547 Table 5 |
| `6` | `leanXMSS-Keccak256-2L16` | reserved, refused; stateful; not storable in the PQ keystore | pins below |
| `7` | unassigned | refused (`UnknownAlgorithm`); a lab-only keystore tag (below) | |
| `8` | ML-DSA-44 | reserved, refused | FIPS 204, category 2; IR 8547 Table 3. The hybrid path signs the whole preimage, as id `2` |
| `9` | Falcon-512 | reserved, refused | NIST round 3 Falcon specification, category 1 (SHAKE256 hash-to-point; FIPS 206 is not final). Key `0x09` header and 512 14-bit coefficients (897 B); signature `0x29` header, 40-byte salt and compressed `s2` zero-padded to 625 B (666 B) |
| `10` | Falcon-1024 | reserved, refused | NIST round 3 Falcon specification, category 5 (SHAKE256 hash-to-point; FIPS 206 is not final). Key `0x0a` header and 1,024 14-bit coefficients (1,793 B); signature `0x2a` header, 40-byte salt and compressed `s2` zero-padded to 1,239 B (1,280 B) |
| `11` | SLH-DSA-SHA2-128f | reserved, refused | FIPS 205 section 11 (SHA2 set), category 1; 32 B key, 17,088 B signature |
| `12` | SLH-DSA-SHA2-192s | reserved, refused | FIPS 205 section 11, category 3; 48 B key, 16,224 B signature |
| `13` | SLH-DSA-SHA2-192f | reserved, refused | FIPS 205 section 11, category 3; 48 B key, 35,664 B signature |
| `14` | SLH-DSA-SHA2-256s | reserved, refused | FIPS 205 section 11, category 5; 64 B key, 29,792 B signature |
| `15` | SLH-DSA-SHA2-256f | reserved, refused | FIPS 205 section 11, category 5; 64 B key, 49,856 B signature |
| `16` | SLH-DSA-SHAKE-128s | reserved, refused | FIPS 205 section 11.1 (SHAKE set), category 1; 32 B key, 7,856 B signature |
| `17` | SLH-DSA-SHAKE-128f | reserved, refused | FIPS 205 section 11.1, category 1; 32 B key, 17,088 B signature |
| `18` | SLH-DSA-SHAKE-192s | reserved, refused | FIPS 205 section 11.1, category 3; 48 B key, 16,224 B signature |
| `19` | SLH-DSA-SHAKE-192f | reserved, refused | FIPS 205 section 11.1, category 3; 48 B key, 35,664 B signature |
| `20` | SLH-DSA-SHAKE-256s | reserved, refused | FIPS 205 section 11.1, category 5; 64 B key, 29,792 B signature |
| `21` | SLH-DSA-SHAKE-256f | reserved, refused | FIPS 205 section 11.1, category 5; 64 B key, 49,856 B signature |
| `22` | `leanXMSS-Keccak256-160` | reserved, refused; stateful; `SCHEMES` row, `0x0101` and `PQRegistry` accept it on the PQ devnets | pins below |
| `23` | `leanSig-Poseidon1-KoalaBear-B8D46` | reserved, refused by `AlgorithmId::from_id`. Stateful. Devnet verification starts at `pqLeanSigV06Block` | leanSig `c08a3bae`, [activation record](v06-activation-record.md) |
| `24..=0xEFFF` | unassigned | refused (`UnknownAlgorithm`) | |

Ids `10` to `21` were added on top of the table of `pq_scheme.rs`. Each set of FIPS 205 has one id; ids `11` to `15` are the SHA2 sets and `16` to `21` the SHAKE sets, the small ("s") before the fast ("f") set at each category. No wire or consensus byte uses any of them.

### Precompile and EIP-7932 map of the qualified SLH-DSA sets

Ids `4`, `16`, `18`, `20` and `21` have NIST ACVP vectors, measured devnet gas (except `4`, see [precompile-lab.md](precompile-lab.md) section 9) and type `0x50` tests on revm and evm2. Every one stays reserved and refused by `AlgorithmId::from_id`, and `never_active` stays the rule of every default and release build.

| Id | Set | Precompile address (`pq-devnet`) | Type `0x50` and `PqAggregate` | EIP-7932 |
|---|---|---|---|---|
| `4` | SLH-DSA-SHA2-128s | `0x0115` takes `pk ++ sig ++ msg` for any message length. See `pqBlock` in the [QNet schedule](README.md#qnet-schedule) and the [gas table](precompile-devnet.md) | yes | no algorithm type |
| `16` | SLH-DSA-SHAKE-128s | none | yes | no algorithm type |
| `18` | SLH-DSA-SHAKE-192s | none | yes | no algorithm type |
| `20` | SLH-DSA-SHAKE-256s | none | yes | no algorithm type |
| `21` | SLH-DSA-SHAKE-256f | none | yes | no algorithm type |

- `0x0115` verifies the SHA2 set only. An SLH-DSA-SHAKE-128s key and signature of the same sizes give 0 there.
- The candidate address `0x0102` (`pk ++ msg ++ sig` with a 32-byte message, SHA2-128s) is a lab row only (`labs/pq/src/precompile.rs`). No network row executes it (`crates/xone-evm/tests/pq_address_reservations.rs`).
- A SHAKE set gets an address only with its own decision and activation row. Until then a contract reaches it through a type `0x50` transaction or a `PqAggregate` bundle.
- EIP-7932 (Draft, read 13 Dec 2026) gives each signature algorithm a one-byte type below `0x7F`, defined by a separate EIP. No such EIP defines an SLH-DSA type, so no id here maps to one. The xOne ids are `u16` and are not EIP-7932 types. If a type is defined, its signature container is `type || signature || public key` (`1 + signature + key` bytes: 7,889, 7,889, 16,273, 29,857 and 49,921) and its gas over secp256k1 is the verify gas of the row minus 3,000.

Test: `the_qualified_slh_dsa_sets_map_to_0x0115_or_to_no_address` in `crates/xone-evm/tests/pq_registry_aggregate.rs`.

`0x0006` (`leanXMSS-Keccak256-2L16`) is an xOne-local reserved id, not an EIP-7932 algorithm type. It is bound to one exact variant: the Keccak-256 leanXMSS of EthLib and leanVM (Ethereum Keccak padding, not SHA3-256; two layers of height 16 over WOTS+C, 32-byte public key, 2,404-byte signature, 32-byte message, lifetime 2^32). This is not the Poseidon-based XMSS in leanSpec. The pins, immutable, are EthLib commit `c4474ed4`, the specification note `doc/lean_xmss/main.tex` at leanVM commit `4af2cddd`, and leanVM commit `351f7ae4` (bindings 0.19.0, the pq-devnet-1 pin) until a pq-devnet-2 pin is published. The id is provisional until a hard fork activates it. A re-pin is recorded in a dated note and is allowed only while no wire or consensus byte uses the id. Once any wire or consensus byte uses it, the id is frozen; a different hash, parameter set or encoding gets a new id.

`0x0006` is the older leanXMSS profile. The 144-bit one-tree profile (one tree of 2^32 leaves, 36-byte public key, 1,894-byte signature, fixed 36-byte message, leanVM `c61a17c4`) is a different scheme with different sizes. It has no row here and `0x0006` is not changed to it, because the pins above are immutable and the PQ registry reads the sizes of a stored key by id. A lab-only library crate (`xone-pq-profile`, an off-by-default lab feature, off in every default and release build) carries the 144-bit profile; its sizes come from the `lean_xmss` library constants. The lab keystore row of `xone-signer` tags a key of this profile with the value `0x0007`. That value is a lab-local keystore tag. It is **not** reserved in this registry: it is not in `pq_sizes`, `RESERVED_PQ` or the PQ registry, no wire or consensus byte uses it, the table above still lists `7` as unassigned, and a registry id for the 144-bit profile needs a separate decision.

The 160-bit leanXMSS profile is in the same lab crate as a second pinned library, `lean_xmss_160`. It is the `lean_xmss` package of [leanVM’s 160-bit change](https://github.com/leanEthereum/leanVM/pull/1182) (branch `160b-signatures`, commit `54f18e6c379882accaf408ae15d856dd1ff3f428`). That PR merged on 15 Dec 2026 (20:42 IST) as `f8e8dad18eee9f80a6f8db914330e2791a1de0e0` (head `1c463adf`); its `lean_xmss` diff from `54f18e6c` is secret wiping and a `hash_secret` refactor, and its known-answer files are byte-identical (`conformance/pq-sig/leanxmss160/`). Since 15 Dec 2026 the crate is taken from the fork commit `0f4c99b4` (`AnilChinchawaleXDC/leanVM`, `xmss-parallel-keygen`): `54f18e6c` plus a parallel key build, with the same parameters, signature and verifier (`docs/pq/leanxmss160-parallel-keygen-2026-12-15.md`). Its parameters:

- n = 20 field elements, a 20-element public parameter, and a 40-byte message
- w = 2, so a chain length of 4; v = 80 chains; target sum 160
- one tree of 2^32 leaves
- 40-byte public key and 2,264-byte signature (to_bytes, with the 4-byte leaf index)
- context `leanXMSS:h32w4T160`

The profile signs the fixed 36-byte profile message with four zero bytes appended, which makes the 40-byte message. The chainspec pair is `ecdsa+leanxmss160`. Its registry id is `0x0016` (22): `SCHEMES` has the row, and the `0x0101` precompile and `PQRegistry` accept it. The lab keystore row of `xone-signer` uses the same value.

This is a public draft, not a finished parameter set, and no independent audit of the implementation was found. A classical bound is proved in the random-oracle model; a quantum bound is conjectured by the authors. Do not treat a reserved id as a stability claim. Open issues `ethereum/consensus-specs#5840` and `leanEthereum/leanVM#787` record that leanVM aggregate proofs do not bind the leaf index.

Rename note, 4 Dec 2026: id `0x0004` was reserved as SLH-DSA-SHA2-128s and was renamed SLH-DSA-SHAKE-128s (same sizes, category 1). Nothing on the wire used either name.

Rename note, 7 Dec 2026: id `0x0004` is SLH-DSA-SHA2-128s again, in every place it appears, code included (`crypto.rs`, the PQ keystore name, the lab key tool and the fuzz target). Reason: BEP-736, EIP-8800 and Bor all use SHA2-128s, nothing on the wire uses the id, and a precompile at the Bor address (`0x0115`) must verify the same scheme as the id. **Keystores written between 4 and 7 Dec 2026 for id 4 carry the name `SLH-DSA-SHAKE-128s`. They are refused (`algorithm id and name disagree`), so a SHAKE secret is never read as a SHA2 key. Their keys must be made again.** No other id changes.

Rules:
- A verifier takes the algorithm from the tag on `Signature` and `PublicKey`, never from the byte length. A 3,309-byte payload is not ML-DSA-65 by length alone.
- `Verifier::recover` is for recoverable schemes only, which today means secp256k1. `PqVerifier(ctx, msg, key, sig)` is the single interface for non-recoverable schemes: it checks against a key that is already registered. For secp256k1 the key is the 20-byte address, and the hybrid verifier does `recover` plus an address comparison, so no secp256k1 byte changes.
- `Domain::tag()` gives each signature use a unique ASCII tag of at most 255 bytes, ready to be the FIPS 204 context string. secp256k1 ignores it.
- An id moves from reserved to active only with a hard fork. Until then `AlgorithmId::from_id` refuses it in every build.
- Signing variant. A production signer for ids `2`, `3` and `4` uses the hedged variant: the signature takes fresh randomness (`rnd`) from the operating system CSPRNG or from the HSM; no approved RBG is required. The deterministic variant is for known-answer tests and test vectors only. One SLH-DSA key signs in one variant only (FIPS 205 section 9.1). A verifier accepts both variants, because the verification algorithm is the same (FIPS 204 section 3.4). A KMS or HSM signer makes `rnd` inside the module (FIPS 204 section 5.4). Sources: FIPS 204 sections 3.4 and 5.4, FIPS 205 sections 9.1 and 9.2, BSI TR-02102-1 section 5.3.4 (ML-DSA and SLH-DSA "in the hedged-variant"). The lab tool `pqkey` signs hedged and a unit test checks it.
- Retiring an id is also a governed fork. The fork row carries a per-id enable set, and a disabled id is refused at admission and at execution. Accounts still registered under a retired id are frozen at the retirement height, so owners rotate with mode 3 before it; see the freeze rule in [pq-tx-type.md](pq-tx-type.md) section 3.2.
- An id of a stateful scheme is not storable in the PQ keystore; an implementation that cannot enforce one use per leaf must not hold such a key.

## Hash-choice review (2026-11-27, updated 4 Dec 2026)

Each reserved id was checked against Ethereum PQAI #1 ([standards.md](standards.md) section 9), which recommends the Keccak-f[1600] family and warns that SHA2-256 needs extra care.

| Id | Hash inside | Finding |
|---|---|---|
| `1` | Keccak-256 digest | aligned |
| `2`, `3` ML-DSA-65/87 | SHAKE128/SHAKE256 (FIPS 204) | aligned |
| `4` SLH-DSA-SHA2-128s | SHA-256 (FIPS 205 section 11) | **not Keccak-family**, accepted on 7 Dec 2026 for interop with BEP-736, EIP-8800 and Bor. The cost lab (`lab-results-2026-11-11.md`) measured the SHAKE set, so its SLH-DSA rows are not this scheme. Sizes are the same (32 B public key, 7,856 B signature, category 1) |
| `5` ML-KEM-768 | SHA3-256, SHA3-512, SHAKE (FIPS 203) | aligned with the Keccak family (SHA3 padding) |
| `6` `leanXMSS-Keccak256-2L16` | Keccak-256 (Ethereum padding), truncated to 16 bytes | aligned |

## Constant time and side channels

No constant-time or side-channel test was run on these reserved schemes by this work. The reserved ids are refused in every shipping build (`from_id`, `never_active`); the lab crates that implement them do not enter the shipping binary (`labs/pq/tests/no_ship.rs`). Claims in upstream READMEs are recorded in [implementations.md](implementations.md) and are not evidence that this tree was tested. leanXMSS has no independent audit found (see above). A reduced dudect-style harness exists for four libraries (`labs/pq/tests/timing_dudect.rs`); no full-n result is recorded yet. See [cost-lab-plan.md](cost-lab-plan.md).

## White paper v0.6 consensus scheme `0x0017` (leanSig)

Owner decision 24 Dec 2026: option A of `docs/plans/pq/leansig-v06-migration-plan.md`. leanSig is
added as `0x0017` beside `0x0006` and `0x0016`; existing ids keep their exact meaning.

| Item | Value |
|---|---|
| Instance | leanSig `SIGAbortingTargetSumLifetime32Dim46Base8`, module `lifetime_2_to_the_32`, at leanSig commit `c08a3bae74b0d85379cab72dcbefa4091546ecbb` ("Devnet 4"); same as leanSpec `657c740f` `PROD_CONFIG` |
| Hash | **Poseidon1** over KoalaBear (`p = 2^31 - 2^24 + 1`), widths 16 and 24; SHAKE PRF for secret derivation. The white paper v0.6 text says Poseidon2: upstream replaced Poseidon2 with Poseidon1 at `82db5278` (17 Mar 2026), before this instance first appeared (`a7bf5a31`), so a Poseidon2 build would match no upstream implementation or vector |
| Parameters | base 8 (chain length 8), dimension 46, target sum 200, `Z = 8`, `Q = 127`, tree height `2^32` (top tree and `2^16` bottom trees of height 16) |
| Public key | 52 bytes: leanSig SSZ, `root` (8 KoalaBear elements) then `parameter` (5), each a 4-byte little-endian canonical `u32` |
| Signature (xOne wire) | 2,540 bytes: `leaf_le4` (the leaf as a 4-byte little-endian `u32`) then the 2,536-byte leanSig SSZ signature (leanSpec `SIGNATURE_LENGTH_BYTES`): 32 co-path nodes, 7-element randomness, 46 chain ends; SSZ offsets 36, 1,064 and 4 are fixed. Every byte string must re-encode to itself |
| Message | exactly 32 bytes. A v0.6 consensus message is `keccak256("XDPoS-PQ-consensus/v1" || chain_id_be8 || msgType || hash_32)`; a registry proof of possession signs the 32-byte registry digest |
| Leaves | `0` is the proof of possession; consensus leaf `1 + 4 x (round - activationRound) + msgType`, `seal 0, vote 1, timeout 2, epoch attestation 3` (`spec/pq/vectors/leaf_rule_v06.tsv`) |
| Activation | From `pqLeanSigV06Block`, `0x0101` verifies `0x0017` and the replacement `PQRegistry` runtime at `0x009b` checks leaf 0 for that scheme. This requires `pqVerifyExtendedBlock` at or before the switch. See the [QNet schedule](README.md#qnet-schedule) for chain 5051 and the [activation record](v06-activation-record.md) for the checks on 5051 and 5150. Disabled on chains 50 and 51 and in Ethereum mode. |
| Code and vectors | `crates/xone-evm/src/pq_leansig.rs` (feature `pq-devnet`); upstream vectors `crates/xone-evm/tests/vectors/leansig_0017.json` from `labs/pq/leansig-vectors`, verified by leanSpec as a second implementation |
| Audit | none. Upstream says leanSig "is not audited and is not meant to be used in production". Devnet only |

## White paper v0.6 as written: scheme `0x0018` (leanSig over Poseidon2)

`0x0017` above is the upstream Poseidon1 instance and stays unchanged (live devnets run
it). `0x0018` is the paper's literal parameter set, added beside it.

| Item | Value |
|---|---|
| Instance | the `lifetime_2_to_the_32` type alias of leanSig `a7bf5a31` (`PoseidonTweakHash<5,8,2,9,46>`, `AbortingHypercubeMessageHash<5,7,8,46,8,8,127,2,9>`, `TargetSumEncoding<_,200>`, `ShakePRFtoF<8,7>`, `LOG_LIFETIME` 32), built from leanSig `f47734844ed1a125d2eb22e693132701893ab400`, the last upstream commit over Poseidon2. That commit pins Plonky3 `d421e32d3821174ae1f7e528d4bb92b7b18ab295` |
| Hash | **Poseidon2** over KoalaBear, widths 16 and 24, leanSig's Poseidon2 sponge (additive, capacity last) and chain-hash input order (`parameter, tweak, hash`). `82db5278` changed all three, so no `0x0017` signature verifies as `0x0018` |
| Parameters, sizes, wire, message | as `0x0017`: base 8, dimension 46, target sum 200, `Z = 8`, `Q = 127`, tree height `2^32`; 52-byte key, 2,540-byte signature (`leaf_le4 || SSZ`), 32-byte message, same consensus message |
| Leaves | the paper rule `leaf = (round - activationRound) * 3 + msgType`, `seal 0, vote 1, timeout 2`. Leaf `0` stays the proof of possession, so it is never a consensus leaf: the key does not seal at its activation round. No epoch-attestation slot |
| Key from seed | `key_gen(ChaCha20Rng::from_seed(seed) [rand_chacha 0.9], first, last - first + 1)` |
| Activation | chain spec row `pqLeanSigP2Block` (needs `pqLeanSigV06Block` at or before it): `0x0101` verifies `0x0018` (50,000 placeholder base gas plus 6 per word, like `0x0017`) and `PQRegistry` is replaced in place by `PQRegistry.leansig-p2.bin-runtime`, whose leaf-0 check covers `0x0018`. It opens the window to register `0x0018` keys. `Never` on every built-in network. Consensus switches from `0x0017` to `0x0018` at the first epoch-switch block at or above `pqLeanSigP2ConsensusBlock` (`spec/consensus/pq-v06-params.md` section 7.1) |
| Code and vectors | `crates/xone-evm/src/pq_leansig_p2.rs`; C ABI `crates/leansig-signer` (`leansig_key_new_scheme`, `leansig_key_new_cached_scheme`, `leansig_verify_scheme`, `leansig_consensus_leaf`); cross-client vectors `spec/pq/vectors/leansig_p2_v06.json` from upstream code only (`labs/pq/leansig-p2-vectors`) |
| Audit | none; devnet only |
