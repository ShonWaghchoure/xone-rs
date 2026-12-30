# PQ verify precompiles: devnet decision (7 Dec 2026)

Use the [post-quantum RPC reference](../rpc/pq.md) to query which verifiers a node serves at a block.

Decision of the owner (delegated, 7 Dec 2026) for the first PQ verify precompiles in `crates/xone-evm`. In builds with `pq-devnet`, the [QNet schedule](README.md#qnet-schedule) activates them at `pqBlock`. They are inactive on XDC mainnet, Apothem and Ethereum. The layouts of the other drafts are compared in [precompile-lab.md](precompile-lab.md) section 6. Statements about outside drafts are theirs and are not verified by us.

## Choice

| Point | Decision |
|---|---|
| Addresses | The Bor range: ML-DSA-65 at `0x0113` first, SLH-DSA-SHA2-128s at `0x0115` second. EIP-8355 (`0x12`-`0x14`) and EIP-8800 as written (`0x14`-`0x16`) overlap at `0x14`; BEP-736 (`0x101`, `0x102`) and Bor overlap with neither. |
| Input | `pk ++ sig ++ msg`, a message of any length. |
| Mode | Pure, empty context (FIPS 204 for ML-DSA, FIPS 205 for SLH-DSA). |
| Output | 32 bytes, `1` for a valid signature, `0` for every other input. Never a revert. Only a gas shortfall halts. |
| SLH-DSA-SHA2-128s base gas | 60,000 before `pqMeasuredGasBlock`, 105,000 from that block. |
| ML-DSA-65 base gas | 16,000 before `pqMeasuredGasBlock`, 20,000 from that block. |
| SLH-DSA family | SHA2-128s. Id `0x0004` is SLH-DSA-SHA2-128s again ([algorithm-ids.md](algorithm-ids.md), 7 Dec 2026 note). |
| Other layouts | The generic `PQ_VERIFY` and the fixed-layout ML-DSA-44 and ML-DSA-87 verifiers have separate activation rules (below). |

### Measured verify gas

Both addresses charge `baseGas + 6 * ceil(msg_len / 32)` where `msg_len` counts message bytes only. Both engines switch to the [measured bases](precompile-lab.md) in section 11 at `pqMeasuredGasBlock`. Earlier blocks and devnets without this fork keep the original prices. Compare the [RPC listings](../rpc/pq.md#eth_getpqprecompiles) on either side of the fork. A transaction estimate also accounts for the [calldata floor](../plans/pq-fork-ladder.md#eip-7976-calldata-floor), so its change per word can exceed six gas.

The same fork changes the base gas at `0x0101` for schemes `0x0002` and `0x0004` to the values above and for leanXMSS (`0x0006`) from 25,000 to 5,000. The [RPC reference](../rpc/pq.md) explains why this address can still report `gasIsPlaceholder: true`.

## Fixed-layout verifiers (13 Dec 2026, row added 14 Dec 2026)

Decision for the ML-DSA-87 and ML-DSA-44 devnet tracks. The two verifiers keep the input layout and address of their draft, so a contract written for the draft calls them unchanged.

| Point | ML-DSA-87 | ML-DSA-44 |
|---|---|---|
| Draft | EIP-8051 `VERIFY_MLDSA87` (ethereum/EIPs `bdec619a`, status Draft) | BEP-736 `MLDSA44VERIFY` (bnb-chain/BEPs `22dab0ff`, status Draft) |
| Address | `0x0026` (provisional in the draft) | `0x0114` (moved off `0x0101`, which is reserved for XDPoS PQ v0.5 `PQ_VERIFY`) |
| Input | exactly 7,251 bytes: `msg(32) ++ sig(4,627) ++ pk(2,592)` | exactly 3,764 bytes: `pk(1,312) ++ msg(32) ++ sig(2,420)` |
| Mode | pure FIPS 204, empty context | pure FIPS 204, empty context |
| Output | 32 bytes, `1` valid, `0` for every other input, any other length included (the EIP-8051 "invalid input length" reading). Never a revert | the same |
| Gas | fixed 30,000, the measured base gas of id `0x0003` | fixed 13,000, the measured base gas of id `0x0008` |
| Activation | A `pq-devnet` build with both `pqBlock` and `pqFixedVerifyBlock` reached | the same |

Gas is the [precompile-lab.md](precompile-lab.md) section 10 figure, charged before any decode; a shortfall halts.

### The row `pqFixedVerifyBlock`

One genesis key gates both changes: the two addresses (executing and warm sets, on revm and evm2) and the measured verify base gas of type `0x50` ML-DSA-87 (30,000) and ML-DSA-44 (13,000). The transaction examples below assume type `0x50` is enabled and `pqMeasuredGasBlock` has not yet been reached. The addresses themselves require `pqBlock`.

| Case | Behaviour |
|---|---|
| Key null or absent | Never. ML-DSA-87 costs 24,000 and ML-DSA-44 12,000 (plus 6 per word) in type `0x50` and neither address exists: the rules before the measurement |
| Key set, block before it | The same as absent |
| Key set, block at or after it | 30,000 and 13,000 in type `0x50` (executor and txpool, which judges the next block), and `0x0026` and `0x0114` exist |
| Aggregate verify | An ML-DSA-87 or ML-DSA-44 entry of a `PqAggregate` bundle (`pq_devnet_aggregate_gas`, `pq_devnet_verify_aggregate`) costs the same as type `0x50`: the placeholder before the row, the measured figure from it; the caller passes the block's `XdcRules::pq_fixed_verify` |
| ML-DSA-65 and SLH-DSA-SHA2-128s | `pqFixedVerifyBlock` does not reprice them. Their base gas changes at `pqMeasuredGasBlock`. |
| Parser | If `pqTxBlock` is scheduled, `pqFixedVerifyBlock` cannot precede it. The fixed verifiers can also be scheduled without type `0x50`, as in the QNet genesis. Chains 50 and 51 reject the key. Ethereum rules and builds without `pq-devnet` reject a scheduled height. |
| Old builds | A build without the key refuses a genesis that names it as an unmodelled fork, so a mixed fleet cannot split on it silently |
| Datadir | Schedule version 12 records the row. A version-11 datadir takes the build's value and is refused when the row is at or below its head: the chain executed those blocks with the placeholder gas |

**Why a key of its own.** The first version of this change gated the addresses on `pqTxBlock` and applied the new gas from the same build, so it would have changed the gas and the precompile set of blocks already executed on a devnet that had passed `pqTxBlock`, and a node upgraded in place would have forked from its peers. A separate key makes the change a scheduled fork: nothing changes until a genesis names a future block and every node has the build. The current QNet genesis sets `pqFixedVerifyBlock` to 5,400.

**Reversal trigger.** Make the key default to `pqTxBlock` (one line in the parser) only when every devnet that sets `pqTxBlock` is rebuilt from genesis with one build, or when a network needs the addresses without the row; keep the placeholder figures until then.

**Why the draft addresses.** BEP-736 and EIP-8051 each fix an input layout that differs from `0x0113` (`pk ++ sig ++ msg`); moving the layout to the Bor range would give a layout no draft uses. Neither address collides with an XDC row (the XDCx precompiles are `0x1e` and `0x28` to `0x2a`) or with any other draft address checked in `pq_address_reservations.rs`. EIP-8051's addresses are provisional: if the draft moves `VERIFY_MLDSA87`, the devnet row moves with it before any launch.

From activation, `eth_getPqPrecompiles` lists both fixed-layout addresses with their exact input layouts, `perWordGas: 0x0` and `gasIsPlaceholder: false`.

### Generic `PQ_VERIFY` at `0x0101`

By owner decision (18 Dec 2026), `0x0101` is assigned to the generic `PQ_VERIFY(schemeId, pk, msg, sig) -> bool` precompile of the XDPoS PQ consensus design paper (v0.5, section 6.5). To avoid an address clash, the devnet fixed-layout ML-DSA-44 verifier (`MLDSA44VERIFY`, BEP-736 layout) moves from `0x0101` to the free devnet slot `0x0114` (between `0x0113` ML-DSA-65 and `0x0115` SLH-DSA-SHA2-128s). The current QNet genesis enables both the generic precompile (`pqVerifyBlock`) and its extended schemes (`pqVerifyExtendedBlock`) at block 5,400.

**Side-channel note.** Precompile verify inputs (public key, message, signature) are public on-chain data; the verify path holds no secret. Signers producing ML-DSA signatures off-chain must use a constant-time implementation; signing is untouched here.

## Where it lives

- Feature `pq-devnet` of `xone-evm`, off by default. The `ml-dsa` and `fips205` libraries are optional dependencies of that feature, so no default or shipping build links it (`labs/pq/tests/no_ship.rs` stays green).
- `row()` sets `PrecompileRow::pq_devnet` when `pqBlock` is active. Chains 50 and 51 do not schedule it. A build without the feature ignores the flag.
- Both backends. evm2 is the default block-execution backend, so it registers the same two precompiles under the same flag and feature, calling the revm verify, gas and counter code (`precompiles::pq_devnet`); the row's executing and warm sets are equal on both. Before that the `evm2` backend did not carry it, and a call in a block found no precompile while `eth_call` (revm) did.
- Rollback: one revert of the commit that adds the feature.

## Tests

- `crates/xone-evm/tests/pq_devnet_mldsa65.rs` (run with `--features pq-devnet`): present only with the flag; the Bor ML-DSA-65 subset (`labs/pq/testdata/bor-2516/mldsa65.tsv`, 21 rows) gives the expected 1 or 0 with the stated gas; the 12 ML-DSA-65 rows of the committed Wycheproof file (`labs/pq/testdata/mldsa_wycheproof.tsv`, 5 valid, 7 invalid, all empty context) each give their expected 1 or 0 with the stated gas and never revert. Wycheproof cases with a non-empty context are not in that file (the precompile has no context field); they appear as the Bor `wycheproof-verify-*-ctx` rows, which give 0. Building with `XONE_PQ_DEVNET_BOR_MLDSA65_TSV` set to the absolute path of the `mldsa65.tsv` that `labs/pq/testdata/bor-2516/subset.py --all` writes runs every non-ACVP Bor row instead of the subset (done once by hand on 7 Dec 2026 with the Bor files at the pinned commit: 362 of 362 rows, 227 expected 1 and 135 expected 0, give the expected word and gas).
- `crates/xone-evm/tests/pq_devnet_slhdsa.rs` (same feature): present only with the flag; the Bor SLH-DSA-SHA2-128s subset (`slhdsa-sha2-128s.tsv`, 9 valid rows) gives 1 with the stated gas, and a flipped bit in the key, signature or message, or a cut input, gives 0. Pointing `VECTORS` at the output of `labs/pq/testdata/bor-2516/subset.py --all` runs all 76 non-ACVP Bor rows (done once by hand on 7 Dec 2026: 76 of 76 give 1). The Bor file holds only valid signatures; Wycheproof has no SLH-DSA set, so the negative cases are the tamper cases above.
- `labs/pq/tests/hybrid_1271.rs` (lab crate, `ml-dsa =0.1.2`): an EIP-191 `personal_sign` digest under `Domain::PersonalMessage` and an EIP-712 digest under `Domain::TypedData` are signed as a hybrid over `hybrid_message`; `verify_hybrid` accepts each, refuses a flipped PQ byte, another ECDSA key, and the other domain, and the keccak256 of the hybrid message and of the signature bytes are pinned. It does not call the 0x0113 precompile.
- `crates/xone-evm/tests/pq_verify_list.rs` (with and without `--features pq-devnet`): the list `PrecompileRow::pq_verify_precompiles` equals the addresses the flag adds to the executing and warm sets on every network row, with the flag on and off, and is empty without the feature. Each entry's sizes and gas equal what a call charges. `crates/xone-rpc/tests/pq_precompiles.rs` checks `eth_getPqPrecompiles` on top of it, and `crates/xone-rpc/tests/erc7562.rs` traces a call to each address ([builders.md](builders.md) section 4).
- `crates/xone-evm/tests/pq_address_reservations.rs` keeps every candidate address out of every network row (EIP-8051 `0x25` and `0x26` included).
- `crates/xone-evm/tests/pq_fixed_verify.rs` (`--features pq-devnet`, and `evm2-backend,pq-devnet` for the engine comparison): `0x0026` and `0x0114` and the 30,000 / 13,000 gas exist only from `pqFixedVerifyBlock` (fork - 1, fork, fork + 1 on both engines), never with `pqTxBlock` alone, with `pqTxBlock` and no `pqBlock`; a context or pre-hash signature gives 0; every Wycheproof ML-DSA-87 and ML-DSA-44 row gives its verdict with a 32-byte message and 0 with any other length; a tampered key, message or signature, a cut or padded input, the `0x0113` order and the other set's input give 0 at the fixed gas; a shortfall halts; the answer equals the type `0x50` verifier; revm and evm2 agree. `pq_devnet_counters.rs` counts each outcome of both.
- `crates/xone-evm/tests/evm2_pq_devnet.rs` (`--features evm2-backend,pq-devnet`): revm and evm2 give the same executing and warm sets (flag off and on), the same status, gas and output for 13 input cases per algorithm (valid, tampered key, signature and message, longer message, short, empty, zero and 0xff filled, the other algorithm's input) at up to 8 gas limits including the exact charge and one gas short, all 30 Bor rows, and the same result and state diff for a contract call through `run_tx_on`.

## Left open

The [lab report](precompile-lab.md) records the original build-host run in section 4.1, the non-SHA-NI measurements in section 9 and the devnet pricing decision in section 11. Public-network qualification (Gate Q-7) remains separate. The full Bor `mldsa65Verify` set (362 non-ACVP rows) and the full SLH-DSA set (76 rows) were each run once by hand in `xone-evm`; CI runs only the committed subsets. The full Wycheproof ML-DSA-65 file (every empty-context case, `wycheproof-tsv.py` without `--subset`) has run only in the lab crate; `xone-evm` runs the 12 committed rows. Wycheproof has no SLH-DSA set. The `no_ship.rs` list already names `fips205`; its wording for the optional dependency needs no further change. Activation on chains 50 and 51 is for the owner.
