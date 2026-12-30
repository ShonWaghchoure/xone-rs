# EIP-8483 registration requests: execution side, Ethereum-rules Bogota only

Lab qualification, 22 Dec 2026. From Bogota, the [executor](../../crates/xone-executor/src/lib.rs)
drains both registration queues on Ethereum-rules chains. XDC chains skip these calls.
[QNet](../../crates/xone-chainspec/genesis/qnet.json) sets `bogotaTime` for frame transactions.
That setting alone does not enable registration requests.

On hegota-devnet-0 the consensus layer checks the proof of possession. The pinned
devnet-1 contracts (sys-asm `38c6ece0`, EIP-8483 `113fd339`) check it during registration. They call
a separate leanXMSS verifier with `STATICCALL` and revert unless it returns 32 bytes
equal to 1. A consolidation has no proof.

## Hegotá devnet-0 candidate pins

The [Hegotá devnet-0 note](https://notes.ethereum.org/@ethpandaops/hegota-devnet-0)
[tracked on 22 Dec](../../conformance/pq-devnet-2/networks.toml) cites
[EIP-8483 revision 03b1c726](https://github.com/ethereum/EIPs/blob/03b1c726/EIPS/eip-8483.md).
The [lab manifest](../../conformance/hegota-devnet-0/manifest.toml) records the 11 Dec note at
`05c188b0` separately from the EIP text it checks at `c589aaac`.
The input calldata includes a proof of possession. The dequeued record excludes it.

| Request | EIP-7685 type | Registration calldata | Dequeued record |
| --- | --- | ---: | ---: |
| Validator | `0x05` | 2,014 B | 140 B |
| Builder | `0x06` | 1,978 B | 104 B |

The notes pair this EIP revision with
[consensus-specs v1.7.0-beta.6](https://github.com/ethereum/consensus-specs/tree/v1.7.0-beta.6).
[An EELS change](https://github.com/ethereum/execution-specs/pull/4084) merged into the
EIP-8483 feature branch. The [devnet-0 contract proposal](https://github.com/ethereum/sys-asm/pull/60)
closed without merging. The [devnet-1 contracts](https://github.com/ethereum/sys-asm/pull/62)
and [CREATE2 salts](https://github.com/ethereum/sys-asm/pull/63) merged separately.

## What xOneRS produces today

After EIP-7685 types `0x00` to `0x04`, the executor calls the validator contract
(`0x05`) and then the builder contract (`0x06`) with empty calldata. Missing code or
a failed call invalidates the block. Both accesses enter the block access list.

## Devnet-0 evidence

- The 12 Dec run passed all 125 EIP-8483 blockchain cases and 26,852 of 38,172 Bogota
  blockchain cases. The later [stored baseline](../../conformance/eest/baseline-hegota.json)
  for [v0.1.0](../../conformance/eest/PIN-hegota) records all 38,172 Bogota blockchain cases
  passing. These counts apply to devnet-0 only.
- In the [local epoch-0 pairing](../../conformance/hegota-devnet-0/receipts/pair-eip8483-2026-12-16.md),
  the header’s `requestsHash` matched the hash of one validator record read by Lodestar.
- The [epoch-1 run](../../conformance/hegota-devnet-0/receipts/gloas-heze-backlog-2026-12-16.md)
  stopped at slot 32 before the first Heze payload. There is no hash comparison across that fork.

## Devnet-1 layout

Read 16 Dec 2026, source-read. The pins are in `conformance/hegota-devnet-0/manifest.toml` under
`[devnet1]`. The devnet-0 rows are unchanged.

| Request | Calldata | Dequeued record | Queue slots |
| --- | ---: | ---: | ---: |
| Validator registration | 2,394 B | 150 B | 5 |
| Consolidation | 128 B | 150 B | 5 |
| Builder registration | 2,352 B | 108 B | 4 |

Slot 0 is the inhibitor. Slot 1 is unused. The queue head is slot 2 and the tail is slot 3.
The lab tool's `Layout::Devnet1` builds these lengths with the 160-bit signer (40-byte key,
2,264-byte signature, any leaf). `Layout::Next` (`b65a0196`, 2,064 B / 190 B / six slots) remains
in the tool and is not this layout. See `docs/pq-ethereum/eip-8483-next-layout.md`.

The import counter `xone_requests_total` reads the record width from each registration runtime
(`PUSH1 width; MUL; PUSH0; RETURN`). The devnet-0 runtimes name 140 and 104, and a runtime that
names no width is counted the same way, so a devnet-0 import is unchanged. The devnet-1 runtimes
name 150 and 108. Dividing 2,100 bytes by 140 counts 15 records; the same bytes are 14 records
of 150.

Executor measurements of the release contracts on 22 Dec 2026 are in
`conformance/hegota-devnet-0/receipts/devnet1-gas-2026-12-22.md`. The 16 Dec receipt is for the draft contracts.
No public network was used.

## Historical numbering

The 4 Dec 2026 scope note recorded draft EIP values of `0x06` and `0x07`.
Lighthouse `pq-devnet-2` at `4c2f216` decoded `0x07`, `0x08` and `0x09`.
The 4 Dec config review found no active EIP-8483 row there. Preserve that
historical profile when qualifying the Hegotá candidate.

## Choosing the registration contracts

The [devnet-1 lab genesis](../../conformance/hegota-devnet-0/genesis/devnet1-lab.json) sets
`hegotaDevnet1Time` to 0 and holds the contracts of the
[v1.0.0 fixtures](../../conformance/eest/PIN-hegota-devnet1) at their
[release addresses](https://github.com/ethereum/EIPs/blob/113fd3392a07ea82caefceed53ace32b2ae64f8f/EIPS/eip-8483.md#L45-L62).

| Contract | Devnet-1 release (v1.0.0) |
| --- | --- |
| Validator | `0x8874C93c00294137fc7f76089058d1cdf40A8483` |
| Builder | `0xB02e5E352e1aBbD14eBB6968110CAc90270b8483` |
| leanXMSS verifier | `0x0435CdB9d078c10dD7bf49838f916C1A260c8483` |

On Ethereum-rules chains from Bogota, the executor calls the devnet-0 validator and builder
addresses by default. Once [the devnet-1 profile](../../crates/xone-evm/src/spec.rs) is active
at `hegotaDevnet1Time`, it uses the v1.0.0 addresses and adds 12,000 system items to
the [block access list limit](../../crates/xone-executor/src/bal.rs) of `floor(block_gas_limit / 2000)`.

The registration contracts embed the verifier address, and the verifier fixes the proof format. Keep
contract bytes, genesis allocations and registration proofs together. Proofs signed for the earlier
devnet-1 draft (`bc5fa024`) have another key order, leaf byte order and hash context. The release verifier refuses them.

## Isolated conformance gate

1. Pin the complete matched profile and digest the fixtures, genesis and exact builds.
2. Compare both request queues across pre-fork, first active block, empty queues
   and a block with both types. Require identical ordered request bytes,
   `requestsHash`, Engine API results and consensus-layer state.
3. Verify that the new requests are absent from the XDC fork profiles and the
   historical Ethereum vectors retain their previous results.
4. Record the paired receipts and unresolved rows on the Ethereum parity tracker. This gate is open.
