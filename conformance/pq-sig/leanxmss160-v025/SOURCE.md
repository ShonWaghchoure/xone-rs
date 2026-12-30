# leanXMSS 160-bit known answers, leanVM bindings-v0.25.0 (hegota-devnet-1)

Three files copied unchanged from `crates/lean_xmss/tests/lean_xmss/` of
[leanEthereum/leanVM](https://github.com/leanEthereum/leanVM) at the commit of release `bindings-v0.25.0`
(`9e2be15fa108cebd2b374f20e7e5955af6cacdbf`, published 17 Dec 2026). The format change is
leanEthereum/leanVM#1221 (`17e7af99ca419f7a34a33e99d85ef976ae7e6a68`), which follows the specification
[ethereum/lean-xmss](https://github.com/ethereum/lean-xmss) at `627950c605b243fa4abbf5942ec8037e30951586`.

Licence: MIT or Apache-2.0, as leanVM.

Format against the earlier 160-bit set (`../leanxmss160/`, leanEthereum/leanVM#1182):

| Field | leanEthereum/leanVM#1182 | `bindings-v0.25.0` |
|---|---|---|
| Public key (40 bytes) | `root \|\| P` | `P \|\| root` |
| Leaf index (first 4 signature bytes) | little-endian | big-endian |
| Context (18 bytes) | `leanXMSS:h32w4T160` | `leanXMSS:160-v1` then 3 zero bytes |

Sizes are unchanged: 40-byte key, 2,264-byte signature, 40-byte message.

| File | sha256 | Content |
|---|---|---|
| `known_answer.hex` | `2be15bf635dc4dc81527425f80c37c57a9b2a5c98825ed24e7d9547efceda513` | line 1: 40-byte public key; line 2: 2,264-byte signature of the message whose byte i is 7 i + 3 |
| `known_answer_rejects.hex` | `39ed7ca931d1987ad582e712cfc0817b2e8de6a88ffd5e2a5b94359edab36839` | 11 cases, each a name then public key, message and signature; every case must be refused |
| `reference.hex` | `fdc089a0101f19b85c2574f7800434df5da79d4449536c98efb1690063db46cc` | 33 cases of the specification's `evm/test/LeanXmss.t.sol` (6 accept), each a name, a verdict, then public key, message and signature, or `@base` and each field's changed bytes as `offset:hex` |

Runner: the unit tests of `crates/xone-evm/src/pq_leanxmss_160.rs`
(`cargo test -p xone-evm --features pq-devnet --lib pq_leanxmss_160`).
