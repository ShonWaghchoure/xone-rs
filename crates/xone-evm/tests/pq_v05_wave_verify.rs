//! QNet 5051 v0.5 schedule, registry bytecode and all 19 generic verifier prices.
//! Compare the parameter table with executed calls on both sides of each measured gas fork.

#![cfg(feature = "pq-devnet")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use alloy_primitives::{hex, keccak256, Address, B256};
use xone_chainspec::{ForkBlock, Network};
use xone_evm::precompiles::{row, Outcome};
use xone_evm::spec::rules;
use xone_primitives::pq_scheme::SCHEMES;

const VERIFY_BLOCK: u64 = 5_400;
const MEASURED_BLOCK: u64 = 12_600;
const EXTENDED_MEASURED_BLOCK: u64 = 14_400;
const PQ_VERIFY: Address = Address::new([
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x01,
]);

fn encode_0101(scheme_id: u16, pk: &[u8], msg: &[u8], sig: &[u8]) -> Vec<u8> {
    fn push_u256(out: &mut Vec<u8>, v: usize) {
        let mut w = [0u8; 32];
        w[24..].copy_from_slice(&u64::try_from(v).unwrap().to_be_bytes());
        out.extend_from_slice(&w);
    }
    fn push_bytes(out: &mut Vec<u8>, b: &[u8]) {
        push_u256(out, b.len());
        out.extend_from_slice(b);
        let pad = (32 - (b.len() % 32)) % 32;
        out.extend(std::iter::repeat_n(0u8, pad));
    }
    let padded = |n: usize| 32 + n.div_ceil(32) * 32;
    let off_pk = 128usize;
    let off_msg = off_pk + padded(pk.len());
    let off_sig = off_msg + padded(msg.len());
    let mut out = Vec::with_capacity(off_sig + padded(sig.len()));
    push_u256(&mut out, usize::from(scheme_id));
    push_u256(&mut out, off_pk);
    push_u256(&mut out, off_msg);
    push_u256(&mut out, off_sig);
    push_bytes(&mut out, pk);
    push_bytes(&mut out, msg);
    push_bytes(&mut out, sig);
    out
}

#[test]
fn qnet_5051_v05_schedule_and_registry_pinned() {
    let spec = Network::Qnet.spec();
    assert_eq!(spec.chain_id, 5051);
    assert_eq!(
        spec.pq_tx_block,
        ForkBlock::Never,
        "Type 0x50 must remain permanently OFF on QNet 5051"
    );
    assert_eq!(spec.pq_verify_block, ForkBlock::At(VERIFY_BLOCK));
    assert_eq!(spec.pq_verify_extended_block, ForkBlock::At(VERIFY_BLOCK));
    assert_eq!(spec.pq_measured_gas_block, ForkBlock::At(MEASURED_BLOCK));
    assert_eq!(
        spec.pq_extended_measured_gas_block,
        ForkBlock::At(EXTENDED_MEASURED_BLOCK)
    );

    // 0x009b PQRegistry pins: historical v1 (18,938 bytes, legacy height 46,500) and current v0.6
    // (22,267 bytes). The historical 19,102-byte v2 runtime is not read here.
    let v1_hex = include_str!("../../xone-consensus/contracts/PQRegistry.v1.bin-runtime").trim();
    let v1_bytes = hex::decode(v1_hex).expect("valid hex in PQRegistry.v1.bin-runtime");
    assert_eq!(v1_bytes.len(), 18_938, "block-46500 v1 PQRegistry length");
    let hex_str = include_str!("../../xone-consensus/contracts/PQRegistry.bin-runtime").trim();
    let bytecode = hex::decode(hex_str).expect("valid hex in PQRegistry.bin-runtime");
    assert_eq!(bytecode.len(), 22_267, "v2 PQRegistry length");
    let expected_hash: B256 = "0xbe312cedfc41afc81ac6a5f9ec5103663f338fb2f95f24d1a327021ba3c3ef7e"
        .parse()
        .unwrap();
    assert_eq!(
        keccak256(&bytecode),
        expected_hash,
        "v2 PQRegistry keccak256 must match the pinned runtime"
    );
}

#[test]
fn wave23_all_19_pq_schemes_registered_and_routed_on_0101() {
    let expected_ids: [u16; 21] = [
        0x0002, 0x0003, 0x0004, 0x0006, 0x0008, 0x0009, 0x000a, 0x000b, 0x000c, 0x000d, 0x000e,
        0x000f, 0x0010, 0x0011, 0x0012, 0x0013, 0x0014, 0x0015, 0x0016, 0x0017, 0x0018,
    ];

    let spec = Network::Qnet.spec();
    let at = |n| row(&spec, &rules(&spec, n).unwrap(), n);
    let pre_row = at(VERIFY_BLOCK - 1);
    let post_row = at(VERIFY_BLOCK);
    assert!(!pre_row.pq_verify && !pre_row.pq_verify_extended);
    assert!(post_row.pq_verify && post_row.pq_verify_extended);

    let table = include_str!("../../../spec/consensus/pq-v05-params.md")
        .split_once("### 1.3 ")
        .expect("scheme table section")
        .1
        .split_once("### 1.4 ")
        .expect("end of scheme table section")
        .0;
    let rows: Vec<_> = table
        .lines()
        .filter(|line| line.starts_with("| `0x"))
        .collect();
    assert_eq!(rows.len(), expected_ids.len());
    assert_eq!(SCHEMES.map(|s| s.id), expected_ids);

    let msg = &[0x33; 32];
    for (info, line) in SCHEMES.iter().zip(rows) {
        let sid = info.id;
        let cells: Vec<_> = line.trim_matches('|').split('|').map(str::trim).collect();
        let [id, _, _, key, signature, initial, core, extended] = cells.as_slice() else {
            panic!("unexpected scheme row: {line}");
        };
        assert_eq!(*id, format!("`0x{sid:04x}`"));
        assert_eq!(
            key.replace(',', ""),
            format!("{} B", info.public_key),
            "{id}"
        );
        assert_eq!(
            signature.replace(',', ""),
            format!("{} B", info.signature),
            "{id}"
        );

        // A nonempty message distinguishes the 5,000 base plus one word from flat rejection.
        let pk = vec![0x11; info.public_key];
        let sig = vec![0x22; info.signature];
        let input = encode_0101(sid, &pk, msg, &sig);
        assert!(pre_row.call(&PQ_VERIFY, &input, 10_000_000).is_none());
        // Both IDs cost a flat 5,000 to reject at the sampled heights. QNet enables
        // 0x0017 later at 107,100 and has no activation scheduled for 0x0018.
        if sid == 0x0017 || sid == 0x0018 {
            assert_eq!([*initial, *core, *extended], ["reject"; 3], "{id}");
            for n in [VERIFY_BLOCK, MEASURED_BLOCK, EXTENDED_MEASURED_BLOCK + 1] {
                let result = at(n).call(&PQ_VERIFY, &input, 10_000_000);
                assert!(
                    matches!(result, Some(Outcome::Success(5_000, ref out)) if out.as_ref() == [0; 32]),
                    "{id} at block {n}: {result:?}"
                );
            }
            continue;
        }
        for (n, price) in [
            (VERIFY_BLOCK, initial),
            (MEASURED_BLOCK - 1, initial),
            (MEASURED_BLOCK, core),
            (MEASURED_BLOCK + 1, core),
            (EXTENDED_MEASURED_BLOCK - 1, core),
            (EXTENDED_MEASURED_BLOCK, extended),
            (EXTENDED_MEASURED_BLOCK + 1, extended),
        ] {
            let base = price.replace(',', "").parse::<u64>().expect("base gas");
            let result = at(n).call(&PQ_VERIFY, &input, 10_000_000);
            assert!(
                matches!(result, Some(Outcome::Success(g, ref out)) if g == base + 6 && out.as_ref() == [0; 32]),
                "{id} at block {n}: expected {base} + 6 gas and false, got {result:?}"
            );
        }
    }

    // Positive verification on SLH-DSA-SHA2-256f (0x000f, 49,856 B signature > 24 KiB pre-fork cap)
    let sk = slh_dsa::SigningKey::<slh_dsa::Sha2_256f>::slh_keygen_internal(
        &[0x44; 32],
        &[0x55; 32],
        &[0x66; 32],
    );
    let vk: &slh_dsa::VerifyingKey<slh_dsa::Sha2_256f> = sk.as_ref();
    let pk_bytes = vk.to_vec();
    let sig_bytes = sk.try_sign_with_context(msg, &[], None).unwrap().to_vec();
    assert_eq!(sig_bytes.len(), 49_856);
    let valid_input = encode_0101(0x000f, &pk_bytes, msg, &sig_bytes);
    let ok = post_row.call(&PQ_VERIFY, &valid_input, 10_000_000);
    assert!(
        matches!(ok, Some(Outcome::Success(_, ref out)) if out.len() == 32 && out[31] == 1),
        "valid 49,856 B SLH-DSA-SHA2-256f signature must return 1 post-fork, got {ok:?}"
    );

    // Malformed ABI & unknown scheme return 0 cleanly without revert
    let mal = post_row.call(&PQ_VERIFY, &[0u8; 31], 1_000_000);
    assert!(matches!(mal, Some(Outcome::Success(5_000, ref out)) if out[31] == 0));
    let unk = post_row.call(
        &PQ_VERIFY,
        &encode_0101(0x9999, &[1u8; 32], msg, &[2u8; 64]),
        1_000_000,
    );
    assert!(matches!(unk, Some(Outcome::Success(5_000, ref out)) if out[31] == 0));
}
