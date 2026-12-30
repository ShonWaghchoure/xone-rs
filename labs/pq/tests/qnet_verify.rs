//! `qnet-verify` offline, on QNet blocks captured with `qnet-verify --capture` (read-only RPC):
//! both captures pass, and one flipped bit in the ML-DSA-65 half of the seal or of a QC
//! signature fails with a message that names that half.

#[allow(dead_code)]
#[path = "../qnet-verify/verify.rs"]
mod verify;

use serde_json::Value;
use verify::Fixture;

const FIXTURE: &str = include_str!("../testdata/qnet-verify/block.json");

fn fixture() -> Fixture {
    let v: Value = serde_json::from_str(FIXTURE).unwrap();
    Fixture::from_json(&v).unwrap()
}

fn set_hex(f: &mut Fixture, key: &str, bytes: &[u8]) {
    f.block[key] = Value::String(format!("0x{}", alloy_primitives::hex::encode(bytes)));
}

fn hex_field(f: &Fixture, key: &str) -> Vec<u8> {
    verify::hex_bytes(f.block[key].as_str().unwrap()).unwrap()
}

#[test]
fn captured_block_passes() {
    let r = fixture().verify().unwrap();
    print!("{}", r.render());
    assert!(r.passed(), "{}", r.render());
    assert!(r.pq_total >= 3, "a seal and at least two QC signatures");
    assert_eq!(r.pq_ok, r.pq_total);
}

#[test]
fn flipped_bit_in_seal_mldsa_half_fails() {
    let mut f = fixture();
    let mut seal = hex_field(&f, "validator");
    assert_eq!(seal.len(), 3_374);
    seal[65 + 1_000] ^= 0x01; // inside the ML-DSA-65 half
    set_hex(&mut f, "validator", &seal);
    let r = f.verify().unwrap();
    print!("{}", r.render());
    assert!(!r.passed());
    let c = r
        .checks
        .iter()
        .find(|c| c.name == "seal ML-DSA-65 half")
        .unwrap();
    assert!(!c.ok, "{}", r.render());
    assert!(c.detail.contains("does NOT verify"), "{}", c.detail);
    // the ECDSA half is untouched and still names the miner
    assert!(r.checks.iter().any(|c| c.name == "seal signer" && c.ok));
    assert!(r.render().contains("RESULT: FAIL"));
}

#[test]
fn flipped_bit_in_qc_mldsa_half_fails() {
    let mut f = fixture();
    let mut extra = hex_field(&f, "extraData");
    let (_, qc) = verify::decode_extra(&extra).unwrap();
    let sig = &qc.signatures[0];
    let at = extra
        .windows(sig.len())
        .position(|w| w == sig.as_slice())
        .unwrap();
    extra[at + 65 + 2_000] ^= 0x80; // inside the ML-DSA-65 half of QC signature 1
    set_hex(&mut f, "extraData", &extra);
    let r = f.verify().unwrap();
    print!("{}", r.render());
    assert!(!r.passed());
    let c = r
        .checks
        .iter()
        .find(|c| c.name.starts_with("QC signature 1/"))
        .unwrap();
    assert!(!c.ok, "{}", r.render());
    assert!(c.detail.contains("does NOT verify"), "{}", c.detail);
    // the other QC signatures are untouched; the seal fails too, since extraData is in the seal hash
    assert!(r
        .checks
        .iter()
        .any(|c| c.name.starts_with("QC signature 2/") && c.ok));
    assert!(r.checks.iter().any(|c| c.name == "header hash" && !c.ok));
}

/// The signed bytes written from the spec equal the node's `hybrid_message` framing, for both
/// domains this tool checks.
#[test]
fn signed_message_matches_the_node_framing() {
    use alloy_primitives::B256;
    use xone_primitives::{hybrid_message, Domain};
    let g = verify::GENESIS_HASH;
    for (tag, domain) in [
        (verify::TAG_SEAL, Domain::SealV2),
        (verify::TAG_VOTE, Domain::VoteV2),
    ] {
        assert_eq!(tag, domain.tag().as_bytes());
        let payload = B256::repeat_byte(0x42);
        let mut pre = vec![u8::try_from(tag.len()).unwrap()];
        pre.extend_from_slice(tag);
        pre.extend_from_slice(&verify::CHAIN_ID.to_be_bytes());
        pre.extend_from_slice(g.as_slice());
        pre.extend_from_slice(payload.as_slice());
        assert_eq!(
            verify::signed_message(tag, verify::CHAIN_ID, &g, payload.as_slice()),
            hybrid_message(domain, 0x0001, 0x0002, &pre)
        );
    }
}

/// Byte example of the vote payload from the spec (section 3): block hash of 32 bytes `03`,
/// round 8, number 100, gap 0 is 38 bytes starting `e5 e3 a0`.
#[test]
fn vote_payload_matches_the_spec_example() {
    let qc = verify::Qc {
        hash: alloy_primitives::B256::repeat_byte(3),
        round: 8,
        number: 100,
        signatures: vec![],
        gap_number: 0,
    };
    let p = qc.vote_payload();
    assert_eq!(p.len(), 38);
    assert_eq!(&p[..3], &[0xe5, 0xe3, 0xa0]);
}

/// Strict decode: a trailing byte after the extra data is refused.
#[test]
fn extra_data_trailing_byte_is_refused() {
    let f = fixture();
    let mut extra = hex_field(&f, "extraData");
    assert!(verify::decode_extra(&extra).is_ok());
    extra.push(0);
    assert!(verify::decode_extra(&extra)
        .unwrap_err()
        .contains("trailing"));
}

#[test]
fn reset_capture_needs_the_candidate_registry() {
    let json = include_str!("../testdata/qnet-verify/reset-20953.json");
    let mut f = Fixture::from_json(&serde_json::from_str(json).unwrap()).unwrap();
    assert!(!verify::live_chain(f.chain_id, f.genesis_hash));
    let report = f.verify().unwrap();
    assert!(report.passed(), "{}", report.render());
    assert_eq!((report.pq_ok, report.pq_total), (4, 4));

    // Keep the same signed block but remove the candidate records.
    f.storage
        .values_mut()
        .for_each(|word| *word = Default::default());
    let report = f.verify().unwrap();
    assert!(!report.passed());
    assert_eq!(report.pq_ok, 0);
}

#[test]
fn live_pins_match_qnet() {
    let net = xone_chainspec::Network::Qnet;
    let config = &serde_json::from_str::<Value>(net.genesis_json()).unwrap()["config"];
    assert_eq!(verify::GENESIS_HASH, net.spec().genesis_hash);
    assert_eq!(verify::CHAIN_ID, config["chainId"].as_u64().unwrap());
    assert_eq!(
        verify::PQ_CONSENSUS_BLOCK,
        config["pqConsensusBlock"].as_u64().unwrap()
    );
}

#[test]
fn only_the_current_qnet_genesis_is_live() {
    let mut f = fixture();
    assert!(!verify::live_chain(f.chain_id, f.genesis_hash));
    assert!(verify::live_chain(f.chain_id, verify::GENESIS_HASH));
    assert!(!verify::live_chain(50, verify::GENESIS_HASH));
    f.genesis_hash = alloy_primitives::B256::ZERO;
    assert!(!verify::live_chain(f.chain_id, f.genesis_hash));
    let report = f.verify().unwrap();
    assert!(report.checks.iter().any(|c| c.name == "chain" && !c.ok));
    f.seal_epoch.switch_block = 6299;
    assert!(!f.seal_epoch.hybrid(verify::GENESIS_HASH));
    f.seal_epoch.switch_block = 6300;
    assert!(f.seal_epoch.hybrid(verify::GENESIS_HASH));
}

#[test]
fn candidate_key_follows_rotation_and_retirement_at_the_gap() {
    use alloy_primitives::{B256, U256};
    use verify::Key;
    use xone_consensus::v2::pq_registry_a1 as a1;

    assert_eq!(verify::REGISTRY, a1::PQ_REGISTRY_A1_ADDRESS);
    let mut f = fixture();
    let who = f.seal_epoch.masternodes[0];
    let gap = f.seal_epoch.gap_block();
    let active = vec![1; 1952];
    let pending = vec![2; 1952];
    let read = |f: &Fixture, epoch| verify::candidate_key(f, gap, who, epoch);
    assert_eq!(read(&f, 7).unwrap(), Key::Unregistered);
    let base = a1::mapping_address_slot(who, a1::SLOT_CANDIDATE_RECORD);
    let slot = |i| a1::struct_field_slot(base, i);
    let mut writes = a1::candidate_genesis_writes(who, 2, 7, &active);
    writes.push((slot(2), U256::from(2 + (9u64 << 16))));
    writes.push((slot(3), U256::from_be_bytes(a1::key_hash(2, &pending).0)));
    writes.extend(a1::solidity_bytes_writes(slot(5), &pending));
    for (key, value) in writes {
        f.storage
            .insert((gap, key), B256::from(value.to_be_bytes::<32>()));
    }
    assert_eq!(read(&f, 6).unwrap(), Key::Unregistered);
    assert_eq!(
        read(&f, 8).unwrap(),
        Key::Active {
            alg_id: 2,
            public_key: active
        }
    );
    assert_eq!(
        read(&f, 9).unwrap(),
        Key::Active {
            alg_id: 2,
            public_key: pending
        }
    );
    f.storage.insert((gap, slot(5)), B256::repeat_byte(0xff));
    assert!(read(&f, 9).unwrap_err().contains("length"));
    f.storage.insert(
        (gap, base),
        B256::from((U256::from(1) << 80usize).to_be_bytes::<32>()),
    );
    assert_eq!(read(&f, 9).unwrap(), Key::Revoked);
}
