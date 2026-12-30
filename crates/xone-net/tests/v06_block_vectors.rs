#![cfg(feature = "pq-devnet")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)] // test code: a panic is the failure signal
//! Client-neutral vectors of the WP v0.6 block format (sections 5.2, 5.3 and 5.8):
//! spec/pq/vectors/block-format-v06.json. Extra v3 bytes and the signer bitmap, SigsRoot,
//! `Validator = keccak256(seal_sig)`, the `0xe5` ConsensusSidecar payload checked against the header,
//! `EpochProofHash` with the epoch proof item of the block body, and the oldest-unproven-first choice.
//! A second client rebuilds every `expect` from the hex inputs alone; this test does the same.
//! Error names are the `ConsensusSidecarError` / `BlockEpochProofError` variant names, so a client
//! compares the rule that fired, not its own message text.
//!
//! Regenerate: XONE_WRITE_V06_BLOCK_VECTORS=1 cargo test -p xone-net --features pq-devnet \
//!   --test v06_block_vectors -- --ignored

use alloy_primitives::{keccak256, Bytes, B256, U256};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::PathBuf;
use xone_net::pq_sidecar::{
    BlockEpochProof, ConsensusSidecarPayload, EpochProofInclusionIndex, MAX_SIDECAR_QC_SIGS,
};
use xone_primitives::{
    compute_sigs_root, compute_validator_seal_hash, encode_signer_bitmap, BlockInfo, ExtraFieldsV3,
    Header, QuorumCertV3,
};

const FILE: &str = "spec/pq/vectors/block-format-v06.json";
const FORK: u64 = 1000;

fn path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(FILE)
}

fn hx(b: &[u8]) -> String {
    format!(
        "0x{}",
        b.iter().map(|x| format!("{x:02x}")).collect::<String>()
    )
}

fn unhx(s: &str) -> Vec<u8> {
    let s = s.strip_prefix("0x").expect("0x prefix");
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

fn sigs(n: usize, len: usize) -> Vec<Bytes> {
    (0..n)
        .map(|i| Bytes::from(vec![u8::try_from(i % 251).unwrap() + 1; len]))
        .collect()
}

fn extra(round: u64, slots: &[usize], root: B256) -> ExtraFieldsV3 {
    ExtraFieldsV3 {
        round,
        quorum_cert: QuorumCertV3 {
            proposed_block_info: BlockInfo {
                hash: B256::repeat_byte(0x22),
                round: round - 1,
                number: 1799,
            },
            gap_number: 1350,
            signer_bitmap: encode_signer_bitmap(slots).unwrap(),
            sigs_root: root,
        },
    }
}

fn header(e: &ExtraFieldsV3, validator: &[u8], proof: Option<B256>) -> Header {
    let mut h = Header {
        number: 1800,
        difficulty: U256::from(1),
        gas_limit: 420_000_000,
        timestamp: 1_800_000_000,
        base_fee: Some(U256::from(12_500_000_000u64)),
        blob_gas_used: Some(0),
        excess_blob_gas: Some(0),
        slot_number: Some(0),
        ..Default::default()
    };
    h.extra_data = e.encode_extra();
    h.validator = Bytes::copy_from_slice(validator);
    h.epoch_proof_hash = proof;
    h
}

fn decode_header(rlp: &[u8]) -> Header {
    Header::decode_pq_v06(&mut &*rlp, Some(FORK)).expect("v0.6 header")
}

// ---- the rules, computed from the hex inputs only ----

fn sidecar_vs_header(c: &Value) -> String {
    let h = decode_header(&unhx(c["header_rlp"].as_str().unwrap()));
    let extra = h.extra_fields_v3().expect("extra v3");
    let sc = match ConsensusSidecarPayload::decode(&unhx(c["sidecar"].as_str().unwrap())) {
        Ok(s) => s,
        Err(e) => return format!("{e:?}"),
    };
    match sc.verify_against_header(&h, &extra) {
        Ok(()) => "ok".into(),
        Err(e) => format!("{e:?}"),
    }
}

fn body_proof(c: &Value) -> String {
    let h = Header {
        epoch_proof_hash: c["epoch_proof_hash"]
            .as_str()
            .map(|s| B256::from_slice(&unhx(s))),
        ..Default::default()
    };
    let items = match c["body_item"].as_str() {
        None => vec![],
        Some(s) => match BlockEpochProof::decode_body_item(&unhx(s)) {
            Ok(p) => vec![p],
            Err(e) => return format!("{e:?}"),
        },
    };
    match BlockEpochProof::validate_for_header_at(&h, &items, c["v06_active"].as_bool().unwrap()) {
        Ok(None) => "ok:none".into(),
        Ok(Some(x)) => format!("ok:{}", hx(x.as_slice())),
        Err(e) => format!("{e:?}"),
    }
}

fn check(v: &Value) {
    for c in v["sigs_root"].as_array().unwrap() {
        let q: Vec<Bytes> = c["qc_sigs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| Bytes::from(unhx(s.as_str().unwrap())))
            .collect();
        let seal = unhx(c["seal_sig"].as_str().unwrap());
        assert_eq!(
            hx(compute_sigs_root(&q, &seal).as_slice()),
            c["sigs_root"],
            "{}",
            c["name"]
        );
        assert_eq!(
            hx(compute_validator_seal_hash(&seal).as_slice()),
            c["validator"],
            "{}",
            c["name"]
        );
    }
    for c in v["extra_v3"].as_array().unwrap() {
        let raw = unhx(c["extra_data"].as_str().unwrap());
        let got = ExtraFieldsV3::decode_extra(&raw);
        match c["expect"].as_str().unwrap() {
            "ok" => {
                let e = got.unwrap_or_else(|e| panic!("{}: {e:?}", c["name"]));
                assert_eq!(e.round, c["round"].as_u64().unwrap(), "{}", c["name"]);
                assert_eq!(
                    hx(&e.quorum_cert.signer_bitmap),
                    c["signer_bitmap"],
                    "{}",
                    c["name"]
                );
                assert_eq!(hx(&e.encode_extra()), c["extra_data"], "{}", c["name"]);
            }
            want => assert_eq!(
                format!("{:?}", got.unwrap_err()).split('(').next().unwrap(),
                want,
                "{}",
                c["name"]
            ),
        }
    }
    for c in v["sidecar_payload"].as_array().unwrap() {
        let raw = unhx(c["payload"].as_str().unwrap());
        match (
            ConsensusSidecarPayload::decode(&raw),
            c["expect"].as_str().unwrap(),
        ) {
            (Ok(s), "ok") => assert_eq!(hx(&s.encode().unwrap()), c["payload"], "{}", c["name"]),
            (Err(e), want) => assert_eq!(format!("{e:?}"), want, "{}", c["name"]),
            (Ok(_), want) => panic!("{}: decoded, want {want}", c["name"]),
        }
    }
    for c in v["sidecar_vs_header"].as_array().unwrap() {
        let h = decode_header(&unhx(c["header_rlp"].as_str().unwrap()));
        assert_eq!(hx(h.hash().as_slice()), c["header_hash"], "{}", c["name"]);
        assert_eq!(
            sidecar_vs_header(c),
            c["expect"].as_str().unwrap(),
            "{}",
            c["name"]
        );
    }
    for c in v["body_epoch_proof"].as_array().unwrap() {
        assert_eq!(
            body_proof(c),
            c["expect"].as_str().unwrap(),
            "{}",
            c["name"]
        );
    }
    for c in v["select_oldest_unproven"].as_array().unwrap() {
        let mut idx = EpochProofInclusionIndex::new(10);
        for e in c["proved"].as_array().unwrap() {
            idx.record_committed_proof(e.as_u64().unwrap(), 1, B256::ZERO);
        }
        let avail: BTreeSet<u64> = c["available"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e.as_u64().unwrap())
            .collect();
        let got = idx.select_oldest_unproven_epoch(avail, c["current_epoch"].as_u64().unwrap());
        assert_eq!(got, c["expect"].as_u64(), "{}", c["name"]);
    }
}

// ---- generator ----

fn build() -> Value {
    let seal = Bytes::from(vec![0xab; 96]);
    let mut sigs_root = vec![];
    for (name, n, len) in [
        ("no_qc_sigs", 0, 0),
        ("one_qc_sig", 1, 64),
        ("qc_73_sigs", 73, 48),
        ("qc_108_sigs", 108, 33),
    ] {
        let q = sigs(n, len);
        sigs_root.push(json!({
            "name": name,
            "qc_sigs": q.iter().map(|s| hx(s)).collect::<Vec<_>>(),
            "seal_sig": hx(&seal),
            "sigs_root": hx(compute_sigs_root(&q, &seal).as_slice()),
            "validator": hx(compute_validator_seal_hash(&seal).as_slice()),
        }));
    }

    let mut extra_v3 = vec![];
    for (name, slots) in [
        ("slots_0_to_72", (0..73).collect::<Vec<_>>()),
        ("slot_0_and_107", vec![0, 107]),
        ("slot_7_and_8", vec![7, 8]),
        ("all_108", (0..108).collect()),
    ] {
        let e = extra(42, &slots, B256::repeat_byte(0x33));
        extra_v3.push(json!({"name": name, "expect": "ok", "round": 42, "slots": slots,
            "signer_bitmap": hx(&e.quorum_cert.signer_bitmap), "extra_data": hx(&e.encode_extra())}));
    }
    let good = extra(42, &[0, 1], B256::repeat_byte(0x33)).encode_extra();
    // reserved bit: slot 108 set in the 14-byte bitmap
    let mut e = extra(42, &[0, 1], B256::repeat_byte(0x33));
    e.quorum_cert.signer_bitmap[13] |= 0x10;
    let mut reserved = vec![3];
    alloy_rlp::Encodable::encode(&e, &mut reserved);
    let mut trailing = good.to_vec();
    trailing.push(0);
    let mut v2 = good.to_vec();
    v2[0] = 2;
    let long = {
        let mut x = good.to_vec();
        x.resize(513, 0);
        x
    };
    for (name, raw, want) in [
        ("reserved_bitmap_bit_108", reserved, "InvalidBitmap"),
        ("trailing_byte", trailing, "TrailingBytes"),
        ("version_byte_2", v2, "Version"),
        ("over_512_bytes", long, "TooLong"),
        ("empty", vec![], "Empty"),
    ] {
        extra_v3.push(json!({"name": name, "expect": want, "extra_data": hx(&raw)}));
    }

    let mut sidecar_payload = vec![];
    let ok = ConsensusSidecarPayload {
        block_hash: B256::repeat_byte(9),
        qc_sigs: sigs(3, 40),
        seal_sig: seal.clone(),
        ecdsa: None,
    };
    let ok_raw = ok.encode().unwrap();
    sidecar_payload.push(json!({"name": "three_sigs", "expect": "ok", "payload": hx(&ok_raw)}));
    let max = ConsensusSidecarPayload {
        qc_sigs: sigs(MAX_SIDECAR_QC_SIGS, 20),
        ..ok.clone()
    };
    sidecar_payload
        .push(json!({"name": "108_sigs", "expect": "ok", "payload": hx(&max.encode().unwrap())}));
    let mut over = max.clone();
    over.qc_sigs.push(Bytes::from(vec![1; 20]));
    let mut inner = Vec::new();
    alloy_rlp::Encodable::encode(&over.block_hash, &mut inner);
    alloy_rlp::Encodable::encode(&over.qc_sigs, &mut inner);
    alloy_rlp::Encodable::encode(&over.seal_sig, &mut inner);
    let mut raw = b"XONESC06".to_vec();
    alloy_rlp::Header {
        list: true,
        payload_length: inner.len(),
    }
    .encode(&mut raw);
    raw.extend_from_slice(&inner);
    sidecar_payload
        .push(json!({"name": "109_sigs", "expect": "TooManySignatures", "payload": hx(&raw)}));
    let mut empty_seal = Vec::new();
    alloy_rlp::Encodable::encode(&ok.block_hash, &mut empty_seal);
    alloy_rlp::Encodable::encode(&ok.qc_sigs, &mut empty_seal);
    alloy_rlp::Encodable::encode(&Bytes::new(), &mut empty_seal);
    let mut raw = b"XONESC06".to_vec();
    alloy_rlp::Header {
        list: true,
        payload_length: empty_seal.len(),
    }
    .encode(&mut raw);
    raw.extend_from_slice(&empty_seal);
    sidecar_payload.push(json!({"name": "empty_seal", "expect": "EmptySeal", "payload": hx(&raw)}));
    let mut bad_magic = ok_raw.to_vec();
    bad_magic[7] = b'7';
    sidecar_payload
        .push(json!({"name": "wrong_magic", "expect": "Malformed", "payload": hx(&bad_magic)}));

    // sidecar against header
    let q = sigs(3, 40);
    let slots = [0usize, 5, 9];
    let root = compute_sigs_root(&q, &seal);
    let e = extra(42, &slots, root);
    let good_h = header(
        &e,
        compute_validator_seal_hash(&seal).as_slice(),
        Some(B256::ZERO),
    );
    let mk = |name: &str, h: &Header, sc: &ConsensusSidecarPayload, want: &str| {
        json!({"name": name, "expect": want, "header_rlp": hx(&alloy_rlp::encode(h)), "header_hash": hx(h.hash().as_slice()),
            "sidecar": hx(&sc.encode().unwrap())})
    };
    let sc = |bh: B256, q: &[Bytes], s: &Bytes| ConsensusSidecarPayload {
        block_hash: bh,
        qc_sigs: q.to_vec(),
        seal_sig: s.clone(),
        ecdsa: None,
    };
    let mut svh = vec![mk("valid", &good_h, &sc(good_h.hash(), &q, &seal), "ok")];
    svh.push(mk(
        "block_hash_mismatch",
        &good_h,
        &sc(B256::repeat_byte(1), &q, &seal),
        "BlockHashMismatch",
    ));
    svh.push(mk(
        "one_sig_missing_for_bitmap",
        &good_h,
        &sc(good_h.hash(), &q[..2], &seal),
        "BitmapCountMismatch",
    ));
    let mut q2 = q.clone();
    q2[1] = Bytes::from(vec![0xee; 40]);
    svh.push(mk(
        "sigs_root_mismatch_changed_sig",
        &good_h,
        &sc(good_h.hash(), &q2, &seal),
        "SigsRootMismatch",
    ));
    let q3 = vec![q[1].clone(), q[0].clone(), q[2].clone()];
    svh.push(mk(
        "sigs_root_mismatch_swapped_order",
        &good_h,
        &sc(good_h.hash(), &q3, &seal),
        "SigsRootMismatch",
    ));
    let seal2 = Bytes::from(vec![0xac; 96]);
    svh.push(mk(
        "sigs_root_mismatch_seal_changed",
        &good_h,
        &sc(good_h.hash(), &q, &seal2),
        "SigsRootMismatch",
    ));
    let root2 = compute_sigs_root(&q, &seal2);
    let e2 = extra(42, &slots, root2);
    let bad_val = header(
        &e2,
        compute_validator_seal_hash(&seal).as_slice(),
        Some(B256::ZERO),
    );
    svh.push(mk(
        "validator_not_hash_of_seal",
        &bad_val,
        &sc(bad_val.hash(), &q, &seal2),
        "ValidatorSealHashMismatch",
    ));
    let raw_seal = header(&e2, &seal2, Some(B256::ZERO));
    svh.push(mk(
        "validator_is_raw_seal",
        &raw_seal,
        &sc(raw_seal.hash(), &q, &seal2),
        "ValidatorSealHashMismatch",
    ));

    // epoch proof in the block body
    let pb = Bytes::from(vec![0x5c; 200]);
    let item = BlockEpochProof {
        epoch: 7,
        proof_bytes: pb.clone(),
    };
    let ph = hx(item.proof_hash().as_slice());
    let zero = hx(B256::ZERO.as_slice());
    let wrong = hx(keccak256(b"other").as_slice());
    let it = hx(&item.encode_body_item());
    let empty_item = hx(&{
        let mut inner = Vec::new();
        alloy_rlp::Encodable::encode(&7u64, &mut inner);
        alloy_rlp::Encodable::encode(&Bytes::new(), &mut inner);
        let mut out = Vec::new();
        alloy_rlp::Header {
            list: true,
            payload_length: inner.len(),
        }
        .encode(&mut out);
        out.extend_from_slice(&inner);
        out
    });
    let case = |name: &str, active: bool, h: Option<&str>, b: Option<&str>, want: &str| json!({"name": name, "v06_active": active, "epoch_proof_hash": h, "body_item": b, "expect": want});
    let body_epoch_proof = vec![
        case("no_proof_zero_hash", true, Some(&zero), None, "ok:none"),
        case(
            "proof_matching_hash",
            true,
            Some(&ph),
            Some(&it),
            &format!("ok:{ph}"),
        ),
        case(
            "proof_hash_mismatch",
            true,
            Some(&wrong),
            Some(&it),
            "HashMismatch",
        ),
        case(
            "proof_with_zero_hash",
            true,
            Some(&zero),
            Some(&it),
            "UnexpectedBodyProof",
        ),
        case(
            "hash_without_proof",
            true,
            Some(&ph),
            None,
            "MissingBodyProof",
        ),
        case(
            "hash_field_absent_after_fork",
            true,
            None,
            None,
            "NonCanonicalAbsent",
        ),
        case(
            "proof_with_hash_field_absent",
            true,
            None,
            Some(&it),
            "NonCanonicalAbsent",
        ),
        case(
            "empty_proof_bytes",
            true,
            Some(&ph),
            Some(&empty_item),
            "BadSize",
        ),
        case("before_fork_no_field", false, None, None, "ok:none"),
        case(
            "before_fork_with_hash",
            false,
            Some(&zero),
            None,
            "BeforeFork",
        ),
        case(
            "before_fork_with_proof",
            false,
            None,
            Some(&it),
            "BeforeFork",
        ),
    ];

    let sel = |name: &str, proved: &[u64], avail: &[u64], cur: u64, want: Option<u64>| json!({"name": name, "proved": proved, "available": avail, "current_epoch": cur, "expect": want});
    let select = vec![
        sel("oldest_of_two", &[], &[3, 5], 9, Some(3)),
        sel("skips_proved", &[3], &[3, 5], 9, Some(5)),
        sel("current_epoch_excluded", &[], &[9], 9, None),
        sel("future_epoch_excluded", &[], &[10], 9, None),
        sel("none_available", &[], &[], 9, None),
        sel("all_proved", &[3, 5], &[3, 5], 9, None),
        sel("gap_in_available_not_filled", &[], &[5, 7], 9, Some(5)),
    ];

    json!({
        "format": "xone-pq-v06-block-vectors/1",
        "status": "DRAFT",
        "spec": "spec/consensus/pq-v06-block-format.md",
        "notes": [
            "Hex fields are 0x-prefixed. Error names are the xOneRS variant names; a client maps its own error to the rule.",
            "sigs_root = keccak256(\"XDC-PQ-V06-SIGS-ROOT-V1\" || u32be(n) || (u32be(len) || sig)* || u32be(len(seal)) || seal); validator = keccak256(seal_sig).",
            "extra_data = 0x03 || rlp([round, [[hash, round, number], gap, bitmap14, sigs_root]]); at most 512 bytes; bits 108..111 of the bitmap are zero.",
            "header_rlp is the v0.6 header (19 items, epoch_proof_hash last); the row is active from block 1000 and the header is block 1800.",
            "Order of the sidecar checks: block hash, signer count, SigsRoot, Validator.",
            "A body holds one proof slot, so two proofs in one block are not representable; a client must refuse a body with more than one trailing proof item.",
            "select_oldest_unproven: the oldest available epoch below current_epoch that is not proved; a proposer adds that one proof."
        ],
        "sigs_root": sigs_root,
        "extra_v3": extra_v3,
        "sidecar_payload": sidecar_payload,
        "sidecar_vs_header": svh,
        "body_epoch_proof": body_epoch_proof,
        "select_oldest_unproven": select,
    })
}

#[test]
fn file_matches_the_node() {
    let v: Value =
        serde_json::from_str(&std::fs::read_to_string(path()).expect("vector file")).unwrap();
    check(&v);
    assert_eq!(v, build(), "the file is out of date; regenerate it");
}

#[test]
#[ignore = "writes the vector file"]
fn regenerate() {
    if option_env!("XONE_WRITE_V06_BLOCK_VECTORS").is_none() {
        return;
    }
    let v = build();
    check(&v);
    std::fs::write(path(), serde_json::to_string_pretty(&v).unwrap() + "\n").unwrap();
}
