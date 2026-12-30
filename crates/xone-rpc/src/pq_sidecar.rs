//! Read-only JSON-RPC view of the WP v0.6 consensus sidecar a node keeps for a block, in a
//! pq-devnet build: eth_getPqSidecar and its XDPoS_getPqSidecar alias.
//!
//! The sidecar is the settled "XONESC06" envelope persisted under <datadir>/pq-sidecars
//! (spec/consensus/pq-v06-block-format.md section 3). The method decodes it for an outside
//! auditor: the block hash it names, the seal and QC signatures with their lengths, and, for a
//! 2,540-byte leanSig (scheme 0x0017) signature, the leaf index in its first four bytes
//! (little-endian). It verifies nothing and changes nothing.
//!
//! Side-channel note: sidecars hold public signatures and public block identifiers only.

use crate::{
    json::{h256, hex, q},
    server::Cost,
    types::{BlockRef, Params, RpcError, R},
};
use alloy_primitives::{Bytes, B256};
use alloy_rlp::{Decodable, Header};
use serde_json::{json, Value};

/// Magic prefix of a WP v0.6 consensus sidecar payload.
const MAGIC: &[u8; 8] = b"XONESC06";
/// Largest consensus sidecar payload (8 chunks of 128 KiB), as the sidecar decoder bounds it.
const MAX_SIDECAR_BYTES: usize = 8 * 128 * 1024;
/// Most QC signatures in one sidecar (108 masternode slots).
const MAX_QC_SIGS: usize = 108;
/// xOne leanSig (0x0017) signature: 4-byte little-endian leaf index, then 2,536 SSZ bytes.
const LEANSIG_LEN: usize = 2_540;
/// Hybrid ML-DSA-65 consensus signature: 65-byte ECDSA half, then the 3,309-byte ML-DSA-65 half.
const HYBRID_MLDSA65_LEN: usize = 3_374;

/// The sidecar methods, in a pq-devnet build.
pub fn register(r: &mut crate::server::Registry) {
    r.add("eth_getPqSidecar", Cost::C1, sidecar);
}

/// The XDPoS_getPqSidecar alias, with the XDPoS namespace.
pub fn register_xdpos(r: &mut crate::server::Registry) {
    r.add("XDPoS_getPqSidecar", Cost::C1, sidecar);
}

struct Decoded {
    block_hash: B256,
    qc_sigs: Vec<Bytes>,
    seal_sig: Bytes,
    ecdsa: Option<(Vec<Bytes>, Bytes)>,
}

fn malformed() -> RpcError {
    RpcError::server("stored PQ sidecar is malformed")
}

fn decode(raw: &[u8]) -> Result<Decoded, RpcError> {
    if raw.len() > MAX_SIDECAR_BYTES {
        return Err(malformed());
    }
    let mut rest = raw.strip_prefix(MAGIC).ok_or_else(malformed)?;
    let h = Header::decode(&mut rest).map_err(|_| malformed())?;
    if !h.list || h.payload_length != rest.len() {
        return Err(malformed());
    }
    let block_hash = B256::decode(&mut rest).map_err(|_| malformed())?;
    let qc_sigs = Vec::<Bytes>::decode(&mut rest).map_err(|_| malformed())?;
    let seal_sig = Bytes::decode(&mut rest).map_err(|_| malformed())?;
    if qc_sigs.len() > MAX_QC_SIGS || seal_sig.is_empty() {
        return Err(malformed());
    }
    let ecdsa = if rest.is_empty() {
        None
    } else {
        let qc = Vec::<Bytes>::decode(&mut rest).map_err(|_| malformed())?;
        let seal = Bytes::decode(&mut rest).map_err(|_| malformed())?;
        if !rest.is_empty() || qc.len() != qc_sigs.len() {
            return Err(malformed());
        }
        Some((qc, seal))
    };
    Ok(Decoded {
        block_hash,
        qc_sigs,
        seal_sig,
        ecdsa,
    })
}

/// The leanSig leaf index of sig: its first four bytes, little-endian, when it is 2,540 bytes.
fn leaf_index(sig: &[u8]) -> Value {
    match sig {
        [a, b, c, d, ..] if sig.len() == LEANSIG_LEN => {
            q(u64::from(u32::from_le_bytes([*a, *b, *c, *d])))
        }
        _ => Value::Null,
    }
}

fn kind(sig: &[u8]) -> &'static str {
    match sig.len() {
        LEANSIG_LEN => "leanSig",
        HYBRID_MLDSA65_LEN => "hybridMlDsa65",
        _ => "other",
    }
}

fn sig_json(index: Option<usize>, sig: &Bytes) -> Value {
    let mut v = json!({
        "signature": hex(sig),
        "length": q(u64::try_from(sig.len()).unwrap_or(u64::MAX)),
        "kind": kind(sig),
        "leafIndex": leaf_index(sig),
    });
    if let (Some(i), Some(o)) = (index, v.as_object_mut()) {
        o.insert("index".into(), q(u64::try_from(i).unwrap_or(u64::MAX)));
    }
    v
}

/// The block (number, hash) a selector names; None when the node has no such block.
fn resolve(c: &crate::server::Ctx, r: BlockRef) -> Result<Option<(u64, B256)>, RpcError> {
    let hash = match r {
        BlockRef::Pending => return Ok(None),
        BlockRef::Hash(h) => h,
        BlockRef::CanonicalHash(h) => {
            let Some(hd) = c.be.chain.header(h) else {
                return Ok(None);
            };
            if c.be.chain.hash_by_number(hd.number) != Some(h) {
                return Err(crate::types::not_canonical());
            }
            h
        }
        BlockRef::Number(n) => {
            if n > c.be.chain.head().0 {
                return Ok(None);
            }
            match c.be.chain.hash_by_number(n) {
                Some(h) => h,
                None => return Ok(None),
            }
        }
    };
    Ok(c.be.chain.header(hash).map(|hd| (hd.number, hash)))
}

/// eth_getPqSidecar(block?) / XDPoS_getPqSidecar(block?): the decoded WP v0.6 consensus sidecar
/// of block (number, tag, hash or EIP-1898 object; default latest), or null when the node keeps
/// no sidecar for that block.
fn sidecar(c: &crate::server::Ctx, p: &Params) -> R {
    let r = p.block_ref_or_latest(0)?;
    let Some((number, hash)) = resolve(c, r)? else {
        return Ok(Value::Null);
    };
    let Some(raw) = c.be.consensus.pq_sidecar(number, hash) else {
        return Ok(Value::Null);
    };
    let d = decode(&raw)?;
    let epoch = number / c.be.chain.spec().xdpos.epoch.max(1);
    let mut out = json!({
        "blockNumber": q(number),
        "blockHash": h256(hash),
        "sidecarBlockHash": h256(d.block_hash),
        "blockHashMatches": d.block_hash == hash,
        "epoch": q(epoch),
        "magic": String::from_utf8_lossy(MAGIC),
        "stage": if d.ecdsa.is_some() { "p1Hybrid" } else { "p2PqOnly" },
        "size": q(u64::try_from(raw.len()).unwrap_or(u64::MAX)),
        "sealSig": sig_json(None, &d.seal_sig),
        "qcSigs": d
            .qc_sigs
            .iter()
            .enumerate()
            .map(|(i, s)| sig_json(Some(i), s))
            .collect::<Vec<_>>(),
        "raw": hex(&raw),
    });
    if let (Some((qc, seal)), Some(o)) = (&d.ecdsa, out.as_object_mut()) {
        o.insert(
            "ecdsaQcSigs".into(),
            Value::Array(qc.iter().map(|s| hex(s)).collect()),
        );
        o.insert("ecdsaSealSig".into(), hex(seal));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_rlp::Encodable;

    fn envelope(hash: B256, qc: &[Vec<u8>], seal: &[u8], ecdsa: Option<usize>) -> Vec<u8> {
        let mut inner = Vec::new();
        hash.encode(&mut inner);
        qc.iter()
            .map(|s| Bytes::copy_from_slice(s))
            .collect::<Vec<_>>()
            .encode(&mut inner);
        Bytes::copy_from_slice(seal).encode(&mut inner);
        if let Some(n) = ecdsa {
            vec![Bytes::from(vec![1u8; 65]); n].encode(&mut inner);
            Bytes::from(vec![2u8; 65]).encode(&mut inner);
        }
        let mut out = MAGIC.to_vec();
        Header {
            list: true,
            payload_length: inner.len(),
        }
        .encode(&mut out);
        out.extend_from_slice(&inner);
        out
    }

    fn leansig(leaf: u32) -> Vec<u8> {
        let mut s = leaf.to_le_bytes().to_vec();
        s.resize(LEANSIG_LEN, 0x5a);
        s
    }

    #[test]
    fn leansig_sidecar_reports_exact_length_and_leaf_index() {
        let raw = envelope(
            B256::repeat_byte(7),
            &[leansig(4), leansig(5)],
            &leansig(3),
            None,
        );
        let d = decode(&raw).unwrap();
        assert!(d.ecdsa.is_none());
        assert_eq!(d.seal_sig.len(), 2_540);
        assert_eq!(leaf_index(&d.seal_sig), q(3));
        assert_eq!(d.qc_sigs.len(), 2);
        assert_eq!(leaf_index(&d.qc_sigs[1]), q(5));
        assert_eq!(kind(&d.seal_sig), "leanSig");
    }

    #[test]
    fn hybrid_3374_sidecar_has_no_leaf_index_and_p1_counterparts_decode() {
        let h = vec![0x11u8; HYBRID_MLDSA65_LEN];
        let raw = envelope(B256::repeat_byte(8), &[h.clone(), h.clone()], &h, None);
        let d = decode(&raw).unwrap();
        assert_eq!(d.seal_sig.len(), 3_374);
        assert_eq!(leaf_index(&d.seal_sig), Value::Null);
        assert_eq!(kind(&d.seal_sig), "hybridMlDsa65");
        let p1 = envelope(B256::repeat_byte(8), std::slice::from_ref(&h), &h, Some(1));
        let d = decode(&p1).unwrap();
        assert_eq!(d.ecdsa.as_ref().map(|(q, _)| q.len()), Some(1));
    }

    #[test]
    fn malformed_envelopes_are_refused() {
        assert!(decode(b"XONESC05").is_err());
        let mut raw = envelope(B256::ZERO, &[leansig(1)], &leansig(1), None);
        raw.push(0);
        assert!(decode(&raw).is_err());
        assert!(decode(&envelope(B256::ZERO, &[], &[], None)).is_err());
    }
}
