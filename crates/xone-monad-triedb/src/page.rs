//! Storage pages (MIP-8): the page entry encoding kept in a leaf and the page commitment (Induced Subtree Merkle
//! Commit) that goes into the storage trie.
//!
//! Page entries (execution/monad/db/storage_page.cpp, behaviour only): `(index u8 < 128, RLP string of the value
//! with leading zeros stripped)`, ascending index, no zero value. Commitment: MIP-8 "Page Commitment Function":
//! 64 pair-leaves of two words; leaf = compress(LEAF_IV, pair, DERIVE_KEY_MATERIAL); node = compress(IV, left ||
//! right, CHUNK_START | CHUNK_END); seal = BLAKE3(bitmap as 16 little-endian bytes || root). Matches the state-root
//! lab (labs/monad/src/ismc.rs), which reproduces real Testnet roots.

use alloy_primitives::B256;
use alloy_rlp::Decodable;

const IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];
const PERM: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const CHUNK_START: u32 = 1;
const CHUNK_END: u32 = 2;
const DERIVE_KEY_MATERIAL: u32 = 64;
const PAIR_LEAF_DOMAIN: &[u8; 32] = b"ultra_merkle_pair_leaf_domain___";

fn words<const N: usize>(b: &[u8]) -> [u32; N] {
    let mut o = [0u32; N];
    for (w, c) in o.iter_mut().zip(b.as_chunks::<4>().0) {
        *w = u32::from_le_bytes(*c);
    }
    o
}

fn g(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    s[a] = s[a].wrapping_add(s[b]).wrapping_add(mx);
    s[d] = (s[d] ^ s[a]).rotate_right(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_right(12);
    s[a] = s[a].wrapping_add(s[b]).wrapping_add(my);
    s[d] = (s[d] ^ s[a]).rotate_right(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_right(7);
}

/// One BLAKE3 compression of a 64-byte block (counter 0, block length 64), first 8 output words.
fn compress(cv: &[u8; 32], block: &[u8; 64], flags: u32) -> [u8; 32] {
    let cvw = words::<8>(cv);
    let mut m = words::<16>(block);
    let mut s = [
        cvw[0], cvw[1], cvw[2], cvw[3], cvw[4], cvw[5], cvw[6], cvw[7], IV[0], IV[1], IV[2], IV[3],
        0, 0, 64, flags,
    ];
    for round in 0..7 {
        g(&mut s, 0, 4, 8, 12, m[0], m[1]);
        g(&mut s, 1, 5, 9, 13, m[2], m[3]);
        g(&mut s, 2, 6, 10, 14, m[4], m[5]);
        g(&mut s, 3, 7, 11, 15, m[6], m[7]);
        g(&mut s, 0, 5, 10, 15, m[8], m[9]);
        g(&mut s, 1, 6, 11, 12, m[10], m[11]);
        g(&mut s, 2, 7, 8, 13, m[12], m[13]);
        g(&mut s, 3, 4, 9, 14, m[14], m[15]);
        if round < 6 {
            let mut p = [0u32; 16];
            for (o, src) in p.iter_mut().zip(PERM) {
                *o = m[src];
            }
            m = p;
        }
    }
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[i * 4..i * 4 + 4].copy_from_slice(&(s[i] ^ s[i + 8]).to_le_bytes());
    }
    out
}

fn iv_bytes() -> [u8; 32] {
    let mut o = [0u8; 32];
    for (i, w) in IV.iter().enumerate() {
        o[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    o
}

fn leaf_iv() -> [u8; 32] {
    let mut block = [0u8; 64];
    block[..32].copy_from_slice(PAIR_LEAF_DOMAIN);
    compress(&iv_bytes(), &block, DERIVE_KEY_MATERIAL)
}

/// Commitment of a page from its slot bitmap (bit k = slot offset k) and the non-zero values in slot order.
/// `None` for an empty page (no leaf) or when the value count does not match the bitmap.
pub fn page_commit(bitmap: u128, values: &[[u8; 32]]) -> Option<B256> {
    if bitmap == 0 || usize::try_from(bitmap.count_ones()).ok()? != values.len() {
        return None;
    }
    let mut pairs: Vec<(usize, [u8; 64])> = Vec::new();
    let mut dense = 0usize;
    for k in 0..128usize {
        if (bitmap >> k) & 1 == 1 {
            let idx = k / 2;
            if pairs.last().map(|p| p.0) != Some(idx) {
                pairs.push((idx, [0u8; 64]));
            }
            let half = (k % 2) * 32;
            if let Some(last) = pairs.last_mut() {
                last.1[half..half + 32].copy_from_slice(&values[dense]);
            }
            dense += 1;
        }
    }
    let (liv, iv) = (leaf_iv(), iv_bytes());
    let mut nodes: Vec<(usize, [u8; 32])> = pairs
        .iter()
        .map(|(i, p)| (*i, compress(&liv, p, DERIVE_KEY_MATERIAL)))
        .collect();
    for level in 0..6 {
        let mut next = Vec::with_capacity(nodes.len());
        let mut i = 0;
        while i < nodes.len() {
            if i + 1 < nodes.len() && (nodes[i].0 >> (level + 1)) == (nodes[i + 1].0 >> (level + 1))
            {
                let mut blk = [0u8; 64];
                blk[..32].copy_from_slice(&nodes[i].1);
                blk[32..].copy_from_slice(&nodes[i + 1].1);
                next.push((nodes[i].0, compress(&iv, &blk, CHUNK_START | CHUNK_END)));
                i += 2;
            } else {
                next.push(nodes[i]);
                i += 1;
            }
        }
        nodes = next;
        if nodes.len() == 1 {
            break;
        }
    }
    let mut seal = [0u8; 48];
    seal[..16].copy_from_slice(&bitmap.to_le_bytes());
    seal[16..].copy_from_slice(&nodes[0].1);
    Some(B256::from(*blake3::hash(&seal).as_bytes()))
}

/// Decode an encoded page (`(index, compact value)` entries) into its bitmap and dense values.
pub fn decode_page(encoded: &[u8]) -> Option<(u128, Vec<[u8; 32]>)> {
    let mut p = encoded;
    let (mut bitmap, mut vals) = (0u128, Vec::new());
    let mut prev: Option<u8> = None;
    while !p.is_empty() {
        let idx = p[0];
        if idx >= 128 || prev.is_some_and(|q| idx <= q) {
            return None;
        }
        p = &p[1..];
        let v = alloy_primitives::Bytes::decode(&mut p).ok()?;
        if v.is_empty() || v.len() > 32 {
            return None;
        }
        let mut w = [0u8; 32];
        w[32 - v.len()..].copy_from_slice(&v);
        bitmap |= 1u128 << idx;
        vals.push(w);
        prev = Some(idx);
    }
    Some((bitmap, vals))
}
