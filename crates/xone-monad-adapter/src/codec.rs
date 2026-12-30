//! RLP codec for the consensus node's ledger files: block header (versions 0, 1, 2) and block body.
//!
//! Source (public, read for layout only): category-labs/monad `category/execution/monad/core/monad_block.hpp`
//! and `rlp/monad_block_rlp.cpp`; file naming and the blake3 id in `runloop/file_io.cpp`. Verified there:
//! the field order below, the three header versions, and `parent_id = qc.vote.id`. NOT verified: which header
//! version applies from which Monad revision (the caller picks one, or [`ConsensusHeader::decode_auto`] tries
//! 2, 1, 0 and the first that parses exactly wins), the number of results a header carries, and the signature
//! schemes (carried as opaque bytes; checking them is the work of the separate C6 component, not this crate).

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use alloy_rlp::{Decodable, Header};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CodecError {
    #[error("rlp: {0}")]
    Rlp(#[from] alloy_rlp::Error),
    #[error("{0} bytes left after the message")]
    Trailing(usize),
    #[error("no header version (0, 1, 2) parses this input")]
    NoVersion,
}

/// Consensus header version: 0 has the old two-field-longer vote, 2 adds the base fee fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderVersion {
    V0,
    V1,
    V2,
}

/// Quorum certificate of the parent block. Signatures are kept opaque.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Qc {
    /// Id of the certified (parent) block.
    pub id: B256,
    pub round: u64,
    pub epoch: u64,
    /// V0 votes carry the parent's id and round too.
    pub vote_parent: Option<(B256, u64)>,
    pub signer_bits: u32,
    pub signer_bitmap: Bytes,
    pub aggregate_signature: [u8; 96],
}

/// What a header says about an earlier block's execution: the full Ethereum header of block `number`,
/// reduced to the fields we compare. `hash` is keccak256 of the header bytes as sent, so it is the block hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelayedResult {
    pub number: u64,
    pub hash: B256,
    pub state_root: B256,
    pub receipts_root: B256,
    pub gas_used: u64,
}

/// The `execution_inputs` field: an Ethereum header without parent hash, state root, receipts root, bloom
/// and gas used (those come from execution).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecInputs {
    pub ommers_hash: B256,
    pub beneficiary: Address,
    pub transactions_root: B256,
    pub difficulty: U256,
    pub number: u64,
    pub gas_limit: u64,
    pub timestamp: u64,
    pub extra_data: Bytes,
    pub prev_randao: B256,
    pub nonce: [u8; 8],
    pub base_fee: U256,
    pub withdrawals_root: B256,
    pub blob_gas_used: u64,
    pub excess_blob_gas: u64,
    pub parent_beacon_root: B256,
    /// Present from the revision that activates Prague rules.
    pub requests_hash: Option<B256>,
    /// Present from the Amsterdam-rules revision: block access list hash and slot number.
    pub access_list: Option<(B256, u64)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsensusHeader {
    pub version: HeaderVersion,
    pub round: u64,
    pub epoch: u64,
    pub qc: Qc,
    /// Compressed secp256k1 key of the proposer.
    pub author: [u8; 33],
    pub seqno: u64,
    pub timestamp_ns: u128,
    pub round_signature: [u8; 96],
    pub delayed: Vec<DelayedResult>,
    pub inputs: ExecInputs,
    pub body_id: B256,
    /// V2 only: `(base_fee, trend, moment)`.
    pub base_fee_state: Option<(u64, u64, u64)>,
}

impl ConsensusHeader {
    pub fn parent_id(&self) -> B256 {
        self.qc.id
    }

    /// File id of a header or body: blake3 of the file bytes.
    pub fn file_id(raw: &[u8]) -> B256 {
        B256::from(*blake3::hash(raw).as_bytes())
    }

    pub fn decode(raw: &[u8], version: HeaderVersion) -> Result<Self, CodecError> {
        let mut buf = raw;
        let mut p = list_payload(&mut buf)?;
        no_trailing(buf)?;
        let round = u64::decode(&mut p)?;
        let epoch = u64::decode(&mut p)?;
        let qc = decode_qc(&mut p, version == HeaderVersion::V0)?;
        let author = <[u8; 33]>::decode(&mut p)?;
        let seqno = u64::decode(&mut p)?;
        let timestamp_ns = u128::decode(&mut p)?;
        let round_signature = <[u8; 96]>::decode(&mut p)?;
        let mut dp = list_payload(&mut p)?;
        let mut delayed = Vec::new();
        while !dp.is_empty() {
            delayed.push(DelayedResult::decode(&mut dp)?);
        }
        let inputs = decode_inputs(&mut p)?;
        let body_id = B256::decode(&mut p)?;
        let base_fee_state = if version == HeaderVersion::V2 {
            Some((
                u64::decode(&mut p)?,
                u64::decode(&mut p)?,
                u64::decode(&mut p)?,
            ))
        } else {
            None
        };
        no_trailing(p)?;
        Ok(Self {
            version,
            round,
            epoch,
            qc,
            author,
            seqno,
            timestamp_ns,
            round_signature,
            delayed,
            inputs,
            body_id,
            base_fee_state,
        })
    }

    /// Try version 2, 1, 0; each decoder rejects a wrong shape, so the first success is the only one.
    pub fn decode_auto(raw: &[u8]) -> Result<Self, CodecError> {
        [HeaderVersion::V2, HeaderVersion::V1, HeaderVersion::V0]
            .into_iter()
            .find_map(|v| Self::decode(raw, v).ok())
            .ok_or(CodecError::NoVersion)
    }
}

impl DelayedResult {
    /// Decode one full Ethereum header item (the next RLP item of `buf`).
    pub fn decode(buf: &mut &[u8]) -> Result<Self, CodecError> {
        let whole = *buf;
        let mut p = list_payload(buf)?;
        let hash = keccak256(&whole[..whole.len() - buf.len()]);
        let _parent = B256::decode(&mut p)?;
        let _ommers = B256::decode(&mut p)?;
        let _beneficiary = Address::decode(&mut p)?;
        let state_root = B256::decode(&mut p)?;
        let _tx_root = B256::decode(&mut p)?;
        let receipts_root = B256::decode(&mut p)?;
        let _bloom = <[u8; 256]>::decode(&mut p)?;
        let _difficulty = U256::decode(&mut p)?;
        let number = u64::decode(&mut p)?;
        let _gas_limit = u64::decode(&mut p)?;
        let gas_used = u64::decode(&mut p)?;
        // timestamp, extra data, mix hash, nonce, base fee, ... are not compared one by one: `hash` covers them.
        Ok(Self {
            number,
            hash,
            state_root,
            receipts_root,
            gas_used,
        })
    }
}

fn decode_inputs(buf: &mut &[u8]) -> Result<ExecInputs, CodecError> {
    let mut p = list_payload(buf)?;
    let mut i = ExecInputs {
        ommers_hash: B256::decode(&mut p)?,
        beneficiary: Address::decode(&mut p)?,
        transactions_root: B256::decode(&mut p)?,
        difficulty: U256::decode(&mut p)?,
        number: u64::decode(&mut p)?,
        gas_limit: u64::decode(&mut p)?,
        timestamp: u64::decode(&mut p)?,
        extra_data: Bytes::decode(&mut p)?,
        prev_randao: B256::decode(&mut p)?,
        nonce: <[u8; 8]>::decode(&mut p)?,
        base_fee: U256::decode(&mut p)?,
        withdrawals_root: B256::decode(&mut p)?,
        blob_gas_used: u64::decode(&mut p)?,
        excess_blob_gas: u64::decode(&mut p)?,
        parent_beacon_root: B256::decode(&mut p)?,
        requests_hash: None,
        access_list: None,
    };
    if !p.is_empty() {
        i.requests_hash = Some(B256::decode(&mut p)?);
    }
    if !p.is_empty() {
        i.access_list = Some((B256::decode(&mut p)?, u64::decode(&mut p)?));
    }
    no_trailing(p)?;
    Ok(i)
}

fn decode_qc(buf: &mut &[u8], v0: bool) -> Result<Qc, CodecError> {
    let mut qc = list_payload(buf)?;
    let mut vote = list_payload(&mut qc)?;
    let mut sigs = list_payload(&mut qc)?;
    no_trailing(qc)?;
    let id = B256::decode(&mut vote)?;
    let round = u64::decode(&mut vote)?;
    let epoch = u64::decode(&mut vote)?;
    let vote_parent = if v0 {
        Some((B256::decode(&mut vote)?, u64::decode(&mut vote)?))
    } else {
        None
    };
    no_trailing(vote)?;
    let mut map = list_payload(&mut sigs)?;
    let signer_bits = u32::decode(&mut map)?;
    let signer_bitmap = Bytes::decode(&mut map)?;
    no_trailing(map)?;
    let aggregate_signature = <[u8; 96]>::decode(&mut sigs)?;
    no_trailing(sigs)?;
    Ok(Qc {
        id,
        round,
        epoch,
        vote_parent,
        signer_bits,
        signer_bitmap,
        aggregate_signature,
    })
}

/// Block body file: `[[transactions, ommers, withdrawals]]`. Items are kept as sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Body {
    /// EIP-2718 envelopes: a legacy transaction is its RLP list, a typed one is `type || payload`.
    /// This is also the trie leaf encoding, so the list hashes straight to the transactions root.
    pub transactions: Vec<Bytes>,
    pub ommers: usize,
    pub withdrawals: usize,
}

impl Body {
    pub fn decode(raw: &[u8]) -> Result<Self, CodecError> {
        let mut buf = raw;
        let mut outer = list_payload(&mut buf)?;
        no_trailing(buf)?;
        let mut p = list_payload(&mut outer)?;
        no_trailing(outer)?;
        let mut tp = list_payload(&mut p)?;
        let mut transactions = Vec::new();
        while !tp.is_empty() {
            let whole = tp;
            let h = Header::decode(&mut tp)?;
            if tp.len() < h.payload_length {
                return Err(alloy_rlp::Error::InputTooShort.into());
            }
            let (payload, rest) = tp.split_at(h.payload_length);
            tp = rest;
            // A string item holds the typed envelope; a list item is a legacy transaction as it stands.
            let env = if h.list {
                &whole[..whole.len() - tp.len()]
            } else {
                payload
            };
            transactions.push(Bytes::copy_from_slice(env));
        }
        let ommers = count_items(list_payload(&mut p)?)?;
        let withdrawals = count_items(list_payload(&mut p)?)?;
        no_trailing(p)?;
        Ok(Self {
            transactions,
            ommers,
            withdrawals,
        })
    }
}

fn count_items(mut buf: &[u8]) -> Result<usize, CodecError> {
    let mut n = 0usize;
    while !buf.is_empty() {
        let h = Header::decode(&mut buf)?;
        if buf.len() < h.payload_length {
            return Err(alloy_rlp::Error::InputTooShort.into());
        }
        buf = &buf[h.payload_length..];
        n += 1;
    }
    Ok(n)
}

/// Consume the next item, which must be a list, and return its payload.
fn list_payload<'a>(buf: &mut &'a [u8]) -> Result<&'a [u8], CodecError> {
    let h = Header::decode(buf)?;
    if !h.list {
        return Err(alloy_rlp::Error::UnexpectedString.into());
    }
    if buf.len() < h.payload_length {
        return Err(alloy_rlp::Error::InputTooShort.into());
    }
    let (payload, rest) = buf.split_at(h.payload_length);
    *buf = rest;
    Ok(payload)
}

fn no_trailing(buf: &[u8]) -> Result<(), CodecError> {
    if buf.is_empty() {
        Ok(())
    } else {
        Err(CodecError::Trailing(buf.len()))
    }
}
