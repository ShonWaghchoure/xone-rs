//! Post-freeze Type `0x06` (EIP-8141) post-quantum frame-account primitives.
//!
//! After Stage 3 (`pqV05Stage3Block`), the txpool refuses classical ECDSA transactions and
//! default-VERIFY secp256k1 frame transactions (`"secp256k1 claim frozen for default VERIFY"`).
//! Newcomers and post-freeze operators instead use a deterministic CREATE2 post-quantum frame
//! account whose `VERIFY` frame checks a `Mode::Proof` claim verified by
//! [`PQ_FRAME_VERIFIER_ADDRESS`] (`0x0000...009c`), a pure contract verifier that validates
//! `keccak256(u16_be(scheme_id) || pk) == key` and delegates signature verification to the
//! `0x0101` (`PQ_VERIFY`) precompile.
//!
//! Both [`CREATE2_DEPLOYER_ADDRESS`] (`0x4e59...956c`) and [`PQ_FRAME_VERIFIER_ADDRESS`]
//! (`0x0000...009c`) are installed in place at `pqPostFreezeOnboardingBlock` without altering
//! historical state roots.

use crate::frame::{Frame, FrameTx, Mode, Profile, APPROVE_SCOPE};
use alloy_primitives::{address, hex, keccak256, Address, Bytes, B256, U256};
use std::collections::HashMap;

/// Canonical deterministic CREATE2 deployer proxy (EIP-2470 / Arachnid proxy).
pub const CREATE2_DEPLOYER_ADDRESS: Address = address!("4e59b44847b379578588920ca78fbf26c0b4956c");

/// Runtime bytecode (69 bytes) of the canonical deterministic CREATE2 deployer proxy:
/// takes `salt (32 bytes) || initcode` and returns the 20-byte deployed address.
pub const CREATE2_DEPLOYER_CODE: &[u8] = &hex!(
    "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe0"
    "3601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3"
);

/// Pure EIP-8141 contract verifier wrapping the `0x0101` (`PQ_VERIFY`) precompile.
/// Placed at `0x0000...009c`, adjacent to `PQRegistry` (`0x0000...009b`).
pub const PQ_FRAME_VERIFIER_ADDRESS: Address = address!("000000000000000000000000000000000000009c");

/// Default execution gas budget for the `Mode::Proof` frame calling `0x0000...009c`.
/// Covers ML-DSA-44/65/87 (13k-30k) and SLH-DSA-SHA2-128s (105k) plus ABI marshaling and cold
/// account access while staying well below the 300,000 `MAX_VERIFY_GAS` pool cap.
pub const DEFAULT_PROOF_EXEC_GAS: u64 = 150_000;

/// Default execution gas budget for the `Mode::Default` CREATE2 deploy frame.
pub const DEFAULT_DEPLOY_EXEC_GAS: u64 = 80_000;

/// Default state gas budget for deploying the 79-byte PQ frame account via CREATE2.
/// Covers `NEW_ACCOUNT` (183,600) + 79-byte code deposit (120,870) = 304,470 < 500,000 pool cap.
pub const DEFAULT_DEPLOY_STATE_GAS: u64 = 350_000;

/// Default execution gas budget for the 79-byte PQ frame account's `Mode::Verify` frame.
pub const DEFAULT_VERIFY_EXEC_GAS: u64 = 25_000;

/// Key hash committed by both `PQRegistry` (`0x009b`) and `PQ_FRAME_VERIFIER` (`0x009c`):
/// `keccak256(u16_be(scheme_id) || pk)`.
pub fn pq_key_hash(scheme_id: u16, pk: &[u8]) -> B256 {
    let mut buf = Vec::with_capacity(2 + pk.len());
    buf.extend_from_slice(&scheme_id.to_be_bytes());
    buf.extend_from_slice(pk);
    keccak256(&buf)
}

/// Pure EVM runtime bytecode of [`PQ_FRAME_VERIFIER_ADDRESS`] (`0x0000...009c`).
///
/// Expects `Mode::Proof` verifier input:
/// `key (32B) || msg (32B) || scheme_id (2B BE) || pk_len (2B BE) || pk (pk_len B) || sig (rest)`.
///
/// Verifies `keccak256(scheme_id || pk) == key` and calls `STATICCALL 0x0101` with canonical
/// Solidity ABI encoding of `(uint256 schemeId, bytes pk, bytes msg, bytes sig)`. Halts with
/// `STOP` on valid signature (returning `true` to `run_proof`) and `REVERT` otherwise.
pub fn pq_frame_verifier_code() -> Vec<u8> {
    let mut a = Asm::default();
    // 1. Bounds check: calldatasize >= 68
    a.push1(68).op(CALLDATASIZE).op(LT).jumpi("fail");

    // 2. pk_len = shr(240, calldataload(66))
    a.push1(66).op(CALLDATALOAD).push1(240).op(SHR);

    // 3. sig_off_cd = 68 + pk_len; revert if calldatasize < sig_off_cd
    a.op(DUP1).push1(68).op(ADD);
    a.op(DUP1).op(CALLDATASIZE).op(LT).jumpi("fail");

    // 4. sig_len = calldatasize - sig_off_cd -> stack: [pk_len, sig_off_cd, sig_len]
    a.op(DUP1).op(CALLDATASIZE).op(SUB);

    // 5. Verify keccak256(calldata[64..66] || calldata[68..68+pk_len]) == calldata[0..32]
    a.push1(2).push1(64).op(PUSH0).op(CALLDATACOPY);
    a.op(DUP3).push1(68).push1(2).op(CALLDATACOPY);
    a.op(DUP3).push1(2).op(ADD).op(PUSH0).op(KECCAK256);
    a.op(PUSH0).op(CALLDATALOAD).op(EQ).op(ISZERO).jumpi("fail");

    // 6. ABI offsets for 0x0101(uint256 schemeId, bytes pk, bytes msg, bytes sig)
    // pk_padded = (pk_len + 31) & !31
    a.op(DUP3).push1(31).op(ADD).push1(31).op(NOT).op(AND);
    // msg_off = 160 + pk_padded
    a.op(DUP1).push1(160).op(ADD);
    // sig_off = msg_off + 64
    a.op(DUP1).push1(64).op(ADD);
    // sig_padded = (sig_len + 31) & !31
    a.op(DUP4).push1(31).op(ADD).push1(31).op(NOT).op(AND);
    // total_len = sig_off + 32 + sig_padded
    a.op(DUP1).op(DUP3).op(ADD).push1(32).op(ADD);

    // Stack (top = DUP1):
    // DUP1=total_len, DUP2=sig_padded, DUP3=sig_off, DUP4=msg_off,
    // DUP5=pk_padded, DUP6=sig_len, DUP7=sig_off_cd, DUP8=pk_len

    // 7. Write ABI head
    a.push1(64)
        .op(CALLDATALOAD)
        .push1(240)
        .op(SHR)
        .op(PUSH0)
        .op(MSTORE);
    a.push1(128).push1(32).op(MSTORE);
    a.op(DUP4).push1(64).op(MSTORE);
    a.op(DUP3).push1(96).op(MSTORE);

    // 8. Write pk tail at mem[128..] (zero trailing padding word first)
    a.op(PUSH0).op(DUP6).push1(128).op(ADD).op(MSTORE);
    a.op(DUP8).push1(128).op(MSTORE);
    a.op(DUP8).push1(68).push1(160).op(CALLDATACOPY);

    // 9. Write msg tail at mem[msg_off..]
    a.push1(32).op(DUP5).op(MSTORE);
    a.push1(32)
        .op(CALLDATALOAD)
        .op(DUP5)
        .push1(32)
        .op(ADD)
        .op(MSTORE);

    // 10. Write sig tail at mem[sig_off..] (zero trailing padding word first)
    a.op(PUSH0).op(DUP3).op(DUP5).op(ADD).op(MSTORE);
    a.op(DUP6).op(DUP4).op(MSTORE);
    a.op(DUP6)
        .op(DUP8)
        .op(DUP5)
        .push1(32)
        .op(ADD)
        .op(CALLDATACOPY);

    // 11. STATICCALL(gas(), 0x0101, 0, total_len, 0, 32)
    a.push1(32)
        .op(PUSH0)
        .op(DUP3)
        .op(PUSH0)
        .push2(0x0101)
        .op(GAS)
        .op(STATICCALL);

    // 12. Require ok == 1 && returndatasize == 32 && mload(0) == 1
    a.op(ISZERO).jumpi("fail");
    a.op(RETURNDATASIZE)
        .push1(32)
        .op(EQ)
        .op(ISZERO)
        .jumpi("fail");
    a.op(PUSH0)
        .op(MLOAD)
        .push1(1)
        .op(EQ)
        .op(ISZERO)
        .jumpi("fail");
    a.op(STOP);

    a.label("fail").op(PUSH0).op(PUSH0).op(REVERT);
    a.finish()
}

/// Minimal 79-byte runtime bytecode for a PQ frame account bound to `key_hash`.
///
/// - When called by `FRAME_ENTRY_POINT` (`0x0000...00aa`, i.e. during a `Mode::Verify` frame):
///   checks `HASCLAIM(PQ_FRAME_VERIFIER_ADDRESS, key_hash, TXPARAM(8))` and executes
///   `APPROVE(APPROVE_SCOPE)` (`0x03`) if the claim holds, else reverts.
/// - When called by any other caller (e.g. incoming XDC transfer or `PQOwnerVault.vaultSweepPQ`):
///   immediately `STOP`s so the account can receive XDC cleanly both before and after deployment.
pub fn pq_frame_account_runtime(key_hash: B256) -> Vec<u8> {
    let mut a = Asm::default();
    a.op(CALLER).push1(0xaa).op(EQ).jumpi("verify");
    a.op(STOP);
    a.label("verify");
    a.push1(8).op(TXPARAM);
    a.push32(key_hash.as_slice());
    a.push20(PQ_FRAME_VERIFIER_ADDRESS.as_slice());
    a.op(HASCLAIM);
    a.op(ISZERO).jumpi("fail");
    a.push1(APPROVE_SCOPE).op(PUSH0).op(PUSH0).op(APPROVE);
    a.label("fail").op(PUSH0).op(PUSH0).op(REVERT);
    a.finish()
}

/// CREATE2 initcode that deploys [`pq_frame_account_runtime`] (no storage writes).
pub fn pq_frame_account_initcode(key_hash: B256) -> Vec<u8> {
    let runtime = pq_frame_account_runtime(key_hash);
    debug_assert!(runtime.len() <= usize::from(u8::MAX));
    let rt_len = u8::try_from(runtime.len()).unwrap_or(u8::MAX);
    // 10-byte prefix: PUSH1 rt_len | DUP1 | PUSH1 10 | PUSH0 | CODECOPY | PUSH0 | RETURN
    let mut out = Vec::with_capacity(10 + runtime.len());
    out.extend_from_slice(&[
        PUSH1, rt_len, DUP1, PUSH1, 10, PUSH0, CODECOPY, PUSH0, RETURN,
    ]);
    // Fix the offset to match exact prefix length (9 bytes).
    out[4] = 9;
    out.extend_from_slice(&runtime);
    out
}

/// Deterministic CREATE2 address of the PQ frame account for `(key_hash, salt)`.
pub fn derive_pq_frame_account_address(key_hash: B256, salt: B256) -> Address {
    let initcode = pq_frame_account_initcode(key_hash);
    CREATE2_DEPLOYER_ADDRESS.create2_from_code(salt, &initcode)
}

/// Calldata for the `Mode::Default` deploy frame targeting [`CREATE2_DEPLOYER_ADDRESS`]:
/// `salt (32 bytes) || initcode`.
pub fn deploy_frame_data(key_hash: B256, salt: B256) -> Bytes {
    let initcode = pq_frame_account_initcode(key_hash);
    let mut out = Vec::with_capacity(32 + initcode.len());
    out.extend_from_slice(salt.as_slice());
    out.extend_from_slice(&initcode);
    out.into()
}

/// Calldata for the `Mode::Proof` frame targeting [`PQ_FRAME_VERIFIER_ADDRESS`]:
/// `key_hash (32B) || zero_msg (32B, resolved to signature_hash) || scheme_id (2B BE) || pk_len (2B BE) || pk || sig`.
pub fn proof_frame_data(scheme_id: u16, pk: &[u8], sig: &[u8]) -> Bytes {
    let key_hash = pq_key_hash(scheme_id, pk);
    let pk_len = u16::try_from(pk.len()).unwrap_or(u16::MAX);
    let mut out = Vec::with_capacity(68 + pk.len() + sig.len());
    out.extend_from_slice(key_hash.as_slice());
    out.extend_from_slice(&[0u8; 32]);
    out.extend_from_slice(&scheme_id.to_be_bytes());
    out.extend_from_slice(&pk_len.to_be_bytes());
    out.extend_from_slice(pk);
    out.extend_from_slice(sig);
    out.into()
}

/// Parameters for building a signed Type `0x06` PQ frame transaction.
#[derive(Debug, Clone)]
pub struct PqFrameTxRequest {
    pub chain_id: u64,
    pub nonce: u64,
    pub scheme_id: u16,
    pub pk: Vec<u8>,
    pub sig_len: usize,
    pub salt: B256,
    pub include_deploy: bool,
    pub max_fee: u128,
    pub max_priority_fee: u128,
    pub proof_exec_gas: u64,
    pub deploy_exec_gas: u64,
    pub deploy_state_gas: u64,
    pub verify_exec_gas: u64,
    /// One or more `Mode::Sender` calls to execute after validation.
    pub sender_frames: Vec<Frame>,
}

/// Build and sign a Type `0x06` (`Profile::Hegota0`) PQ frame transaction.
///
/// The `sign_fn` callback receives the 32-byte EIP-8141 `signature_hash` and must return a PQ
/// signature of exact length `req.sig_len` for `(req.scheme_id, &req.pk)`.
pub fn build_signed_pq_frame_tx(
    req: &PqFrameTxRequest,
    sign_fn: impl FnOnce(&[u8; 32]) -> Result<Vec<u8>, String>,
) -> Result<FrameTx, String> {
    let key_hash = pq_key_hash(req.scheme_id, &req.pk);
    let sender = derive_pq_frame_account_address(key_hash, req.salt);
    let placeholder_sig = vec![0u8; req.sig_len];

    let mut frames =
        Vec::with_capacity(2 + usize::from(req.include_deploy) + req.sender_frames.len());
    frames.push(Frame {
        mode: Mode::Proof,
        flags: 0,
        to: Some(PQ_FRAME_VERIFIER_ADDRESS),
        execution_gas: req.proof_exec_gas,
        state_gas: 0,
        value: U256::ZERO,
        data: proof_frame_data(req.scheme_id, &req.pk, &placeholder_sig),
    });
    if req.include_deploy {
        frames.push(Frame {
            mode: Mode::Default,
            flags: 0,
            to: Some(CREATE2_DEPLOYER_ADDRESS),
            execution_gas: req.deploy_exec_gas,
            state_gas: req.deploy_state_gas,
            value: U256::ZERO,
            data: deploy_frame_data(key_hash, req.salt),
        });
    }
    frames.push(Frame {
        mode: Mode::Verify,
        flags: APPROVE_SCOPE,
        to: None,
        execution_gas: req.verify_exec_gas,
        state_gas: 0,
        value: U256::ZERO,
        data: Bytes::new(),
    });
    frames.extend(req.sender_frames.iter().cloned());

    let fee_bytes = |v: u128| -> Bytes {
        let be = v.to_be_bytes();
        let first = be.iter().position(|&b| b != 0).unwrap_or(be.len());
        Bytes::copy_from_slice(&be[first..])
    };
    let mut tx = FrameTx {
        profile: Profile::Hegota0,
        chain_id: req.chain_id,
        nonce_keys: vec![],
        nonce_seq: req.nonce,
        sender,
        frames,
        max_fee: fee_bytes(req.max_fee),
        max_priority_fee: fee_bytes(req.max_priority_fee),
        blob_hashes: vec![],
    };
    let sig_hash = tx.signature_hash();
    let sig = sign_fn(sig_hash.as_ref())?;
    if sig.len() != req.sig_len {
        return Err(format!(
            "PQ signature length mismatch: expected {} bytes, got {}",
            req.sig_len,
            sig.len()
        ));
    }
    tx.frames[0].data = proof_frame_data(req.scheme_id, &req.pk, &sig);
    debug_assert_eq!(tx.signature_hash(), sig_hash);
    Ok(tx)
}

// ---------------------------------------------------------------- minimal EVM assembler

const STOP: u8 = 0x00;
const ADD: u8 = 0x01;
const SUB: u8 = 0x03;
const LT: u8 = 0x10;
const EQ: u8 = 0x14;
const ISZERO: u8 = 0x15;
const AND: u8 = 0x16;
const NOT: u8 = 0x19;
const SHR: u8 = 0x1c;
const KECCAK256: u8 = 0x20;
const CALLER: u8 = 0x33;
const CALLDATALOAD: u8 = 0x35;
const CALLDATASIZE: u8 = 0x36;
const CALLDATACOPY: u8 = 0x37;
const CODECOPY: u8 = 0x39;
const RETURNDATASIZE: u8 = 0x3d;
const MLOAD: u8 = 0x51;
const MSTORE: u8 = 0x52;
const JUMPI: u8 = 0x57;
const GAS: u8 = 0x5a;
const JUMPDEST: u8 = 0x5b;
const PUSH0: u8 = 0x5f;
const PUSH1: u8 = 0x60;
const PUSH2: u8 = 0x61;
const PUSH20: u8 = 0x73;
const PUSH32: u8 = 0x7f;
const DUP1: u8 = 0x80;
const DUP3: u8 = 0x82;
const DUP4: u8 = 0x83;
const DUP5: u8 = 0x84;
const DUP6: u8 = 0x85;
const DUP8: u8 = 0x87;
const APPROVE: u8 = 0xaa;
const TXPARAM: u8 = 0xb0;
const HASCLAIM: u8 = 0xb4;
const RETURN: u8 = 0xf3;
const STATICCALL: u8 = 0xfa;
const REVERT: u8 = 0xfd;

#[derive(Default)]
struct Asm {
    code: Vec<u8>,
    labels: HashMap<&'static str, usize>,
    fixups: Vec<(usize, &'static str)>,
}

impl Asm {
    fn op(&mut self, o: u8) -> &mut Self {
        self.code.push(o);
        self
    }
    fn push1(&mut self, v: u8) -> &mut Self {
        self.code.push(PUSH1);
        self.code.push(v);
        self
    }
    fn push2(&mut self, v: u16) -> &mut Self {
        self.code.push(PUSH2);
        self.code.extend_from_slice(&v.to_be_bytes());
        self
    }
    fn push20(&mut self, bytes: &[u8]) -> &mut Self {
        debug_assert_eq!(bytes.len(), 20);
        self.code.push(PUSH20);
        self.code.extend_from_slice(bytes);
        self
    }
    fn push32(&mut self, bytes: &[u8]) -> &mut Self {
        debug_assert_eq!(bytes.len(), 32);
        self.code.push(PUSH32);
        self.code.extend_from_slice(bytes);
        self
    }
    fn label(&mut self, name: &'static str) -> &mut Self {
        self.labels.insert(name, self.code.len());
        self.op(JUMPDEST)
    }
    fn jumpi(&mut self, target: &'static str) -> &mut Self {
        self.code.push(PUSH2);
        let at = self.code.len();
        self.code.extend_from_slice(&[0, 0]);
        self.fixups.push((at, target));
        self.op(JUMPI)
    }
    fn finish(mut self) -> Vec<u8> {
        for (at, name) in self.fixups {
            let dst = self.labels[name];
            let b = u16::try_from(dst).unwrap_or(u16::MAX).to_be_bytes();
            self.code[at] = b[0];
            self.code[at + 1] = b[1];
        }
        self.code
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_runtime_and_initcode_are_compact_and_deterministic() {
        let kh = pq_key_hash(0x0002, &[0xabu8; 1952]);
        let rt = pq_frame_account_runtime(kh);
        let init = pq_frame_account_initcode(kh);
        assert!(rt.len() <= 96, "runtime too large: {}", rt.len());
        assert_eq!(init.len(), 9 + rt.len());
        let addr1 = derive_pq_frame_account_address(kh, B256::ZERO);
        let addr2 = derive_pq_frame_account_address(kh, B256::ZERO);
        assert_eq!(addr1, addr2);
        assert_ne!(addr1, Address::ZERO);
        assert_ne!(
            addr1,
            derive_pq_frame_account_address(kh, B256::repeat_byte(1))
        );
    }

    #[test]
    fn verifier_bytecode_builds_cleanly() {
        let code = pq_frame_verifier_code();
        assert!(code.len() < 256, "verifier too large: {}", code.len());
    }
}
