//! Block-execution hooks of the XDPoS PQ Consensus v0.5 devnet migration stages. Built only
//! with the `pq-devnet` feature, and active only on a chain whose genesis schedules the
//! `pqV05Stage1Block` / `pqV05Stage3Block` rows.
//!
//! * [`gap_commit`]: at the end of a gap block, from migration Stage 1 on, writes slot 7
//!   (`pqKeysRoot[epoch]`) and slot 8 (`latestCommittedEpoch`) of the standalone `PQRegistry`
//!   at `0x0000…009b` for the next epoch's active candidate key set.
//! * [`exit_dispatch`]: after each successful transaction, from Stage 3 on, runs the `0x88`
//!   system calls for the `ExitPath2Requested` logs of that transaction, each from the legacy
//!   owner named in the log (`msg.sender` is what `0x88` checks). After a successful
//!   `0x88.withdraw`, the balance the call credited to the legacy owner is moved on to the
//!   log's `sweepTo` ([`sweep_withdrawn`]).
//!
//! Both are complete no-ops when the stage rows are `Never`, which is every live network.
//!
//! Side-channel note: the hooks read public chain state, public logs and public configuration
//! only; no secret key material is handled, so no constant-time requirement applies here.

use alloy_primitives::{keccak256, Address, Log, B256, U256};
use xone_chainspec::{ChainSpec, PqMigrationStage};
use xone_consensus::v2::pq_keys_root::ActiveKeyLeaf;
use xone_consensus::v2::pq_registry_a1::{
    candidate_resign_clear_writes, read_candidate_record, PQ_REGISTRY_A1_ADDRESS,
};
use xone_consensus::v2::pq_v05_wiring::{gap_block_commit, post_tx_exit_dispatch};
use xone_evm::engine::{system_call_with_caller, BlockEvm, SystemCallError};
use xone_evm::handler::XdcEvm;
use xone_state::system_contracts::validator_0x88;

use crate::overlay::Overlay;
use crate::{Env, ExecError};
use xone_primitives::WideBalance;
use xone_state::StateRead;

/// True when any migration stage is scheduled and active at `number`.
pub(crate) fn stage_active(spec: &ChainSpec, number: u64) -> bool {
    spec.pq_migration_stage(number) >= PqMigrationStage::Stage1Registration
}

/// True when Stage 3 (ECDSA freeze) or a later stage is active at `number`.
pub(crate) fn stage3_active(spec: &ChainSpec, number: u64) -> bool {
    spec.pq_migration_stage(number) >= PqMigrationStage::Stage3EcdsaFreeze
}

fn registry_slot<V: StateRead, E: Env>(db: &Overlay<'_, V, E>, slot: B256) -> U256 {
    db.slot(PQ_REGISTRY_A1_ADDRESS, slot)
}

/// Active candidate PQ keys at `epoch`, read from the `0x88` candidate list and slots 3, 14, 15
/// of `0x…009b`. Enforces the `0x88` consensus owner check (WP v0.6 section 7.5) and includes up
/// to two simultaneously active keys per candidate (primary + backup, WP v0.6 section 6.1).
fn active_entries<V: StateRead, E: Env>(db: &Overlay<'_, V, E>, epoch: u64) -> Vec<ActiveKeyLeaf> {
    let mut out = Vec::new();
    for candidate in validator_0x88::candidates(db) {
        let current_owner = validator_0x88::candidate_owner(db, candidate);
        let record = read_candidate_record(candidate, |s| registry_slot(db, s));
        let keys = record.effective_keys_for_owner(epoch, current_owner);
        if let Some(leaf) = ActiveKeyLeaf::from_effective_keys(candidate, &keys) {
            out.push(leaf);
        }
    }
    out
}

/// Topic 0 of `0x88` `Resign(address _owner, address _candidate)`.
fn resign_event_topic() -> B256 {
    keccak256("Resign(address,address)")
}

/// Selector of `0x88` `resign(address)`.
fn resign_selector() -> [u8; 4] {
    let h = keccak256("resign(address)");
    let mut out = [0u8; 4];
    if let Some(src) = h.0.get(..4) {
        out.copy_from_slice(src);
    }
    out
}

/// Extract the resigned candidate address from a `0x88` `Resign(address,address)` log.
fn decode_resign_candidate(log: &Log) -> Option<Address> {
    if log.address != validator_0x88::ADDRESS {
        return None;
    }
    let topics = log.data.topics();
    if topics.first().copied() != Some(resign_event_topic()) {
        return None;
    }
    // Standard 0x88 XDCValidator emits non-indexed Resign(address _owner, address _candidate).
    let cand = if topics.len() == 1 && log.data.data.len() >= 64 {
        Address::from_slice(log.data.data.get(44..64)?)
    } else if topics.len() >= 3 {
        Address::from_word(topics[2])
    } else {
        return None;
    };
    (!cand.is_zero()).then_some(cand)
}

/// Clear and retire a resigned candidate's `PQRegistry` keys in `db`. Returns writes applied.
fn clear_resigned_candidate<V: StateRead, E: Env>(
    db: &mut Overlay<'_, V, E>,
    candidate: Address,
) -> usize {
    let writes = candidate_resign_clear_writes(candidate, |s| registry_slot(db, s));
    let n = writes.len();
    for (slot, val) in writes {
        db.set_slot(PQ_REGISTRY_A1_ADDRESS, slot, val);
    }
    n
}

/// Post-transaction `0x88.resign` execution hook (WP v0.6 section 7.5). Inspects successful
/// transactions from Stage 1 / `PQRegistry` deployment onward for `0x88` `Resign` events and
/// deterministically clears the candidate's active, pending, backup, and registered-owner slots
/// in `PQRegistry` while retiring their key hashes in slot 6, without touching `0x88`.
pub(crate) fn resign_hook<V: StateRead, E: Env>(
    db: &mut Overlay<'_, V, E>,
    spec: &ChainSpec,
    number: u64,
    tx_success: bool,
    logs: &[Log],
) -> usize {
    if !stage_active(spec, number) || !tx_success {
        return 0;
    }
    let mut writes = 0usize;
    for log in logs {
        if let Some(candidate) = decode_resign_candidate(log) {
            writes += clear_resigned_candidate(db, candidate);
        }
    }
    writes
}

/// Commit the next epoch's `PQKeysRoot` at the end of a gap block. Returns the number of
/// storage writes applied (0 when the block is not a committing gap block or no stage is
/// active). A commit the planner refuses (for example an epoch already committed, or an
/// empty key set) is skipped without failing the block, so a re-executed gap block is a
/// no-op.
pub(crate) fn gap_commit<V: StateRead, E: Env>(
    db: &mut Overlay<'_, V, E>,
    spec: &ChainSpec,
    number: u64,
) -> usize {
    let stage = spec.pq_migration_stage(number);
    if stage < PqMigrationStage::Stage1Registration {
        return 0;
    }
    let mut cfg = xone_consensus::v2::pq_registry_a1::read_config(|s| registry_slot(db, s));
    // Slot 0 unset: the registry default is epoch 900, gap 450. Before
    // `pq_gap_commit_spec_epoch_block`, keep that legacy fallback so historical blocks on chains
    // launched with slot 0 unset (such as chain 5150) re-execute with identical state roots.
    // From the activation block on, an unset slot-0 field follows the chain spec's XDPoS epoch/gap
    // so `pqKeysRoot[epoch]` is indexed by consensus epochs; an explicit non-zero slot-0 field
    // always takes precedence at every block.
    if spec.pq_gap_commit_spec_epoch_block.is_active(number) {
        let raw = registry_slot(
            db,
            B256::from(U256::from(xone_consensus::v2::pq_registry_a1::SLOT_CONFIG)),
        );
        if raw & U256::from(u64::MAX) == U256::ZERO && spec.xdpos.epoch != 0 {
            cfg.epoch_len = spec.xdpos.epoch;
        }
        if (raw >> 64) & U256::from(u64::MAX) == U256::ZERO && spec.xdpos.gap != 0 {
            cfg.gap_len = spec.xdpos.gap;
        }
    }
    if !xone_consensus::v2::pq_v05_wiring::is_gap_block(number, cfg.epoch_len, cfg.gap_len) {
        return 0;
    }
    let epoch = xone_consensus::v2::pq_v05_wiring::epoch_of_gap_block(number, cfg.epoch_len);
    let entries = active_entries(db, epoch);
    let Ok(writes) = gap_block_commit(stage, number, &cfg, &entries, |s| registry_slot(db, s))
    else {
        return 0;
    };
    let n = writes.len();
    for w in writes {
        db.set_slot(PQ_REGISTRY_A1_ADDRESS, w.slot, w.value);
    }
    n
}

/// Selector of `0x88` `withdraw(uint256,uint256)`, the only Exit Path 2 call that credits the
/// legacy owner.
fn withdraw_selector() -> [u8; 4] {
    let h = keccak256("withdraw(uint256,uint256)");
    let mut out = [0u8; 4];
    if let Some(src) = h.0.get(..4) {
        out.copy_from_slice(src);
    }
    out
}

/// The true balance of `a` in the block state so far; zero for an account that does not exist.
fn balance_of<V: StateRead, E: Env>(db: &Overlay<'_, V, E>, a: Address) -> WideBalance {
    db.account(a)
        .map_or_else(WideBalance::default, |x| x.balance)
}

/// Big-endian bytes of a balance, left-padded to the 40-byte (320-bit) codec width.
fn padded(v: &WideBalance) -> [u8; 40] {
    let bytes = v.to_be_bytes();
    let mut out = [0u8; 40];
    if let Some(start) = 40usize.checked_sub(bytes.len()) {
        if let Some(dst) = out.get_mut(start..) {
            dst.copy_from_slice(&bytes);
        }
    }
    out
}

/// `after - before` when the balance went up and the increase fits in 256 bits; `None`
/// otherwise (unchanged, decreased, or an increase wider than 256 bits).
fn balance_increase(before: &WideBalance, after: &WideBalance) -> Option<U256> {
    let b = padded(before);
    let a = padded(after);
    if a <= b {
        return None;
    }
    let mut diff = [0u8; 40];
    let mut borrow = 0u16;
    for i in (0..40).rev() {
        let x = u16::from(a.get(i).copied().unwrap_or(0));
        let y = u16::from(b.get(i).copied().unwrap_or(0)) + borrow;
        let (d, next) = if x >= y { (x - y, 0) } else { (x + 256 - y, 1) };
        borrow = next;
        if let (Some(slot), Ok(v)) = (diff.get_mut(i), u8::try_from(d)) {
            *slot = v;
        }
    }
    // bytes 0..8 are the bits above 256
    if diff.get(..8)?.iter().any(|x| *x != 0) {
        return None;
    }
    Some(U256::from_be_slice(diff.get(8..)?))
}

/// Keep the wide-balance side table of the block in step with the block state for `a`.
fn sync_wide<V: StateRead, E: Env, I>(evm: &mut XdcEvm<Overlay<'_, V, E>, I>, a: Address) {
    let bal = evm.block_state().account(a).map(|x| x.balance);
    match bal {
        Some(b) if b.is_wide() => evm.set_wide(a, b),
        _ => evm.forget_wide(&a),
    }
}

/// Move the balance a successful `0x88.withdraw` credited to the legacy owner (`owner`) on to
/// `sweep_to`. `before` is the owner's balance just before the call. Nothing moves when the
/// call did not succeed, the balance did not go up, the increase does not fit in 256 bits, or
/// `sweep_to` is the owner itself or the zero address (the decoder already refuses a zero
/// `sweepTo`). Only the increase moves, so any balance the owner held before stays with it.
/// Returns whether a transfer was applied.
fn sweep_withdrawn<V: StateRead, E: Env, I>(
    evm: &mut XdcEvm<Overlay<'_, V, E>, I>,
    owner: Address,
    sweep_to: Address,
    before: &WideBalance,
    call_ok: bool,
    eip158: bool,
) -> Result<bool, ExecError> {
    if !call_ok || sweep_to == owner || sweep_to.is_zero() {
        return Ok(false);
    }
    let after = balance_of(evm.block_state(), owner);
    let Some(delta) = balance_increase(before, &after) else {
        return Ok(false);
    };
    if delta.is_zero() {
        return Ok(false);
    }
    let db = evm.block_state();
    db.debit(owner, delta, eip158).map_err(ExecError::State)?;
    db.credit(sweep_to, delta, eip158)
        .map_err(ExecError::State)?;
    sync_wide(evm, owner);
    sync_wide(evm, sweep_to);
    Ok(true)
}

/// Run the Exit Path 2 system calls of one transaction's receipt. A reverted or halted
/// system call is committed like the unchecked Ethereum system calls (its reads stay),
/// does not fail the block, and sweeps nothing. After a successful `0x88.withdraw`, the
/// balance increase of the legacy owner is moved to the log's `sweepTo`. Returns the number
/// of calls run.
pub(crate) fn exit_dispatch<V: StateRead, E: Env, I>(
    evm: &mut XdcEvm<Overlay<'_, V, E>, I>,
    spec: &ChainSpec,
    number: u64,
    index: usize,
    tx_success: bool,
    logs: &[Log],
    eip158: bool,
) -> Result<usize, ExecError> {
    let stage = spec.pq_migration_stage(number);
    if stage < PqMigrationStage::Stage3EcdsaFreeze || !tx_success {
        return Ok(0);
    }
    let calls =
        post_tx_exit_dispatch(stage, tx_success, logs).map_err(|e| ExecError::Execution {
            index,
            reason: format!("exit path 2 dispatch: {e:?}"),
        })?;
    let n = calls.len();
    let withdraw = withdraw_selector();
    let resign = resign_selector();
    for c in calls {
        let is_withdraw = c.data.get(..4) == Some(withdraw.as_slice());
        let is_resign = c.to == validator_0x88::ADDRESS
            && c.data.get(..4) == Some(resign.as_slice())
            && c.data.len() >= 36;
        let before = balance_of(evm.block_state(), c.caller);
        let outcome =
            system_call_with_caller(evm, c.caller, c.to, c.data.clone()).map_err(|e| match e {
                SystemCallError::State(err) => ExecError::State(err),
                SystemCallError::Evm(other) => ExecError::Execution {
                    index,
                    reason: format!("exit path 2 system call to {}: {other}", c.to),
                },
            })?;
        evm.commit_tx(eip158).map_err(ExecError::State)?;
        let ok = matches!(outcome, xone_evm::engine::SystemOutcome::Success(_));
        if is_withdraw {
            sweep_withdrawn(evm, c.caller, c.sweep_to, &before, ok, eip158)?;
        } else if is_resign && ok {
            if let Some(bytes) = c.data.get(16..36) {
                let candidate = Address::from_slice(bytes);
                if !candidate.is_zero() {
                    clear_resigned_candidate(evm.block_state(), candidate);
                }
            }
        }
    }
    Ok(n)
}
/// True when the v0.5 PQ equivocation policy is active at `number`.
pub(crate) fn equivocation_active(spec: &ChainSpec, number: u64) -> bool {
    spec.pq_v05_equivocation_policy.active_at(spec, number)
}

/// Enforce one evidence submission: a transaction to `0x...009b` whose calldata carries the
/// evidence selector. The evidence is decoded and verified from the transaction and the
/// registry state alone, then the policy's penalty and key-retirement writes are applied to
/// `0x...009b`. Invalid evidence is ignored and never fails the block. Returns the number of
/// storage writes applied.
pub(crate) fn enforce_equivocation<V: StateRead, E: Env>(
    db: &mut Overlay<'_, V, E>,
    spec: &ChainSpec,
    number: u64,
    to: Option<alloy_primitives::Address>,
    data: &[u8],
    enforced: &mut usize,
) -> usize {
    use xone_consensus::v2::pq_equivocation::{
        penalty_writes, PqEquivocationEvidence, MAX_EVIDENCE_PER_BLOCK,
    };
    if !equivocation_active(spec, number)
        || to != Some(PQ_REGISTRY_A1_ADDRESS)
        || *enforced >= MAX_EVIDENCE_PER_BLOCK
    {
        return 0;
    }
    let Some(decoded) = PqEquivocationEvidence::from_calldata(data) else {
        return 0;
    };
    *enforced += 1;
    let Ok(evidence) = decoded else {
        return 0;
    };
    let Ok(offence) = xone_consensus::v2::pq_equivocation::verify(
        spec,
        &evidence,
        |s| registry_slot(db, s),
        &validator_0x88::candidates(db),
    ) else {
        return 0;
    };
    let writes = penalty_writes(
        &spec.pq_v05_equivocation_policy,
        spec,
        number,
        &offence,
        |s| registry_slot(db, s),
    );
    let n = writes.len();
    for w in writes {
        db.set_slot(PQ_REGISTRY_A1_ADDRESS, w.slot, w.value);
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wide(bytes: &[u8]) -> WideBalance {
        WideBalance::from_be_bytes(bytes)
    }

    #[test]
    fn increase_is_the_exact_positive_difference() {
        let a = WideBalance::from(U256::from(5u64));
        let b = WideBalance::from(U256::from(12u64));
        assert_eq!(balance_increase(&a, &b), Some(U256::from(7u64)));
        assert_eq!(balance_increase(&b, &a), None);
        assert_eq!(balance_increase(&a, &a), None);
    }

    #[test]
    fn increase_across_the_256_bit_edge_and_beyond() {
        // before = 2^256 - 4, after = 2^256 + 4: increase 8
        let mut before = [0xffu8; 32];
        before[31] = 0xfc;
        let after = [
            0x01u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0x04,
        ];
        assert_eq!(
            balance_increase(&wide(&before), &wide(&after)),
            Some(U256::from(8u64))
        );
        // an increase of 2^256 does not fit in 256 bits
        let zero = WideBalance::default();
        let two_256 = [
            0x01u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0,
        ];
        assert_eq!(balance_increase(&zero, &wide(&two_256)), None);
    }
}
