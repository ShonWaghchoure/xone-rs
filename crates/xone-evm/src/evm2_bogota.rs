//! Bogota on evm2 (cargo feature `evm2-backend`): the opcodes revm runs under
//! [`XdcRules::bogota`](crate::spec::XdcRules::bogota) outside frame transactions, as one evm2
//! instruction table ([`execution_config`]) on Amsterdam's. It is the evm2 twin of
//! [`crate::bogota`]:
//!
//! - EIP-7851 `SETSELFDELEGATE` (0xA7, [`crate::evm2_self_delegate`]) and the CALL opcodes that
//!   resolve an `0xef0101` callee; `SELFDESTRUCT` is Amsterdam's, as EELS 58942c65 has it
//!   (EIP-4758 and EIP-8298 were dropped).
//!
//! The EIP-8141 frame opcodes (0xAA, 0xB0 to 0xB7) halt outside a frame transaction on revm; on
//! evm2 they are unassigned in Amsterdam's table and halt the same way. Frame transactions run
//! on revm only. EIP-8151 ECRECOVER is in [`crate::evm2_precompiles`].

use crate::evm2_xdc_tx::XdcTypes;
use ::evm2::{interpreter::InstrStop, EvmConfig, ExecutionConfig, OpcodeConfig, SpecId};
use evm2_macros::instruction;

#[instruction(no_stack_preamble, EvmTypes = XdcTypes)]
fn vouch(cx: _) -> Result {
    if cx.state.is_static() {
        return Err(InstrStop::StateChangeDuringStaticCall);
    }
    let [key, value] = stack.popn::<2>()?;
    let address = cx.state.message().destination;
    if let Some(vouches) = cx.state.host().ext_mut().vouches.as_mut() {
        vouches.set(address, key, value);
    }
    Ok(())
}

/// Amsterdam's instruction table with the Bogota opcodes, and with the EIP-7709 `BLOCKHASH` when
/// `EIP7709` (the devnet row [`XdcRules::eip7709`](crate::spec::XdcRules::eip7709)).
#[allow(missing_copy_implementations, missing_debug_implementations)]
pub(crate) struct BogotaConfig<const EIP7709: bool, const HEGOTA1: bool>(());

impl<const EIP7709: bool, const HEGOTA1: bool> EvmConfig<XdcTypes>
    for BogotaConfig<EIP7709, HEGOTA1>
{
    const BASE_SPEC_ID: SpecId = SpecId::AMSTERDAM;
    const OPCODE_CONFIG: &'static OpcodeConfig<XdcTypes> = &opcodes::<EIP7709, HEGOTA1>();
}

const fn opcodes<const EIP7709: bool, const HEGOTA1: bool>() -> OpcodeConfig<XdcTypes> {
    // 0xFF keeps Amsterdam's SELFDESTRUCT: on hegota-devnet-1, where it is EIP-4758 SENDALL, a
    // run that destroys an account is handed to revm. 0xA7 is EIP-7851 SETSELFDELEGATE, with the
    // CALL opcodes resolving an 0xef0101 callee
    let mut c = crate::evm2_self_delegate::with_self_delegate(OpcodeConfig::<XdcTypes>::base::<
        BogotaConfig<EIP7709, HEGOTA1>,
    >());
    if HEGOTA1 {
        c.set_instruction::<vouch>(crate::vouch::OPCODE, crate::vouch::GAS);
    }
    if EIP7709 {
        crate::evm2_eip7709::with_eip7709(c)
    } else {
        c
    }
}

/// The Bogota instruction table, with the EIP-7709 `BLOCKHASH` when `eip7709`.
pub(crate) fn execution_config(eip7709: bool, hegota1: bool) -> ExecutionConfig<XdcTypes> {
    match (eip7709, hegota1) {
        (true, true) => ExecutionConfig::for_config::<BogotaConfig<true, true>>(),
        (true, false) => ExecutionConfig::for_config::<BogotaConfig<true, false>>(),
        (false, true) => ExecutionConfig::for_config::<BogotaConfig<false, true>>(),
        (false, false) => ExecutionConfig::for_config::<BogotaConfig<false, false>>(),
    }
}
