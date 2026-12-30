use alloy_primitives::{keccak256, Address, U256};
use std::collections::HashMap;

pub(crate) const OPCODE: u8 = 0xa5;
pub(crate) const GAS: u16 = 100;

pub(crate) fn key(input: &[u8]) -> U256 {
    let mut words = [0; 128];
    let len = input.len().min(words.len());
    words[..len].copy_from_slice(&input[..len]);
    U256::from_be_bytes(keccak256(words).0)
}

type Slot = (Address, U256);

#[derive(Default, Debug)]
pub(crate) struct Vouches {
    values: HashMap<Slot, U256>,
    undo: Vec<(Slot, Option<U256>)>,
    checkpoints: Vec<usize>,
}

impl Vouches {
    pub(crate) fn get(&self, address: Address, key: U256) -> bool {
        self.values.contains_key(&(address, key))
    }

    pub(crate) fn set(&mut self, address: Address, key: U256, value: U256) {
        let slot = (address, key);
        let previous = if value.is_zero() {
            self.values.remove(&slot)
        } else {
            self.values.insert(slot, value)
        };
        if !self.checkpoints.is_empty() {
            self.undo.push((slot, previous));
        }
    }

    pub(crate) fn checkpoint(&mut self) {
        self.checkpoints.push(self.undo.len());
    }

    pub(crate) fn finish(&mut self, success: bool) {
        if let Some(mark) = self.checkpoints.pop() {
            if !success {
                for (slot, previous) in self.undo.drain(mark..).rev() {
                    if let Some(value) = previous {
                        self.values.insert(slot, value);
                    } else {
                        self.values.remove(&slot);
                    }
                }
            }
            if self.checkpoints.is_empty() {
                self.undo.clear();
            }
        }
    }

    pub(crate) fn clear(&mut self) {
        self.values.clear();
        self.undo.clear();
        self.checkpoints.clear();
    }
}

pub(crate) fn instruction<DB: revm::context_interface::Database + crate::journal::StorageProbe>(
    cx: revm::interpreter::InstructionContext<
        '_,
        crate::handler::XdcCtx<DB>,
        revm::interpreter::interpreter::EthInterpreter,
    >,
) -> revm::interpreter::InstructionExecResult {
    use revm::interpreter::{
        interpreter_types::{InputsTr, RuntimeFlag},
        InstructionResult,
    };
    if cx.interpreter.runtime_flag.is_static() {
        return Err(InstructionResult::StateChangeDuringStaticCall);
    }
    let [key, value] = cx
        .interpreter
        .stack
        .popn()
        .ok_or(InstructionResult::StackUnderflow)?;
    if let Some(vouches) = cx.host.journaled_state.vouches.as_mut() {
        vouches.set(cx.interpreter.input.target_address(), key, value);
    }
    Ok(())
}
