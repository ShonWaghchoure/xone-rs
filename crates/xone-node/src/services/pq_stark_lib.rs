//! The v1 STARK epoch proof aggregator (`labs/pq/stark-epoch`), run as a child process so that no node
//! build links leanMultisig and the node keeps `forbid(unsafe_code)`. Devnet only.
//!
//! `XONE_PQ_STARK_BIN`: path of the lab binary (`pq-lab-stark-epoch`, built with `--features pq-devnet`).
//! Its `verify-attestation` subcommand reads `proof_len u32_le | proof | message[32] | leaf u32_le |
//! n u16_le | n x key[52]` on stdin and exits 0 only if `leansig_epoch_attestation_verify` returns 0 (the
//! C ABI of `include/leansig_epoch_verifier.h`). Its `prove-attestation` subcommand reads
//! `message[32] | leaf u32_le | n u16_le | n x key[52] | n x signature[2536]` and writes the proof on stdout.
//! Proving runs one at a time (leanMultisig keeps a per-process arena).
//!
//! Without the variable nothing registers and a STARK epoch proof is refused: the import fails closed.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Mutex;

use std::sync::OnceLock;
use xone_consensus::v2::pq_epoch_prover::EpochProverError;

use xone_consensus::v2::pq_epoch_stark::{verify_stark_payload_with, StarkExpected, StarkLib};

static LIB: OnceLock<Box<dyn StarkLib>> = OnceLock::new();

/// The registered aggregator, if any.
pub fn stark_lib() -> Option<&'static dyn StarkLib> {
    LIB.get().map(|b| &**b)
}

/// Verifies STARK payload bytes through the registered aggregator. False when none is registered.
pub fn verify_stark_payload(want: &StarkExpected, bytes: &[u8]) -> bool {
    stark_lib().is_some_and(|lib| verify_stark_payload_with(lib, want, bytes))
}

/// The registered aggregator as a value, for the backend factory.
#[derive(Clone, Copy, Debug, Default)]
pub struct RegisteredLib;

impl StarkLib for RegisteredLib {
    fn verify(&self, proof: &[u8], message: &[u8; 32], leaf: u32, keys: &[[u8; 52]]) -> bool {
        stark_lib().is_some_and(|l| l.verify(proof, message, leaf, keys))
    }

    fn prove(
        &self,
        message: &[u8; 32],
        leaf: u32,
        keys: &[[u8; 52]],
        sigs: &[Vec<u8>],
    ) -> Result<Vec<u8>, EpochProverError> {
        stark_lib()
            .ok_or(EpochProverError::BackendFailed)?
            .prove(message, leaf, keys, sigs)
    }
}

/// Registers the binary named by `XONE_PQ_STARK_BIN`. False when none was registered.
pub fn register_from_env() -> bool {
    std::env::var_os("XONE_PQ_STARK_BIN")
        .map(PathBuf::from)
        .is_some_and(|bin| {
            LIB.set(Box::new(ChildLib {
                bin,
                one_at_a_time: Mutex::new(()),
            }))
            .is_ok()
        })
}

struct ChildLib {
    bin: PathBuf,
    one_at_a_time: Mutex<()>,
}

impl ChildLib {
    /// Runs `sub` with `input` on stdin; its stdout when it exits 0.
    // ponytail: no child timeout; the daemon's circuit breaker stops proving after 3 failures
    fn run(&self, sub: &str, input: &[u8]) -> Option<Vec<u8>> {
        let _one = self
            .one_at_a_time
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut child = Command::new(&self.bin)
            .arg(sub)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        child.stdin.take()?.write_all(input).ok()?;
        let out = child.wait_with_output().ok()?;
        out.status.success().then_some(out.stdout)
    }
}

fn keys_input(message: &[u8; 32], leaf: u32, keys: &[[u8; 52]]) -> Option<Vec<u8>> {
    let n = u16::try_from(keys.len())
        .ok()
        .filter(|n| (1..=108).contains(n))?;
    let mut b = message.to_vec();
    b.extend_from_slice(&leaf.to_le_bytes());
    b.extend_from_slice(&n.to_le_bytes());
    keys.iter().for_each(|k| b.extend_from_slice(k));
    Some(b)
}

impl StarkLib for ChildLib {
    fn verify(&self, proof: &[u8], message: &[u8; 32], leaf: u32, keys: &[[u8; 52]]) -> bool {
        let Some(rest) = keys_input(message, leaf, keys) else {
            return false;
        };
        let Ok(len) = u32::try_from(proof.len()) else {
            return false;
        };
        let mut input = len.to_le_bytes().to_vec();
        input.extend_from_slice(proof);
        input.extend_from_slice(&rest);
        self.run("verify-attestation", &input).is_some()
    }

    fn prove(
        &self,
        message: &[u8; 32],
        leaf: u32,
        keys: &[[u8; 52]],
        sigs: &[Vec<u8>],
    ) -> Result<Vec<u8>, EpochProverError> {
        if keys.len() != sigs.len() {
            return Err(EpochProverError::BadInput);
        }
        let mut input = keys_input(message, leaf, keys).ok_or(EpochProverError::BadInput)?;
        sigs.iter().for_each(|s| input.extend_from_slice(s));
        self.run("prove-attestation", &input)
            .filter(|p| !p.is_empty())
            .ok_or(EpochProverError::BackendFailed)
    }
}
