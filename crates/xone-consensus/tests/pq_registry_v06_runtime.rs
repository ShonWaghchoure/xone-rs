//! Preserve the original v0.6 bytecode independently of future contract builds.
use alloy_primitives::{b256, hex, keccak256};

#[test]
fn historical_v06_registry_runtime_matches_its_code_hash() -> Result<(), hex::FromHexError> {
    let code = hex::decode(include_str!("../contracts/PQRegistry.v06.bin-runtime").trim())?;
    assert_eq!(code.len(), 22_267);
    assert_eq!(
        keccak256(&code),
        b256!("be312cedfc41afc81ac6a5f9ec5103663f338fb2f95f24d1a327021ba3c3ef7e")
    );
    Ok(())
}
