//! Exact header and body validation, as every accepting node runs it. Pure functions
//! with typed errors; no I/O, no clock, no configuration switch. The rules and their
//! geth-XDC lines are in `spec/consensus/`.

mod body;
mod error;
mod eth_header;
mod header;

pub use body::{
    decode_body_epoch_proof, encode_body_epoch_proof, tx_recipient, Body, BodyVerifier, Receipt,
    SizeBudget, MAX_BODY_EPOCH_PROOF_BYTES,
};
pub use error::{BodyError, HeaderError};
pub use eth_header::{
    calc_difficulty, next_excess_blob_gas, validate_header, validate_ommers, Ancestor,
    EMPTY_OMMERS, OMMER_ANCESTORS,
};
pub use header::{Context, Derive, HeaderVerifier, PqKeys, V1Context, V2Context};
