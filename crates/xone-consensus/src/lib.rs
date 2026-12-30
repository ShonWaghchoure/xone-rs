//! XDPoS consensus rules of xOne: the V1 rules, the V2 signer safety unit and the exact header
//! and body validation.
#![forbid(unsafe_code)]

#[cfg(all(feature = "pq-devnet", feature = "pq-profiles-lab"))]
compile_error!("the `pq-devnet` and `pq-profiles-lab` features must not be on together");

pub mod chain;
#[cfg(feature = "monad")]
pub mod monad_bft;
#[cfg(feature = "monad")]
pub mod monad_block_check;
#[cfg(feature = "monad")]
pub mod monad_diff;
#[cfg(feature = "monad")]
pub mod monad_diff_live;
#[cfg(feature = "monad")]
pub mod monad_epoch;
#[cfg(feature = "monad")]
pub mod monad_follow;
#[cfg(feature = "monad")]
pub mod monad_forkpoint;
#[cfg(feature = "monad")]
pub mod monad_leader;
#[cfg(feature = "monad")]
pub mod monad_metrics;
#[cfg(feature = "monad")]
pub mod monad_nec;
#[cfg(feature = "monad")]
pub mod monad_round;
#[cfg(feature = "monad")]
pub mod monad_safety;
#[cfg(feature = "monad")]
pub mod monad_tc;
#[cfg(feature = "monad")]
pub mod monad_verify;
#[cfg(feature = "monad")]
pub mod monad_wire;
pub mod penalty;
pub mod reward;
/// The shared in-memory [`chain::BlockReader`] of the tests of every crate (feature `testkit`).
#[cfg(any(test, feature = "testkit"))]
pub mod testkit;
pub mod unit;
pub mod v1;
pub mod v2;
pub mod verify;
