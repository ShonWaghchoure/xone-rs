//! Phase 1 adapter for Monad's own open-source consensus node.
//!
//! The consensus node runs beside xOneRS as a separate process. It writes a ledger directory (`headers/<id>`,
//! `bodies/<id>`, symlinks `headers/proposed_head` and `headers/finalized_head`); the execution side tails it.
//! This crate is that execution side for xOneRS: [`ledger`] reads the files, [`codec`] decodes the consensus
//! messages, [`adapter`] runs each finalized block through a [`adapter::BlockExecutor`] and [`check`] compares
//! our results with the delayed results (D = 3) that later headers carry.
//!
//! Layouts are facts read from the public execution source (GPL-3.0, behaviour only, no code copied); see
//! `codec` for what is verified. Everything is behind the `monad` feature.
#![cfg(feature = "monad")]

pub mod adapter;
pub mod check;
pub mod codec;
pub mod ledger;
pub mod sink;
#[cfg(feature = "testkit")]
pub mod testkit;
pub mod triedb;
