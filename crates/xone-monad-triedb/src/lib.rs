//! Native Rust reader and writer for Monad's TrieDB format (Phase 1).
//!
//! Layouts are facts read from the public execution source (GPL-3.0; behaviour only, no code copied):
//! `ethereum/db/db_snapshot*.{h,cpp}` and `util.cpp` for the snapshot streams, `mpt/detail/db_metadata.hpp`
//! for the file header, `mpt/node.{hpp,cpp}` and `async/config.hpp` for nodes and offsets. Each module says
//! what is verified against a real file and what is not. Everything is behind the `monad` feature.
#![cfg(feature = "monad")]

pub mod build;
pub mod metadata;
pub mod node;
pub mod page;
pub mod read;
pub mod snapshot;
pub mod stateroot;
pub mod store;
pub mod trie;
