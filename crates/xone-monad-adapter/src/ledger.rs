//! Reader for the consensus node's ledger directory (layout read from `runloop/file_io.cpp` and
//! `runloop_monad.cpp`): `headers/<hex id>`, `bodies/<hex id>`, and the symlinks `headers/proposed_head` and
//! `headers/finalized_head` whose target file stem is the hex id of the head. A file's id is the blake3 of its
//! bytes; a file that does not match its name is refused (the writer may be mid-write or the disk is bad).
//! Read-only: this crate never writes into the ledger.

use crate::codec::{Body, CodecError, ConsensusHeader};
use alloy_primitives::{hex, B256};
use std::path::{Path, PathBuf};

#[derive(Debug, thiserror::Error)]
pub enum LedgerError {
    #[error("ledger file {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("ledger file {0} does not hash to its name")]
    BadChecksum(PathBuf),
    #[error("head link {0} does not name a 32-byte hex id")]
    BadLink(PathBuf),
    #[error("decode {id}: {source}")]
    Decode { id: B256, source: CodecError },
    #[error("chain from the head does not reach block {0}: header {1} is missing")]
    Gap(u64, B256),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Head {
    Proposed,
    Finalized,
}

pub struct Ledger {
    dir: PathBuf,
}

impl Ledger {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    fn read(&self, sub: &str, id: B256) -> Result<Vec<u8>, LedgerError> {
        let path = self.dir.join(sub).join(hex::encode(id));
        let data = std::fs::read(&path).map_err(|source| LedgerError::Io {
            path: path.clone(),
            source,
        })?;
        if ConsensusHeader::file_id(&data) != id {
            return Err(LedgerError::BadChecksum(path));
        }
        Ok(data)
    }

    /// Raw header file bytes (checksum verified), as the consensus node wrote them.
    pub fn header_raw(&self, id: B256) -> Result<Vec<u8>, LedgerError> {
        self.read("headers", id)
    }

    /// Raw body file bytes (checksum verified).
    pub fn body_raw(&self, id: B256) -> Result<Vec<u8>, LedgerError> {
        self.read("bodies", id)
    }

    pub fn header(&self, id: B256) -> Result<ConsensusHeader, LedgerError> {
        ConsensusHeader::decode_auto(&self.read("headers", id)?)
            .map_err(|source| LedgerError::Decode { id, source })
    }

    pub fn body(&self, id: B256) -> Result<Body, LedgerError> {
        Body::decode(&self.read("bodies", id)?).map_err(|source| LedgerError::Decode { id, source })
    }

    /// Id the head link points at; `None` while the node has not written the link yet.
    pub fn head(&self, which: Head) -> Result<Option<B256>, LedgerError> {
        let name = match which {
            Head::Proposed => "proposed_head",
            Head::Finalized => "finalized_head",
        };
        let link = self.dir.join("headers").join(name);
        let target = match std::fs::read_link(&link) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(source) => return Err(LedgerError::Io { path: link, source }),
        };
        let stem = target.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        let bytes = hex::decode(stem).map_err(|_| LedgerError::BadLink(link.clone()))?;
        B256::try_from(bytes.as_slice())
            .map(Some)
            .map_err(|_| LedgerError::BadLink(link))
    }

    /// Blocks of `which` chain above block number `after`, oldest first, found by walking parents from the head.
    pub fn chain_after(
        &self,
        which: Head,
        after: u64,
    ) -> Result<Vec<(B256, ConsensusHeader)>, LedgerError> {
        let Some(mut id) = self.head(which)? else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        loop {
            let h = self.header(id).map_err(|e| match e {
                LedgerError::Io { .. } if !out.is_empty() => LedgerError::Gap(after, id),
                e => e,
            })?;
            if h.inputs.number <= after {
                break;
            }
            let parent = h.parent_id();
            let first = h.inputs.number == after.saturating_add(1);
            out.push((id, h));
            if first {
                break;
            }
            id = parent;
        }
        out.reverse();
        Ok(out)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }
}
