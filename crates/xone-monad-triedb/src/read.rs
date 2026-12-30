//! Reading one version back from a database file: root slot, then the node records. The check of what
//! [`crate::store`] wrote; it loads the whole version in memory, so it is for tests and small databases.

use crate::build::CHUNK;
use crate::node::{Child, ChunkOffset, Node};
use crate::store::{read_metadata, StoreError};
use alloy_primitives::B256;
use std::collections::BTreeMap;
use std::fs::File;
use std::os::unix::fs::FileExt;

/// The stored account record, and hashed page key to stored page record.
pub type AccountLeaves = (Vec<u8>, BTreeMap<B256, Vec<u8>>);

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Version {
    /// The state root the state table node carries.
    pub state_root: B256,
    /// By hashed address.
    pub accounts: BTreeMap<B256, AccountLeaves>,
    pub code: BTreeMap<B256, Vec<u8>>,
    pub header: Option<Vec<u8>>,
}

const BAD: StoreError = StoreError::Refused("malformed node");

struct Reader<'a> {
    db: &'a File,
    cnv: u64,
}

impl Reader<'_> {
    fn node(&self, at: ChunkOffset, sectors: u64) -> Result<Node, StoreError> {
        let start = at.offset() / 512 * 512;
        let len = (sectors * 512).min(CHUNK - start);
        let mut buf = vec![0; usize::try_from(len).map_err(|_| BAD)?];
        self.db.read_exact_at(
            &mut buf,
            (self.cnv + 1 + u64::from(at.id())) * CHUNK + start,
        )?;
        let skip = usize::try_from(at.offset() - start).map_err(|_| BAD)?;
        let (node, _) = Node::decode(buf.get(skip..).ok_or(BAD)?).map_err(|_| BAD)?;
        Ok(node)
    }

    /// The child pointers of `n` with their branch nibbles.
    fn children(&self, n: &Node) -> Result<Vec<(u8, Child)>, StoreError> {
        let nibs = (0..16u8).filter(|i| n.mask >> i & 1 == 1);
        Ok(nibs.zip(n.children.iter().cloned()).collect())
    }

    fn child(&self, c: &Child) -> Result<Node, StoreError> {
        let spare = u64::from(c.fnext.spare());
        let sectors = (spare & 0x3ff) << (spare >> 10 & 0x1f);
        self.node(c.fnext, sectors)
    }

    /// Visit every leaf with a 64-nibble key below `n`, in key order, pruned by `f`.
    fn leaves(
        &self,
        n: &Node,
        prefix: &[u8],
        f: &Filter,
        out: &mut Vec<(B256, Node)>,
    ) -> Result<(), StoreError> {
        for (nib, c) in self.children(n)? {
            // the parent holds the oldest version below the child: skip what is newer than asked
            if c.min_version > f.until {
                continue;
            }
            let child = self.child(&c)?;
            let mut key = [prefix, &[nib]].concat();
            let path = child.path.iter().flat_map(|b| [b >> 4, b & 15]);
            key.extend(
                path.take(usize::from(child.path_nibble_end))
                    .skip(usize::from(child.path_nibble_start)),
            );
            // a node is rewritten whenever anything below it changes, so an older one has nothing newer
            if child.version < f.from || key.iter().zip(&f.prefix).any(|(a, b)| a != b) {
                continue;
            }
            if key.len() == 64 {
                let mut h = [0u8; 32];
                for (b, pair) in h.iter_mut().zip(key.as_chunks::<2>().0) {
                    *b = pair[0] << 4 | pair[1];
                }
                out.push((h.into(), child));
            } else if key.len() < 64 {
                self.leaves(&child, &key, f, out)?;
            } else {
                return Err(BAD);
            }
        }
        Ok(())
    }
}

/// Which leaves of the state and code tables to visit.
#[derive(Debug, Clone)]
pub struct Filter {
    /// Leading nibbles of the hashed key (address or code hash); storage below an account is not filtered by it.
    pub prefix: Vec<u8>,
    /// Versions a node was last written in.
    pub from: i64,
    pub until: i64,
}

impl Default for Filter {
    fn default() -> Self {
        Self {
            prefix: Vec::new(),
            from: 0,
            until: i64::MAX,
        }
    }
}

/// One record of a version, as the walk meets it: an account before its storage pages, then the code table.
pub enum Record<'a> {
    /// The stored account record; `changed` is false when only its storage is in the filter's versions.
    Account {
        record: &'a [u8],
        changed: bool,
    },
    /// A stored page record of the account reported last.
    Page(&'a [u8]),
    Code(&'a [u8]),
}

fn open<'a>(db: &'a File, version: u64) -> Result<(Reader<'a>, Vec<(u8, Node)>), StoreError> {
    let m = read_metadata(db)?;
    let n = u64::from(m.root_offsets.cnv_chunks_len());
    if n == 0
        || version > m.latest_finalized
        || version < m.root_offsets.version_lower_bound
        || m.latest_finalized == u64::MAX
    {
        return Err(StoreError::Refused("version is not in the database"));
    }
    let entry = usize::try_from((version >> 24) % n).map_err(|_| BAD)?;
    let id = m.root_offsets.cnv_chunk_id(entry).ok_or(BAD)?;
    let mut word = [0; 8];
    db.read_exact_at(&mut word, u64::from(id) * CHUNK + (version % (1 << 24)) * 8)?;
    let word = u64::from_le_bytes(word);
    let r = Reader { db, cnv: n };
    let root = r.node(ChunkOffset(word), word >> 48 & 0x7fff)?;
    let (_, finalized) = r.children(&root)?.pop().ok_or(BAD)?;
    let finalized = r.child(&finalized)?;
    let mut tables = Vec::new();
    for (table, c) in r.children(&finalized)? {
        tables.push((table, r.child(&c)?));
    }
    Ok((r, tables))
}

/// The block header stored with `version`, if any.
pub fn header(db: &File, version: u64) -> Result<Option<Vec<u8>>, StoreError> {
    let (_, tables) = open(db, version)?;
    Ok(tables.into_iter().find(|t| t.0 == 4).map(|t| t.1.value))
}

/// The accounts, pages and code of `version` that pass `f`.
pub fn walk(
    db: &File,
    version: u64,
    f: &Filter,
    visit: &mut dyn FnMut(Record<'_>) -> Result<(), StoreError>,
) -> Result<(), StoreError> {
    let (r, tables) = open(db, version)?;
    for (table, node) in tables {
        if table > 1 {
            continue;
        }
        let mut leaves = Vec::new();
        r.leaves(&node, &[], f, &mut leaves)?;
        for (_, leaf) in leaves {
            // the walk has already dropped leaves older than `from`
            if table == 1 {
                if leaf.version <= f.until {
                    visit(Record::Code(&leaf.value))?;
                }
                continue;
            }
            visit(Record::Account {
                record: &leaf.value,
                changed: leaf.version <= f.until,
            })?;
            let mut pages = Vec::new();
            let storage = Filter {
                prefix: Vec::new(),
                ..f.clone()
            };
            r.leaves(&leaf, &[], &storage, &mut pages)?;
            for (_, p) in pages {
                if p.version <= f.until {
                    visit(Record::Page(&p.value))?;
                }
            }
        }
    }
    Ok(())
}

/// Version `version` of the database.
pub fn read(db: &File, version: u64) -> Result<Version, StoreError> {
    let (r, tables) = open(db, version)?;
    let all = Filter::default();
    let mut v = Version::default();
    for (table, node) in tables {
        let mut leaves = Vec::new();
        match table {
            0 => {
                v.state_root = if node.mask == 0 {
                    alloy_trie::EMPTY_ROOT_HASH
                } else {
                    B256::try_from(node.data.as_slice()).map_err(|_| BAD)?
                };
                r.leaves(&node, &[], &all, &mut leaves)?;
                for (key, leaf) in leaves {
                    let mut pages = Vec::new();
                    r.leaves(&leaf, &[], &all, &mut pages)?;
                    let pages = pages.into_iter().map(|(k, p)| (k, p.value)).collect();
                    v.accounts.insert(key, (leaf.value, pages));
                }
            }
            1 => {
                r.leaves(&node, &[], &all, &mut leaves)?;
                v.code = leaves.into_iter().map(|(k, c)| (k, c.value)).collect();
            }
            4 => v.header = Some(node.value),
            _ => return Err(BAD),
        }
    }
    Ok(v)
}
