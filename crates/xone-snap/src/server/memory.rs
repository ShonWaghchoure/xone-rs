//! The in-memory snap/1 server for tests (feature `testkit`): answers the four requests from a
//! [`Snapshot`] of one state, with geth's response limits (`eth/protocols/snap/handler.go:32-54`,
//! `handlers.go:56-537`) and the node's admission rules. The node does not ship this: it serves
//! from its retained state window (`xone-node` `services/snap.rs` over `xone_sync::mdbx::snapserve`).
//!
//! No I/O and no clock: `now_ms` is an argument.

use alloy_primitives::{Bytes, B256, B512, U256};
use alloy_rlp::Decodable;
use alloy_trie::EMPTY_ROOT_HASH;
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    ops::Bound,
    time::Duration,
};
use xone_state::{flat::FlatRead, Account};

use super::{bound, byte_codes_from, dedup, hard_limit, Admission, Handled, Limits, Reject};
use crate::{
    chunks::{ChunkAccount, ChunkBody, GetStateChunks, StateChunks, MAX_CHUNK},
    codec::{
        AccessLists, AccountData, AccountRange, ByteCodes, GetAccountRange, GetByteCodes,
        GetStorageRanges, GetTrieNodes, Message, StorageData, StorageRanges, TrieNodes,
        MAX_LOOKUPS, SOFT_RESPONSE_LIMIT,
    },
    mpt::{from_compact, Trie},
    preimage::{GetPreimages, Preimages, MAX_PREIMAGES},
};

/// One state, ready to serve: the accounts and storage by hashed key, the tries with every node,
/// and the contract code by hash.
///
/// ponytail: built from the whole table, held in memory, one state (the head); the server
/// answers a root only if it is this one (geth serves the last 128 layers of its snapshot tree).
/// A snapshot over the MDBX flat tables with an incremental trie replaces it.
#[derive(Debug, Default)]
pub struct Snapshot {
    root: B256,
    accounts: BTreeMap<B256, Account>,
    account_trie: Trie,
    storage: HashMap<B256, Slots>,
    /// Contract code by code hash; the code table of the node.
    pub codes: BTreeMap<B256, Bytes>,
    /// The address or slot behind each hashed key, for xpre/1 ([`crate::preimage`]). Empty for a
    /// snapshot built from hashed data.
    preimages: HashMap<B256, Bytes>,
}

#[derive(Debug)]
struct Slots {
    values: BTreeMap<B256, Bytes>,
    trie: Trie,
}

impl Snapshot {
    /// From hashed state. The `storage_root` of each account is recomputed from its slots, as
    /// `xone_state::trie::flat_root` does; zero slots are dropped.
    pub fn from_hashed(
        accounts: BTreeMap<B256, Account>,
        storage: &BTreeMap<B256, BTreeMap<B256, U256>>,
        codes: BTreeMap<B256, Bytes>,
    ) -> Self {
        let mut tries = HashMap::new();
        let mut accts = accounts;
        for (h, acc) in &mut accts {
            let values: BTreeMap<B256, Bytes> = storage
                .get(h)
                .into_iter()
                .flatten()
                .filter(|(_, v)| !v.is_zero())
                .map(|(k, v)| (*k, Bytes::from(alloy_rlp::encode(v))))
                .collect();
            if values.is_empty() {
                acc.storage_root = EMPTY_ROOT_HASH;
            } else {
                let trie = Trie::build(&values.iter().map(|(k, v)| (*k, v.to_vec())).collect());
                acc.storage_root = trie.root;
                tries.insert(*h, Slots { values, trie });
            }
        }
        let leaves = accts.iter().map(|(h, a)| (*h, a.rlp())).collect();
        let account_trie = Trie::build(&leaves);
        Self {
            root: account_trie.root,
            accounts: accts,
            account_trie,
            storage: tries,
            codes,
            preimages: HashMap::new(),
        }
    }

    /// From hashed rows (`xone_sync::store::StateRows`), the way the store keeps them.
    pub fn from_rows(
        accounts: &[(B256, Account)],
        storage: &[(B256, B256, U256)],
        codes: BTreeMap<B256, Bytes>,
    ) -> Self {
        let accts = accounts.iter().cloned().collect();
        let mut slots: BTreeMap<B256, BTreeMap<B256, U256>> = BTreeMap::new();
        for (a, k, v) in storage {
            slots.entry(*a).or_default().insert(*k, *v);
        }
        Self::from_hashed(accts, &slots, codes)
    }

    /// With the preimages the server answers xpre/1 from (a test; the node answers from its store).
    pub fn with_preimages(mut self, pre: HashMap<B256, Bytes>) -> Self {
        self.preimages = pre;
        self
    }

    /// From flat tables.
    pub fn from_flat(flat: &impl FlatRead, codes: BTreeMap<B256, Bytes>) -> Self {
        let mut accounts = BTreeMap::new();
        let mut storage: BTreeMap<B256, BTreeMap<B256, U256>> = BTreeMap::new();
        for (h, acc) in flat.hashed_accounts() {
            storage.insert(h, flat.hashed_slots(h).collect());
            accounts.insert(h, acc);
        }
        Self::from_hashed(accounts, &storage, codes)
    }

    pub fn root(&self) -> B256 {
        self.root
    }

    pub fn account_count(&self) -> usize {
        self.accounts.len()
    }

    /// Nodes of the account trie that are hashed (not embedded in their parent).
    pub fn account_node_count(&self) -> usize {
        self.account_trie.nodes_by_hash().count()
    }

    /// xpre/3: accounts and their slots in key order from `start` (and slot `from_slot` of it),
    /// through account `end`, up to about `budget` uncompressed bytes. `None` when this snapshot
    /// is not the state at `root`.
    pub fn state_chunk(
        &self,
        root: B256,
        start: B256,
        from_slot: Option<B256>,
        end: B256,
        budget: usize,
    ) -> Option<ChunkBody> {
        if root != self.root {
            return None;
        }
        let mut body = ChunkBody::default();
        let mut used = 0usize;
        let mut first = true;
        let mut cut = None;
        let mut iter = self.accounts.range(start..=end).peekable();
        while let Some((h, acc)) = iter.next() {
            let resume = if first && *h == start {
                from_slot
            } else {
                None
            };
            first = false;
            let mut row = ChunkAccount {
                hash: *h,
                account: acc.clone(),
                slots_done: true,
                slots: Vec::new(),
            };
            used += 48 + acc.slim_rlp().len();
            if let Some(slots) = self.storage.get(h) {
                let lo = resume.map_or(Bound::Unbounded, Bound::Included);
                for (k, raw) in slots.values.range((lo, Bound::Unbounded)) {
                    if used > budget && !row.slots.is_empty() {
                        row.slots_done = false;
                        cut = Some((*h, Some(*k)));
                        break;
                    }
                    let mut p = raw.as_ref();
                    let Ok(v) = U256::decode(&mut p) else {
                        continue;
                    };
                    used += 72;
                    row.slots.push((*k, v));
                }
            }
            let unfinished = !row.slots_done;
            body.accounts.push(row);
            if unfinished {
                break;
            }
            if used > budget {
                if let Some((n, _)) = iter.peek() {
                    cut = Some((**n, None));
                }
                break;
            }
        }
        match cut {
            Some((a, sl)) => {
                body.next_account = a;
                body.next_slot = sl;
            }
            None => {
                body.done = true;
                body.next_account = end;
            }
        }
        Some(body)
    }
}

/// `ServiceGetAccountRangeQuery` (`handlers.go:56-119`).
fn account_range(s: &Snapshot, req: &GetAccountRange) -> AccountRange {
    let empty = AccountRange {
        id: req.id,
        accounts: vec![],
        proof: vec![],
    };
    if req.root != s.root {
        return empty;
    }
    let budget = req.bytes.min(SOFT_RESPONSE_LIMIT);
    let (mut accounts, mut size, mut last) = (Vec::new(), 0u64, None);
    for (hash, acc) in s.accounts.range(req.origin..) {
        let body = Bytes::from(acc.slim_rlp());
        size = size.saturating_add(32 + u64::try_from(body.len()).unwrap_or(u64::MAX));
        last = Some(*hash);
        accounts.push(AccountData { hash: *hash, body });
        if *hash >= req.limit || size > budget {
            break;
        }
    }
    let mut proof = s.account_trie.prove(req.origin);
    if let Some(l) = last {
        proof.extend(s.account_trie.prove(l));
    }
    AccountRange {
        id: req.id,
        accounts,
        proof: dedup(proof),
    }
}

/// `ServiceGetStorageRangesQuery` (`handlers.go:172-292`).
fn storage_ranges(s: &Snapshot, req: &GetStorageRanges) -> StorageRanges {
    let empty = StorageRanges {
        id: req.id,
        slots: vec![],
        proof: vec![],
    };
    let (Some(mut origin), Some(mut limit)) = (
        bound(&req.origin, B256::ZERO),
        bound(&req.limit, B256::repeat_byte(0xff)),
    ) else {
        return empty;
    };
    if req.root != s.root {
        return empty;
    }
    let budget = req.bytes.min(SOFT_RESPONSE_LIMIT);
    let hard = hard_limit(budget);
    let (mut sets, mut proof, mut size) = (Vec::new(), Vec::new(), 0u64);
    for account in req.accounts.iter().take(MAX_LOOKUPS) {
        // past the budget: no new range, which would need a proof
        if size >= budget {
            break;
        }
        // only the first account starts elsewhere
        let (o, l) = (
            std::mem::take(&mut origin),
            std::mem::replace(&mut limit, B256::repeat_byte(0xff)),
        );
        if !s.accounts.contains_key(account) {
            return empty; // geth: the iterator fails, the whole answer is empty
        }
        let slots = s.storage.get(account);
        let (mut set, mut last, mut abort) = (Vec::new(), None, false);
        for (hash, body) in slots.iter().flat_map(|x| x.values.range(o..)) {
            if size >= hard {
                abort = true;
                break;
            }
            last = Some(*hash);
            size = size.saturating_add(32 + u64::try_from(body.len()).unwrap_or(u64::MAX));
            set.push(StorageData {
                hash: *hash,
                body: body.clone(),
            });
            if *hash >= l {
                abort = true;
                break;
            }
        }
        let served = !set.is_empty();
        if served {
            sets.push(set);
        }
        // proofs only when the range is partial: it started late or was cut short
        if o != B256::ZERO || (abort && served) {
            if let Some(x) = slots {
                let mut p = x.trie.prove(o);
                if let Some(l) = last {
                    p.extend(x.trie.prove(l));
                }
                proof.extend(dedup(p));
            }
            break;
        }
    }
    StorageRanges {
        id: req.id,
        slots: sets,
        proof,
    }
}

/// `ServiceGetByteCodesQuery` (`handlers.go:348-374`).
fn byte_codes(s: &Snapshot, req: &GetByteCodes) -> ByteCodes {
    byte_codes_from(req, |h| s.codes.get(h).cloned())
}

/// A request that no honest peer sends: the connection is dropped (geth returns the error,
/// `handlers.go:402-404`).
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("bad snap request: {0}")]
pub struct BadRequest(pub &'static str);

/// `ServiceGetTrieNodesQuery` (`handlers.go:426-537`). The wall-clock bound of geth (5 s) is not
/// here, there is no clock; the lookup count bounds the work. A path with no node in a trie that
/// exists is answered with an empty string, as geth does (`GetNode` returns no blob and no error,
/// `trie.go:301-305`); a path set of an account that has no storage adds nothing.
fn trie_nodes(s: &Snapshot, req: &GetTrieNodes) -> Result<TrieNodes, BadRequest> {
    let mut out = TrieNodes {
        id: req.id,
        nodes: vec![],
    };
    if req.root != s.root {
        return Ok(out);
    }
    let budget = req.bytes.min(SOFT_RESPONSE_LIMIT);
    let (mut size, mut loads) = (0u64, 0usize);
    let push = |out: &mut TrieNodes, n: Option<&Bytes>, size: &mut u64| {
        let n = n.map_or_else(Bytes::new, Clone::clone);
        *size = size.saturating_add(u64::try_from(n.len()).unwrap_or(u64::MAX));
        out.nodes.push(n);
    };
    for set in &req.paths {
        let Some((first, rest)) = set.split_first() else {
            return Err(BadRequest("zero-item path set"));
        };
        if rest.is_empty() {
            loads += 1;
            let n = from_compact(first).and_then(|p| s.account_trie.node(&p));
            push(&mut out, n, &mut size);
        } else {
            loads += 2;
            let acct = (first.len() == 32)
                .then(|| B256::from_slice(first))
                .and_then(|h| s.storage.get(&h));
            if let Some(x) = acct {
                for path in rest {
                    loads += 1;
                    let n = from_compact(path).and_then(|p| x.trie.node(&p));
                    push(&mut out, n, &mut size);
                    if size > budget || loads > MAX_LOOKUPS {
                        break;
                    }
                }
            }
        }
        if size > budget || loads > MAX_LOOKUPS {
            break;
        }
    }
    Ok(out)
}

pub struct Server {
    snap: Snapshot,
    admission: Admission,
    chunk_admission: Admission,
    /// Tickets of sessions opened by [`Self::admit`], oldest first, so [`Self::release`] can
    /// close them in admit order.
    tickets: HashMap<B512, VecDeque<u64>>,
    /// Serving time charged on every answer. Tests of a loaded host set this above 250 ms.
    serve_took: Duration,
}

impl Server {
    pub fn new(snap: Snapshot, limits: Limits) -> Self {
        Self {
            snap,
            admission: Admission::new(limits),
            chunk_admission: Admission::new(Limits::chunks()),
            tickets: HashMap::new(),
            serve_took: Duration::ZERO,
        }
    }

    /// Charges `took` of serving time on every answer, as a loaded host would.
    pub fn with_serve_took(mut self, took: Duration) -> Self {
        self.serve_took = took;
        self
    }

    /// Serving time charged on every answer.
    pub fn serve_took(&self) -> Duration {
        self.serve_took
    }

    pub fn snapshot(&self) -> &Snapshot {
        &self.snap
    }

    /// xpre/1: the preimages the snapshot knows, in request order, at most [`MAX_PREIMAGES`]
    /// lookups. Small and bounded by count, so not admitted against the Q15 byte budget.
    pub fn preimages(&self, req: &GetPreimages) -> Preimages {
        Preimages {
            id: req.id,
            preimages: req
                .hashes
                .iter()
                .take(MAX_PREIMAGES)
                .filter_map(|h| self.snap.preimages.get(h).cloned())
                .collect(),
        }
    }

    /// Opens a session for `peer` ([`Admission::admit`]).
    pub fn admit(&mut self, peer: B512, now_ms: u64) -> Result<(), Reject> {
        self.admission.admit(peer, now_ms)?;
        self.tickets
            .entry(peer)
            .or_default()
            .push_back(self.admission.ticket());
        Ok(())
    }

    /// Closes the session of `peer` and charges the bytes that were sent.
    pub fn release(&mut self, peer: B512, sent: usize) {
        let ticket = self
            .tickets
            .get_mut(&peer)
            .and_then(VecDeque::pop_front)
            .unwrap_or_else(|| self.admission.ticket());
        self.admission
            .release_ok(peer, ticket, sent, self.serve_took);
    }

    /// The answer to a request, with no admission. `Err` is a request to drop the peer for.
    pub fn respond(&self, msg: &Message) -> Result<Message, BadRequest> {
        Ok(match msg {
            Message::GetAccountRange(r) => Message::AccountRange(account_range(&self.snap, r)),
            Message::GetStorageRanges(r) => Message::StorageRanges(storage_ranges(&self.snap, r)),
            Message::GetByteCodes(r) => Message::ByteCodes(byte_codes(&self.snap, r)),
            Message::GetTrieNodes(r) => Message::TrieNodes(trie_nodes(&self.snap, r)?),
            Message::GetAccessLists(r) => Message::AccessLists(AccessLists {
                id: r.id,
                lists: vec![Bytes::new(); r.hashes.len()],
            }),
            _ => return Err(BadRequest("not a request")),
        })
    }

    /// Admission, answer, charge, by the node's rules ([`Admission::check`]).
    pub fn handle(&mut self, peer: B512, now_ms: u64, msg: &Message) -> Handled {
        if let Some(h) = self.admission.check(peer, now_ms, msg) {
            return h;
        }
        let ticket = self.admission.ticket();
        match self.respond(msg) {
            Ok(reply) => {
                let sent = reply.encode().len();
                if reply.is_no_data() {
                    self.admission.release(peer, ticket, sent, self.serve_took);
                } else {
                    self.admission
                        .release_ok(peer, ticket, sent, self.serve_took);
                }
                Handled::Reply(reply)
            }
            Err(_) => {
                self.admission.release(peer, ticket, 0, self.serve_took);
                Handled::Disconnect
            }
        }
    }

    fn chunk_budget(req: &GetStateChunks) -> usize {
        usize::try_from(req.bytes)
            .unwrap_or(MAX_CHUNK)
            .clamp(64 * 1024, MAX_CHUNK)
    }

    fn answer_chunk(&self, req: &GetStateChunks) -> Option<(StateChunks, usize, usize)> {
        let (start, from_slot) = req.start_key().ok()?;
        if start > req.end {
            return None;
        }
        let body =
            self.snap
                .state_chunk(req.root, start, from_slot, req.end, Self::chunk_budget(req))?;
        let ans = StateChunks::seal(req.id, &body, &req.codecs);
        let raw = usize::try_from(ans.len).unwrap_or(usize::MAX);
        let sent = ans.payload.len().max(raw);
        Some((ans, sent, raw))
    }

    /// xpre/3 `GetStateChunks` with the node's chunk admission and [`Admission::release_chunk`].
    pub fn handle_chunk(&mut self, peer: B512, now_ms: u64, req: &GetStateChunks) -> StateChunks {
        if self.chunk_admission.admit(peer, now_ms).is_err() {
            return StateChunks::empty(req.id);
        }
        let ticket = self.chunk_admission.ticket();
        match self.answer_chunk(req) {
            Some((ans, sent, raw)) => {
                self.chunk_admission
                    .release_chunk(peer, ticket, sent, raw, self.serve_took);
                ans
            }
            None => {
                self.chunk_admission
                    .release(peer, ticket, 0, self.serve_took);
                StateChunks::empty(req.id)
            }
        }
    }

    /// Admits every request at `now_ms`, then answers and charges them, as concurrent
    /// `serve_chunk` tasks of one peer do.
    pub fn handle_chunks_concurrent(
        &mut self,
        peer: B512,
        now_ms: u64,
        reqs: &[GetStateChunks],
    ) -> Vec<StateChunks> {
        let admitted: Vec<Option<u64>> = reqs
            .iter()
            .map(|_| {
                self.chunk_admission
                    .admit(peer, now_ms)
                    .ok()
                    .map(|()| self.chunk_admission.ticket())
            })
            .collect();
        reqs.iter()
            .zip(admitted)
            .map(|(req, ticket)| {
                let Some(ticket) = ticket else {
                    return StateChunks::empty(req.id);
                };
                match self.answer_chunk(req) {
                    Some((ans, sent, raw)) => {
                        self.chunk_admission.release_chunk(
                            peer,
                            ticket,
                            sent,
                            raw,
                            self.serve_took,
                        );
                        ans
                    }
                    None => {
                        self.chunk_admission
                            .release(peer, ticket, 0, self.serve_took);
                        StateChunks::empty(req.id)
                    }
                }
            })
            .collect()
    }
}
