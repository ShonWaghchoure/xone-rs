//! Overlapped `snap/1` bytecode fetching alongside `xpre/3` state chunks.
//!
//! While state chunks arrive over `xpre/3`, the `snap/1` scheduler is idle. Collecting non-empty
//! code hashes from each chunk and requesting them with `GetByteCodes` lets bytecode download
//! overlap with the chunk transfer without changing the `xpre/3` wire format.

use std::collections::{HashMap, HashSet, VecDeque};

use alloy_primitives::{keccak256, Bytes, B256, KECCAK256_EMPTY};

use crate::chunks::ChunkAccount;
use crate::client::{Backend, Fault, PeerError, PeerSource, StoreError};
use crate::codec::{GetByteCodes, Message};

/// Consecutive bytecode failures before stopping overlapped fetches and leaving the rest to the
/// `codes` phase.
const MAX_CODE_FAULTS: u32 = 8;
/// Maximum hashes in one overlapped `GetByteCodes` request.
const CODE_BATCH: usize = 256;
/// Minimum hashes to accumulate before launching an additional request when one is already flying.
const MIN_BATCH: usize = 64;
/// Minimum hashes before launching the first request while more chunks are still arriving.
const FIRST_BATCH: usize = 16;
/// Soft byte cap for one `GetByteCodes` request.
const REQUEST_BYTES: u64 = 2 * 1024 * 1024;

pub(crate) struct ChunkCodeFetcher {
    seen: HashSet<B256>,
    need: VecDeque<B256>,
    in_flight: HashMap<u64, Vec<B256>>,
    faults: u32,
    fetched: u64,
    enabled: bool,
}

impl ChunkCodeFetcher {
    pub(crate) fn new<P: PeerSource>(src: &P) -> Self {
        Self {
            seen: HashSet::new(),
            need: VecDeque::new(),
            in_flight: HashMap::new(),
            faults: 0,
            fetched: 0,
            enabled: src.depth() > 1,
        }
    }

    pub(crate) fn fetched(&self) -> u64 {
        self.fetched
    }

    pub(crate) fn note_accounts<B: Backend>(
        &mut self,
        store: &B,
        accounts: &[ChunkAccount],
    ) -> Result<(), StoreError> {
        if !self.enabled || self.faults >= MAX_CODE_FAULTS {
            return Ok(());
        }
        let mut unseen = Vec::new();
        for a in accounts {
            let h = a.account.code_hash;
            if h != KECCAK256_EMPTY && self.seen.insert(h) {
                unseen.push(h);
            }
        }
        if unseen.is_empty() {
            return Ok(());
        }
        let have = store.has_codes(&unseen)?;
        for (h, present) in unseen.into_iter().zip(have) {
            if !present {
                self.need.push_back(h);
            }
        }
        Ok(())
    }

    pub(crate) fn pump<P: PeerSource, B: Backend>(
        &mut self,
        store: &mut B,
        src: &mut P,
        id: &mut u64,
        flush_tail: bool,
    ) -> Result<(), StoreError> {
        if !self.enabled {
            return Ok(());
        }
        while let Some((rid, reply)) = src.try_poll() {
            self.on_reply(store, src, rid, reply)?;
        }
        if self.faults < MAX_CODE_FAULTS {
            let limit = (src.depth() / 2).clamp(1, 8);
            while self.in_flight.len() < limit && !self.need.is_empty() {
                if !flush_tail {
                    if !self.in_flight.is_empty() && self.need.len() < MIN_BATCH {
                        break;
                    }
                    if self.in_flight.is_empty() && self.need.len() < FIRST_BATCH {
                        break;
                    }
                }
                let n = self.need.len().min(CODE_BATCH);
                let batch: Vec<B256> = self.need.drain(..n).collect();
                *id += 1;
                let req_id = *id;
                src.submit(Message::GetByteCodes(GetByteCodes {
                    id: req_id,
                    hashes: batch.clone(),
                    bytes: REQUEST_BYTES,
                }));
                self.in_flight.insert(req_id, batch);
            }
        }
        // Dispatch queued requests right away so they travel while the next chunk waits.
        while let Some((rid, reply)) = src.try_poll() {
            self.on_reply(store, src, rid, reply)?;
        }
        Ok(())
    }

    /// Drops requests still in flight after a store error leaves the chunk download.
    pub(crate) fn abort<P: PeerSource>(&mut self, src: &mut P) {
        if !self.in_flight.is_empty() {
            src.cancel();
            self.in_flight.clear();
        }
    }

    pub(crate) fn finish<P: PeerSource, B: Backend>(
        &mut self,
        store: &mut B,
        src: &mut P,
    ) -> Result<(), StoreError> {
        if !self.enabled {
            return Ok(());
        }
        while let Some((rid, reply)) = src.try_poll() {
            self.on_reply(store, src, rid, reply)?;
        }
        if !self.in_flight.is_empty() {
            src.cancel();
            self.in_flight.clear();
        }
        Ok(())
    }

    fn on_reply<P: PeerSource, B: Backend>(
        &mut self,
        store: &mut B,
        src: &mut P,
        rid: u64,
        reply: Result<Message, PeerError>,
    ) -> Result<(), StoreError> {
        let Some(chunk) = self.in_flight.remove(&rid) else {
            return Ok(());
        };
        let got = reply
            .map_err(Fault::from)
            .and_then(|m| check_codes(&chunk, m));
        match got {
            Ok(got) => {
                let n = got.len();
                let gave: HashSet<B256> = got.iter().map(|(h, _)| *h).collect();
                store.put_codes(got)?;
                crate::gauge::add_codes(n);
                self.fetched = self
                    .fetched
                    .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
                self.faults = 0;
                for h in chunk.into_iter().rev() {
                    if !gave.contains(&h) {
                        self.need.push_front(h);
                    }
                }
            }
            Err(fault) => {
                src.report_request(rid, &fault);
                self.faults = self.faults.saturating_add(1);
                for h in chunk.into_iter().rev() {
                    self.need.push_front(h);
                }
            }
        }
        Ok(())
    }
}

fn check_codes(need: &[B256], reply: Message) -> Result<Vec<(B256, Bytes)>, Fault> {
    let Message::ByteCodes(r) = reply else {
        return Err(Fault::Bad("not a ByteCodes"));
    };
    if r.codes.is_empty() {
        return Err(PeerError::Unavailable.into());
    }
    let mut j = 0;
    let mut got = Vec::new();
    for c in r.codes {
        let h = keccak256(&c);
        while j < need.len() && need[j] != h {
            j += 1;
        }
        if j == need.len() {
            return Err(Fault::Bad("code that was not requested"));
        }
        got.push((h, c));
        j += 1;
    }
    Ok(got)
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, VecDeque};

    use alloy_primitives::{keccak256, Bytes, B256, U256};
    use xone_state::Account;

    use crate::chunks::{ChunkAccount, ChunkBody, GetStateChunks, StateChunks, CODEC_ZSTD};
    use crate::chunksync;
    use crate::client::{Backend, Fault, PeerError, PeerSource, StateStore};
    use crate::codec::{ByteCodes, Message};

    struct OverlapSrc {
        chunks: VecDeque<ChunkBody>,
        codes: BTreeMap<B256, Bytes>,
        ready: VecDeque<(u64, Result<Message, PeerError>)>,
        submitted: usize,
        cancelled: bool,
        faults: usize,
        bad_code_once: bool,
        hold_codes: bool,
        chunk_ids: Vec<u64>,
        code_ids: Vec<u64>,
        later_ids: Vec<u64>,
        phases_started: bool,
    }

    impl PeerSource for OverlapSrc {
        fn exchange(&mut self, req: Message) -> Result<Message, PeerError> {
            if self.phases_started {
                self.later_ids.push(req.id());
            }
            Err(PeerError::Unavailable)
        }

        fn depth(&self) -> usize {
            4
        }

        fn submit(&mut self, req: Message) {
            self.submitted += 1;
            if self.phases_started {
                self.later_ids.push(req.id());
            }
            if let Message::GetByteCodes(r) = req {
                if !self.phases_started {
                    self.code_ids.push(r.id);
                }
                if self.hold_codes {
                    return;
                }
                if self.bad_code_once {
                    self.bad_code_once = false;
                    self.ready.push_back((
                        r.id,
                        Ok(Message::ByteCodes(ByteCodes {
                            id: r.id,
                            codes: vec![Bytes::from_static(b"not-requested")],
                        })),
                    ));
                    return;
                }
                let got: Vec<Bytes> = r
                    .hashes
                    .iter()
                    .filter_map(|h| self.codes.get(h).cloned())
                    .collect();
                self.ready.push_back((
                    r.id,
                    Ok(Message::ByteCodes(ByteCodes {
                        id: r.id,
                        codes: got,
                    })),
                ));
            }
        }

        fn try_poll(&mut self) -> Option<(u64, Result<Message, PeerError>)> {
            self.ready.pop_front()
        }

        fn report_request(&mut self, _id: u64, _fault: &Fault) {
            self.faults += 1;
        }

        fn cancel(&mut self) {
            self.cancelled = true;
            self.phases_started = true;
            self.ready.clear();
        }

        fn has_state_chunks(&self) -> bool {
            true
        }

        fn state_chunks(&mut self, req: &GetStateChunks) -> Result<StateChunks, PeerError> {
            self.chunk_ids.push(req.id);
            let Some(body) = self.chunks.pop_front() else {
                return Ok(StateChunks::empty(req.id));
            };
            Ok(StateChunks::seal(req.id, &body, &[CODEC_ZSTD]))
        }
    }

    fn make_chunks_with_codes(n: u8) -> (VecDeque<ChunkBody>, BTreeMap<B256, Bytes>) {
        let mut codes = BTreeMap::new();
        let mut accounts = Vec::new();
        for i in 1u8..=n {
            let code = Bytes::from(vec![0x60, i, 0x00]);
            let ch = keccak256(&code);
            codes.insert(ch, code);
            let mut key = [0u8; 32];
            key[31] = i;
            let acct = Account {
                nonce: u64::from(i),
                balance: U256::from(u64::from(i)).into(),
                code_hash: ch,
                ..Account::default()
            };
            accounts.push(ChunkAccount {
                hash: B256::from(key),
                account: acct,
                slots: Vec::new(),
                slots_done: true,
            });
        }
        let split = usize::from(n) / 2;
        let second = accounts.split_off(split);
        let next = second[0].hash;
        let c1 = ChunkBody {
            accounts,
            next_account: next,
            next_slot: None,
            done: false,
        };
        let c2 = ChunkBody {
            accounts: second,
            next_account: B256::ZERO,
            next_slot: None,
            done: true,
        };
        (VecDeque::from([c1, c2]), codes)
    }

    #[test]
    fn overlapped_chunk_codes_fetch_alongside_state_chunks() {
        let (chunks, codes) = make_chunks_with_codes(36);
        let mut src = OverlapSrc {
            chunks,
            codes: codes.clone(),
            ready: VecDeque::new(),
            submitted: 0,
            cancelled: false,
            faults: 0,
            bad_code_once: false,
            hold_codes: false,
            chunk_ids: Vec::new(),
            code_ids: Vec::new(),
            later_ids: Vec::new(),
            phases_started: false,
        };
        let mut store = StateStore::new(B256::repeat_byte(0x42));
        let mut id = 0u64;
        let st = chunksync::download(&mut store, &mut src, &mut id).expect("download");
        assert!(st.complete);
        assert_eq!(st.chunks, 2);
        assert!(
            src.submitted > 0,
            "GetByteCodes must be submitted during chunks"
        );
        assert_eq!(
            st.codes_fetched,
            u64::try_from(codes.len()).unwrap(),
            "all chunk bytecodes must be fetched during chunk download"
        );
        assert!(
            store.missing_codes().expect("missing").is_empty(),
            "no missing bytecodes should remain after overlapped chunk download"
        );
    }

    #[test]
    fn overlapped_chunk_codes_reports_bad_answer_and_retries() {
        let (chunks, codes) = make_chunks_with_codes(36);
        let mut src = OverlapSrc {
            chunks,
            codes: codes.clone(),
            ready: VecDeque::new(),
            submitted: 0,
            cancelled: false,
            faults: 0,
            bad_code_once: true,
            hold_codes: false,
            chunk_ids: Vec::new(),
            code_ids: Vec::new(),
            later_ids: Vec::new(),
            phases_started: false,
        };
        let mut store = StateStore::new(B256::repeat_byte(0x43));
        let mut id = 0u64;
        let st = chunksync::download(&mut store, &mut src, &mut id).expect("download");
        assert!(st.complete);
        assert_eq!(src.faults, 1, "bad bytecode answer must be reported");
        assert!(
            store.missing_codes().expect("missing").is_empty(),
            "retried batch must store the remaining bytecodes"
        );
    }

    #[test]
    fn late_cancelled_bytecode_reply_is_not_matched_after_the_next_phase_starts() {
        let (chunks, codes) = make_chunks_with_codes(36);
        let mut src = OverlapSrc {
            chunks,
            codes,
            ready: VecDeque::new(),
            submitted: 0,
            cancelled: false,
            faults: 0,
            bad_code_once: false,
            hold_codes: true,
            chunk_ids: Vec::new(),
            code_ids: Vec::new(),
            later_ids: Vec::new(),
            phases_started: false,
        };
        let mut store = StateStore::new(B256::repeat_byte(0x44));
        let _ = crate::client::sync_with(
            &mut store,
            &mut src,
            &crate::client::Config::default(),
            None,
        );
        assert!(src.cancelled, "unanswered bytecode requests are cancelled");
        assert!(
            !src.code_ids.is_empty(),
            "bytecode requests were sent during chunks"
        );
        assert!(
            !src.later_ids.is_empty(),
            "the next phase sent requests after the chunk download"
        );
        let cancelled: std::collections::HashSet<u64> = src.code_ids.iter().copied().collect();
        let reused: Vec<u64> = src
            .later_ids
            .iter()
            .copied()
            .filter(|id| cancelled.contains(id))
            .collect();
        assert!(
            reused.is_empty(),
            "a late reply to a cancelled bytecode request would match later request ids {reused:?}"
        );
        let max_chunk_phase = src
            .chunk_ids
            .iter()
            .chain(src.code_ids.iter())
            .copied()
            .max()
            .unwrap();
        assert!(
            src.later_ids.iter().all(|id| *id > max_chunk_phase),
            "later phases continue the chunk request id counter"
        );
    }
}
