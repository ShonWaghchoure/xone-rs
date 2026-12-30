//! Test doubles: an in-memory peer that serves from a [`Snapshot`] through the real codec and
//! the real [`Server`] admission, and a deterministic state with wide balances, storage and code.

use alloy_primitives::{keccak256, Address, Bytes, B256, B512, U256};
use std::collections::{BTreeMap, HashMap, VecDeque};
use xone_primitives::WideBalance;
use xone_state::{Account, FlatWrite, MemFlat};

use crate::{
    chunks::{GetStateChunks, StateChunks},
    client::{Fault, PeerError, PeerSource},
    codec::{AccessLists, Message},
    server::{Handled, Server},
};

/// A peer that is a [`Server`] in this process. Every request and every answer goes through
/// `encode` and `decode`, so the codec is in the loop. `log` keeps the requests; `budget` is the
/// number of exchanges before the peer disconnects (a kill).
pub struct Loopback {
    pub server: Server,
    pub peer: B512,
    pub now_ms: u64,
    /// Milliseconds that pass at every exchange (the Q15 bucket refills with them).
    pub tick_ms: u64,
    pub log: Vec<Message>,
    pub budget: Option<usize>,
    /// When set, this peer answers xpre/3 `GetStateChunks` from the same snapshot.
    pub serve_chunks: bool,
    /// Concurrent chunk requests this source keeps in flight.
    pub chunk_inflight: usize,
    chunk_q: VecDeque<GetStateChunks>,
    chunk_ready: VecDeque<(u64, Result<StateChunks, PeerError>)>,
}

impl Loopback {
    pub fn new(server: Server) -> Self {
        Self {
            server,
            peer: B512::repeat_byte(1),
            now_ms: 0,
            tick_ms: 100,
            log: Vec::new(),
            budget: None,
            serve_chunks: false,
            chunk_inflight: 3,
            chunk_q: VecDeque::new(),
            chunk_ready: VecDeque::new(),
        }
    }

    /// Serves xpre/3 chunks as well as snap/1, with `depth` concurrent chunk requests.
    pub fn with_chunks(mut self, depth: usize) -> Self {
        self.serve_chunks = true;
        self.chunk_inflight = depth.max(1);
        self
    }

    fn advance_clock(&mut self) {
        let took = u64::try_from(self.server.serve_took().as_millis()).unwrap_or(u64::MAX);
        self.now_ms = self.now_ms.saturating_add(self.tick_ms.max(took));
    }
}

impl PeerSource for Loopback {
    fn exchange(&mut self, req: Message) -> Result<Message, PeerError> {
        if let Some(b) = &mut self.budget {
            if *b == 0 {
                return Err(PeerError::Disconnected);
            }
            *b -= 1;
        }
        let wire =
            Message::decode(req.code(), &req.encode()).map_err(|_| PeerError::Disconnected)?;
        self.log.push(req);
        self.advance_clock();
        let reply = match self.server.handle(self.peer, self.now_ms, &wire) {
            Handled::Reply(m) | Handled::RateExceeded { reply: m, .. } => m,
            Handled::Disconnect => return Err(PeerError::Disconnected),
        };
        Message::decode(reply.code(), &reply.encode()).map_err(|_| PeerError::Disconnected)
    }

    fn has_state_chunks(&self) -> bool {
        self.serve_chunks
    }

    fn chunk_depth(&self) -> usize {
        if self.serve_chunks {
            self.chunk_inflight
        } else {
            0
        }
    }

    fn state_chunks(&mut self, req: &GetStateChunks) -> Result<StateChunks, PeerError> {
        self.advance_clock();
        Ok(self.server.handle_chunk(self.peer, self.now_ms, req))
    }

    fn submit_state_chunks(&mut self, req: GetStateChunks) {
        self.chunk_q.push_back(req);
    }

    fn poll_state_chunks(&mut self) -> Option<(u64, Result<StateChunks, PeerError>)> {
        if self.chunk_ready.is_empty() {
            if self.chunk_q.is_empty() {
                return None;
            }
            let n = self.chunk_inflight.min(self.chunk_q.len()).max(1);
            let mut batch = Vec::with_capacity(n);
            for _ in 0..n {
                if let Some(req) = self.chunk_q.pop_front() {
                    batch.push(req);
                }
            }
            self.advance_clock();
            let answers = self
                .server
                .handle_chunks_concurrent(self.peer, self.now_ms, &batch);
            for (req, ans) in batch.into_iter().zip(answers) {
                self.chunk_ready.push_back((req.id, Ok(ans)));
            }
        }
        self.chunk_ready.pop_front()
    }

    fn cancel_state_chunks(&mut self) {
        self.chunk_q.clear();
        self.chunk_ready.clear();
    }
}

/// A [`Loopback`] that is also a snap/2 peer: `GetAccessLists` is answered from `lists` by block
/// hash (a block it does not hold gets the empty list). `faults` counts what the client reports.
pub struct WithLists {
    pub inner: Loopback,
    pub lists: HashMap<B256, Bytes>,
    pub faults: usize,
}

impl PeerSource for WithLists {
    fn exchange(&mut self, req: Message) -> Result<Message, PeerError> {
        if let Message::GetAccessLists(r) = &req {
            self.inner.log.push(req.clone());
            let lists = r
                .hashes
                .iter()
                .map(|h| self.lists.get(h).cloned().unwrap_or_else(Bytes::new))
                .collect();
            return Ok(Message::AccessLists(AccessLists { id: r.id, lists }));
        }
        self.inner.exchange(req)
    }
    fn report(&mut self, _: &Fault) {
        self.faults += 1;
    }
}

/// The address of account `i` of [`flat_state`].
pub fn addr(i: usize) -> Address {
    Address::from_slice(&h("addr", i)[12..])
}

fn h(tag: &str, i: usize) -> B256 {
    keccak256(format!("{tag}-{i}"))
}

/// `n` accounts as address-keyed flat tables, and their code. Every 97th has a balance above
/// 2^256 (2^256 + i; 2^264 - 1 for every 1,000th), every 10th has storage (account 0 has 3,000
/// slots, the others 1 to 20), every 7th has code.
pub fn flat_state(n: usize) -> (MemFlat, BTreeMap<B256, Bytes>) {
    let (mut flat, mut codes) = (MemFlat::recording(), BTreeMap::new());
    for i in 0..n {
        let balance = if i > 0 && i % 1000 == 0 {
            WideBalance::from_be_bytes(&[&[0u8][..], &[0xff; 33][..]].concat()) // 2^264 - 1
        } else if i % 97 == 0 {
            let two_256 = WideBalance::from_be_bytes(&[&[1u8][..], &[0u8; 32][..]].concat());
            two_256.checked_add(U256::from(i)).unwrap_or(two_256)
        } else {
            WideBalance::from(U256::from(i) * U256::from(10u64).pow(U256::from(15u8)))
        };
        let mut acc = Account {
            nonce: u64::try_from(i).unwrap_or(0),
            balance,
            ..Account::default()
        };
        let addr = addr(i);
        if i % 7 == 0 {
            let code: Vec<u8> = (0..20 + i % 180)
                .map(|j| u8::try_from((i + j) % 251).unwrap_or(0))
                .collect();
            acc.code_hash = keccak256(&code);
            codes.insert(acc.code_hash, Bytes::from(code));
        }
        flat.set_account(addr, Some(acc));
        if i % 10 == 0 {
            let count = if i == 0 { 3000 } else { 1 + i % 20 };
            for s in 0..count {
                flat.set_slot(
                    addr,
                    h(&format!("slot{i}"), s),
                    U256::from(s + 1) << (8 * (s % 30)),
                );
            }
        }
    }
    (flat, codes)
}
