use super::super::core::{CoreError, Refusal, FUTURE_WINDOW};
use super::*;
use xone_sync::chain::insert::Outcome;

const EARLY_BRANCHES: usize = 4;
const EARLY_BYTES: usize = BRANCH_BYTES / 2;
const RETRY_FIRST: Duration = Duration::from_secs(1);
const RETRY_MAX: Duration = Duration::from_secs(16);

pub(super) struct Retry {
    hash: B256,
    until: Instant,
    wait: Duration,
}

pub(super) struct EarlyBranch {
    peer: PeerId,
    blocks: Vec<(Header, Body)>,
    due: u64,
    bytes: usize,
}

fn bytes_of(blocks: &[(Header, Body)]) -> usize {
    let rows = |b: &Body| {
        let withdrawals = b.withdrawals.iter().flatten();
        let raw = b.transactions.iter().chain(withdrawals);
        raw.map(|r| r.len()).sum::<usize>() + b.epoch_proof.as_ref().map_or(0, |p| p.len())
    };
    blocks
        .iter()
        .map(|(h, b)| {
            let uncles: usize = b.uncles.iter().map(alloy_rlp::Encodable::length).sum();
            alloy_rlp::Encodable::length(h) + rows(b) + uncles
        })
        .sum()
}

impl FutureQueue {
    pub(super) fn branch_bytes(&self) -> usize {
        self.branches.iter().map(|b| b.bytes).sum()
    }

    pub(super) fn holds_branch(&self, peer: &PeerId, headers: &[Header]) -> bool {
        self.branches.iter().any(|b| {
            let tip = b.blocks.last().map(|(h, _)| h.hash());
            b.peer == *peer || headers.iter().any(|h| Some(h.hash()) == tip)
        })
    }

    pub(super) fn failed_lately(&self, first: &Header) -> bool {
        self.failed
            .is_some_and(|(hash, until)| Instant::now() < until && first.hash() == hash)
    }

    pub(super) fn delay(&mut self, hash: B256, now: Instant) {
        let wait = match self.retry.as_ref().filter(|r| r.hash == hash) {
            Some(r) if now < r.until => return,
            Some(r) => (r.wait * 2).min(RETRY_MAX),
            None => RETRY_FIRST,
        };
        let until = now + wait;
        self.retry = Some(Retry { hash, until, wait });
    }

    pub(super) fn delayed(&self, first: &Header, now: Instant) -> bool {
        self.retry
            .as_ref()
            .is_some_and(|r| now < r.until && first.hash() == r.hash)
    }

    fn take_due_branch(&mut self, now: u64) -> Option<EarlyBranch> {
        let i = self.branches.iter().position(|b| b.due <= now)?;
        Some(self.branches.remove(i))
    }
}

impl Follower {
    pub(super) fn refuse(
        &mut self,
        peer: PeerId,
        what: &str,
        e: &CoreError,
        blocks: &[(u64, B256)],
    ) {
        match self.core.refusal(e, blocks) {
            Refusal::Block => self.ban(peer, &format!("{what}: {e}")),
            Refusal::Early | Refusal::Local => {
                eprintln!("chain: {what}, not the fault of {}: {e}", short(&peer));
                self.rest(peer);
            }
        }
    }

    pub(super) fn note_failed(&mut self, e: &CoreError, blocks: &[(u64, B256)]) {
        if self.core.refusal(e, blocks) == Refusal::Block {
            return;
        }
        let hist = self.core.hist.read();
        let theirs = blocks.iter().find(|(n, h)| hist.hash_at(*n) != Some(*h));
        self.future.failed = theirs.map(|(_, hash)| (*hash, Instant::now() + NOT_YET));
    }

    pub(super) fn split_early(
        &mut self,
        peer: PeerId,
        blocks: &mut Vec<(Header, Body)>,
        now: u64,
    ) -> Result<Option<(Header, Body)>, ()> {
        let Some(early) = blocks.iter().position(|(h, _)| h.timestamp > now) else {
            return Ok(None);
        };
        let head = self.core.head().0;
        let Some(tip) = blocks.iter().position(|(h, _)| h.number > head) else {
            return Ok(None);
        };
        let last = early.max(tip);
        let due = blocks[early..=last]
            .iter()
            .map(|(h, _)| h.timestamp)
            .max()
            .unwrap_or(now);
        if due > now.saturating_add(FUTURE_WINDOW) {
            self.ban(
                peer,
                &format!("branch not adopted: its block time {due} is after now {now}"),
            );
            return Err(());
        }
        blocks.truncate(last + 1);
        if early > tip {
            return Ok(blocks.pop());
        }
        self.park_branch(peer, std::mem::take(blocks), due);
        Err(())
    }

    fn park_branch(&mut self, peer: PeerId, blocks: Vec<(Header, Body)>, due: u64) {
        let first = {
            let hist = self.core.hist.read();
            let theirs = |h: &&Header| hist.hash_at(h.number) != Some(h.hash());
            blocks.iter().map(|(h, _)| h).find(theirs).cloned()
        };
        let Some(first) = first else { return };
        if let Err(e) = self.core.check_but_clock(&first) {
            let at = [(first.number, first.hash())];
            return self.refuse(peer, "branch not adopted", &e, &at);
        }
        let bytes = bytes_of(&blocks);
        if bytes > EARLY_BYTES {
            return self.set_aside(peer, "an early branch over the byte cap", NOT_YET);
        }
        let tip = blocks.last().map(|(h, _)| h.clone());
        let full = self.future.branches.len() >= EARLY_BRANCHES
            || self.future.branch_bytes() + bytes > EARLY_BYTES;
        if !full && !self.future.holds_branch(&peer, tip.as_slice()) {
            eprintln!(
                "chain: {} branch block(s) from {} parked until their time {due}",
                blocks.len(),
                short(&peer)
            );
            self.future.branches.push(EarlyBranch {
                peer,
                blocks,
                due,
                bytes,
            });
        }
        self.rest(peer);
    }

    pub(super) async fn adopt_due_branches(&mut self) {
        while self.batch.is_none() && !self.gate.stopped() {
            let Some(b) = self.future.take_due_branch((self.clock)()) else {
                return;
            };
            self.adopt_branch(b.peer, b.blocks).await;
        }
    }

    pub(super) fn park_next(
        &mut self,
        peer: PeerId,
        (header, body): (Header, Body),
        relayed: bool,
    ) {
        match self.core.check_but_clock(&header) {
            Ok(()) => self.park_early(vec![(header, body, peer)], relayed),
            Err(e) => {
                let at = [(header.number, header.hash())];
                self.refuse(peer, "early block refused", &e, &at);
            }
        }
    }

    pub(super) async fn import_sibling(&mut self, peer: PeerId, header: Header, body: Body) {
        let (n, hash) = (header.number, header.hash());
        match self.store_sibling(peer, header, body, false).await {
            Some(Err(e)) => self.refuse(peer, "sibling not stored", &e, &[(n, hash)]),
            Some(Ok(o)) => eprintln!(
                "chain: Stage::Sibling: block {n} {hash} from {} imported: {o:?}",
                short(&peer)
            ),
            None => {}
        }
    }

    pub(super) async fn store_sibling(
        &mut self,
        peer: PeerId,
        header: Header,
        body: Body,
        relayed: bool,
    ) -> Option<Result<Outcome, CoreError>> {
        let core = self.core.clone();
        let at = (self.clock)();
        let hash = header.hash();
        let new = !self.holds_block(hash);
        let spare = (header.timestamp > at).then(|| (header.clone(), body.clone()));
        let t0 = Instant::now();
        let r = tokio::task::spawn_blocking(move || core.import(header, body, at)).await;
        self.extend_deadlines(t0);
        let r = r.ok()?;
        match (&r, spare) {
            (Err(e), Some(block)) if self.core.refusal(e, &[]) == Refusal::Early => {
                self.park_next(peer, block, relayed);
                return None;
            }
            (Ok(o), _) => {
                #[cfg(feature = "pq-devnet")]
                self.pq_share_imported_sidecars();
                if new && *o == Outcome::Side {
                    self.relay_sibling(&peer, hash);
                }
            }
            _ => {}
        }
        Some(r)
    }

    pub(super) async fn import_due_sibling(&mut self, p: Parked) {
        if !self.may_import(&p.header) {
            return;
        }
        let block = [(p.header, p.body)];
        #[cfg(feature = "pq-devnet")]
        if let Err((why, fault)) = self.check_v06_branch_blocks(&block) {
            return self.blame(p.peer, &why, fault);
        }
        let [(header, body)] = block;
        if !p.relayed {
            return self.import_sibling(p.peer, header, body).await;
        }
        let (n, hash) = (header.number, header.hash());
        match self.store_sibling(p.peer, header, body, true).await {
            Some(Err(e)) => {
                let fault = import_fault(&self.core, &e, &[(n, hash)]);
                self.blame_relayed(p.peer, hash, &e.to_string(), fault);
            }
            Some(Ok(o)) => eprintln!(
                "chain: parked sibling: block {n} {hash} from {} imported: {o:?}",
                short(&p.peer)
            ),
            None => {}
        }
    }
}

#[cfg(test)]
mod tests;
