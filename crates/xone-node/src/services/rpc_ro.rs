//! `xone rpcdaemon --datadir`: the read-only JSON-RPC namespaces served from a datadir that a node
//! may be writing. `chain.mdbx` is opened read-only and the segment files without the datadir lock.
//! Every read takes its own short transaction, so an idle daemon pins no page of the writer, and no
//! segment byte above what a committed index row names is read.
//!
//! State: the head's, and on a `--gcmode archive` datadir that of every block. A node that is not an
//! archive keeps no history index, so calls and traces below its head are refused.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use xone_chainspec::ChainSpec;
use xone_consensus::chain::{BlockReader, HeaderView, PenaltyHistory, SignTx};
use xone_consensus::v1::snapshot::Snapshot;
use xone_db::segments::OsDir;
use xone_primitives::Header;
use xone_primitives::WideBalance;
use xone_rpc::api::*;
use xone_rpc::server::Rpc;
use xone_rpc::types::RpcError;
use xone_state::StateRead;
use xone_sync::bootstrap::retention::{Class, Missing};
use xone_sync::mdbx::StoreReader;

use super::core::Dyn;
use super::local_fork::Branches;

/// What a daemon serves when `--http.api` is not given.
pub const DEFAULT_APIS: [&str; 8] = [
    "eth", "net", "web3", "trace", "debug", "ots", "overlay", "txpool",
];

/// The namespaces a daemon may be asked for. `admin`, `engine`, `miner`, `personal` and every other
/// one that writes or signs is not among them.
const ALLOWED: [&str; 11] = [
    "eth", "net", "web3", "trace", "debug", "ots", "overlay", "txpool", "rpc", "xdpos", "xdc",
];

/// Whether `method` is served. An allow list: a method added to a namespace later is refused
/// until it is read-only by name.
fn read_only(method: &str, forward: bool) -> bool {
    let Some((ns, name)) = method.split_once('_') else {
        return false;
    };
    match ns {
        "eth" => {
            method == "eth_sendRawTransaction" && forward
                || !["send", "sign", "submit", "resend"]
                    .iter()
                    .any(|w| name.starts_with(w))
        }
        "debug" => [
            "trace",
            "getRaw",
            "getBadBlocks",
            "getModifiedAccounts",
            "getAccessibleState",
            "getTrieFlushInterval",
            "storageRangeAt",
            "accountRange",
            "preimage",
            "dumpBlock",
            "intermediateRoots",
            "executionWitness",
        ]
        .iter()
        .any(|w| name.starts_with(w)),
        _ => ALLOWED.contains(&ns),
    }
}

/// The manifest row: the head the writer last committed.
fn manifest_of(reader: &StoreReader<OsDir>) -> Result<Option<xone_db::Manifest>, String> {
    let env = reader.env();
    let rd = env.read().map_err(|e| e.to_string())?;
    rd.get(xone_db::mdbx::T::Meta, xone_db::MANIFEST_KEY)
        .map_err(|e| e.to_string())?
        .map(|row| xone_db::Manifest::decode(&row).map_err(|e| format!("manifest: {e:?}")))
        .transpose()
}

struct Source {
    spec: ChainSpec,
    reader: StoreReader<OsDir>,
    code_cache: Arc<xone_executor::code_cache::CodeCache>,
    /// `--rpc.tx-forward-url` is set.
    forward: bool,
    chain_id: u64,
    genesis: B256,
    /// `xone fork`: the pinned block and the branches over its state.
    fork: Option<Arc<Branches>>,
}

impl Source {
    /// Whether block `n` is served: a fork has nothing above its pin.
    fn visible(&self, n: u64) -> bool {
        self.fork.as_ref().is_none_or(|f| n <= f.pin.0)
    }

    /// A read error is logged and answers as absent.
    fn ok<V, E: std::fmt::Display>(&self, r: Result<V, E>) -> Option<V> {
        r.map_err(|e| eprintln!("rpcdaemon: {e}")).ok()
    }

    /// The committed head of the writer.
    fn manifest(&self) -> Option<xone_db::Manifest> {
        self.ok(manifest_of(&self.reader))?
    }

    fn header_of(&self, hash: B256) -> Option<Header> {
        let n = self.ok(self.reader.number(hash))??;
        let h = self.ok(self.reader.header(n))??;
        (h.hash() == hash && self.visible(n)).then_some(h)
    }

    fn state_of<R>(&self, block: B256, f: impl FnOnce(&Dyn<'_>) -> R) -> Result<R, Missing> {
        let number = self.ok(self.reader.number(block)).flatten();
        let mut f = Some(f);
        let mut out = None;
        if let Some(n) = number {
            self.reader
                .with_committed_state(n, block, &mut |view| {
                    out = f.take().map(|f| match &self.fork {
                        Some(b) if b.pin.1 == block => {
                            let base = Dyn(view);
                            let mut overlay = xone_executor::simulate::Fork::new(&base);
                            for layer in b.layers() {
                                overlay.apply((*layer).clone(), BTreeMap::new());
                            }
                            f(&Dyn(&overlay))
                        }
                        _ => f(&Dyn(view)),
                    });
                })
                .map_err(|e| Missing::StorageFailure(format!("state of block {n}: {e}")))?;
        }
        out.ok_or_else(|| {
            let head = self.manifest().map_or(0, |m| m.head_number);
            Missing::UnsupportedHistory {
                class: Class::State,
                block: number.unwrap_or(head),
                floor: head,
                pivot: 0,
            }
        })
    }

    fn with_block<R>(
        &self,
        block: B256,
        f: impl FnOnce(&Dyn<'_>, &Header, &Source) -> R,
    ) -> Result<R, RpcError> {
        let header = self
            .header_of(block)
            .ok_or_else(|| RpcError::server("header not found"))?;
        Ok(self.state_of(block, |view| f(view, &header, self))?)
    }
}

impl BlockReader for Source {
    fn header(&self, hash: B256, number: u64) -> Option<HeaderView> {
        let h = self.header_of(hash).filter(|h| h.number == number)?;
        Some(HeaderView {
            number,
            hash,
            parent_hash: h.parent_hash,
            miner: self.ok(super::core::miner_of(&self.spec, &h))?,
            epoch_switch: false,
        })
    }
    fn sign_txs(&self, _hash: B256, _number: u64) -> Option<Vec<SignTx>> {
        None
    }
}

impl PenaltyHistory for Source {
    fn penalties(&self, _hash: B256, _back: usize) -> Option<Vec<Address>> {
        None
    }
}

// ponytail: the XDPoS epoch lists (masternodes, penalties, standby) are not rebuilt here, so a trace
// of an epoch-switch block's reward step is refused by the executor; keep the node's history index
// if that is needed.
impl xone_executor::Env for Source {
    fn hash_of(&self, number: u64) -> Result<Option<B256>, xone_executor::ReadError> {
        self.reader
            .hash(number)
            .map_err(|e| xone_executor::ReadError(format!("the hash of block {number}: {e}")))
    }
    fn masternodes_at(&self, _checkpoint: u64) -> Option<Vec<Address>> {
        None
    }
    fn wide_balances(&self) -> Vec<(Address, WideBalance)> {
        Vec::new()
    }
    fn code(&self, hash: B256) -> Result<Option<Bytes>, xone_executor::ReadError> {
        if let Some(code) = self.fork.as_ref().and_then(|f| f.code(hash)) {
            return Ok(Some(code));
        }
        self.reader
            .code(hash)
            .map_err(|e| xone_executor::ReadError(format!("the code {hash}: {e}")))
    }
    fn standby_pool(&self, _switch: u64) -> Option<Vec<Address>> {
        None
    }
    fn burn(&self, number: u64) -> Option<U256> {
        let h = self.ok(self.reader.header(number))??;
        Some(
            h.base_fee
                .map_or(U256::ZERO, |f| f * U256::from(h.gas_used)),
        )
    }
    fn code_cache(&self) -> Option<&xone_executor::code_cache::CodeCache> {
        Some(&self.code_cache)
    }
}

struct Chain(Arc<Source>);

impl ChainApi for Chain {
    fn spec(&self) -> &ChainSpec {
        &self.0.spec
    }
    fn head(&self) -> (u64, B256) {
        if let Some(f) = &self.0.fork {
            return f.pin;
        }
        self.0
            .manifest()
            .map_or((0, self.0.genesis), |m| (m.head_number, m.head_hash))
    }
    fn hash_by_number(&self, number: u64) -> Option<B256> {
        self.0
            .ok(self.0.reader.hash(number))?
            .filter(|_| self.0.visible(number))
    }
    fn has_body(&self, hash: B256) -> bool {
        self.0.header_of(hash).is_some_and(|h| {
            self.0
                .ok(self.0.reader.has_body(h.number, hash))
                .unwrap_or(false)
        })
    }
    fn block(&self, hash: B256) -> Option<BlockView> {
        let header = self.0.header_of(hash)?;
        let mut body = self.0.ok(self.0.reader.body(header.number, hash))??;
        if body.withdrawals.is_none() && header.withdrawals_hash.is_some() {
            body.withdrawals = Some(Vec::new());
        }
        let td = self.0.ok(self.0.reader.td(header.number, hash)).flatten();
        let raw = alloy_rlp::encode(xone_net::eth::Block {
            header: header.clone(),
            transactions: body.transactions.iter().map(super::to_wire).collect(),
            uncles: body.uncles.clone(),
            withdrawals: body
                .withdrawals
                .as_ref()
                .map(|w| w.iter().cloned().map(xone_net::eth::Raw).collect()),
            epoch_proof: body.epoch_proof.clone().map(xone_net::eth::Raw),
        });
        Some(BlockView {
            hash,
            header,
            txs: body.transactions,
            uncles: body.uncles,
            raw: Bytes::from(raw),
            td,
            withdrawals: body.withdrawals,
        })
    }
    fn header(&self, hash: B256) -> Option<Header> {
        self.0.header_of(hash)
    }
    fn receipts(&self, hash: B256) -> Option<Vec<Bytes>> {
        let n = self.0.ok(self.0.reader.number(hash))??;
        self.0.ok(self.0.reader.receipts(n, hash))?
    }
    fn tx_location(&self, tx: B256) -> Option<(B256, u64)> {
        let (n, i) = self.0.ok(self.0.reader.tx(tx))??;
        Some((self.hash_by_number(n)?, u64::from(i)))
    }
    fn history(&self, _class: Class, _block: u64) -> Result<(), Missing> {
        Ok(())
    }
    fn syncing(&self) -> Option<(u64, u64, u64)> {
        None
    }
    fn mining_as(&self) -> Option<Address> {
        None
    }
    fn finalized(&self) -> Option<u64> {
        self.0
            .ok(self.0.reader.committed_number())?
            .map(|n| n.min(self.head().0))
    }
}

struct State(Arc<Source>, u64);

impl StateApi for State {
    fn state(&self, block: B256, f: &mut dyn FnMut(&dyn StateRead)) -> Result<(), Missing> {
        self.0.state_of(block, |view| f(view))
    }
    fn code(&self, code_hash: B256) -> Option<Bytes> {
        self.code_checked(code_hash).ok().flatten()
    }
    fn code_checked(&self, code_hash: B256) -> Result<Option<Bytes>, String> {
        if let Some(code) = self.0.fork.as_ref().and_then(|f| f.code(code_hash)) {
            return Ok(Some(code));
        }
        self.0.reader.code(code_hash).map_err(|e| {
            eprintln!("rpcdaemon: {e}");
            format!("reading code {code_hash} from the store: {e}")
        })
    }
    fn call(
        &self,
        block: B256,
        req: &CallRequest,
        cancel: &AtomicBool,
    ) -> Result<CallOutput, RpcError> {
        self.0.with_block(block, |view, header, env| {
            xone_rpc::exec::call(&env.spec, view, header, env, req, cancel)
        })?
    }
    fn estimate_gas(
        &self,
        block: B256,
        req: &CallRequest,
        cancel: &AtomicBool,
    ) -> Result<u64, RpcError> {
        self.0.with_block(block, |view, header, env| {
            xone_rpc::exec::estimate_gas(&env.spec, view, header, env, req, self.1, cancel)
        })?
    }
    fn trace_call(
        &self,
        block: B256,
        req: &CallRequest,
        tracer: &Tracer,
        _cancel: &AtomicBool,
    ) -> Result<TraceOut, RpcError> {
        self.0.with_block(block, |view, header, env| {
            xone_rpc::exec::trace_call(&env.spec, view, header, env, req, tracer)
        })?
    }
    fn trace(
        &self,
        block: B256,
        index: Option<usize>,
        tracer: &Tracer,
        _cancel: &AtomicBool,
    ) -> Result<Vec<TraceOut>, RpcError> {
        let s = &self.0;
        let header = s
            .header_of(block)
            .ok_or_else(|| RpcError::server("header not found"))?;
        let body = s
            .ok(s.reader.body(header.number, block))
            .flatten()
            .ok_or_else(|| RpcError::server("block body not found"))?;
        let parent = s
            .header_of(header.parent_hash)
            .ok_or_else(|| RpcError::server("parent header not found"))?;
        let kind = xone_rpc::exec::trace_kind_for(&s.spec, tracer);
        let out = s
            .state_of(header.parent_hash, |view| {
                xone_executor::trace_block(
                    &s.spec,
                    view,
                    &header,
                    &body,
                    &parent,
                    s.as_ref(),
                    kind,
                    index,
                )
            })?
            .map_err(|e| RpcError::server(format!("tracing failed: {e}")))?;
        Ok(out.into_iter().map(xone_rpc::exec::trace_out).collect())
    }
}

/// The daemon has no pool: a raw transaction is only handed on to `--rpc.tx-forward-url`.
struct Pool(Arc<Source>);

impl PoolApi for Pool {
    fn status(&self) -> (usize, usize) {
        (0, 0)
    }
    fn content(&self) -> (BTreeMap<Address, Vec<Bytes>>, BTreeMap<Address, Vec<Bytes>>) {
        (BTreeMap::new(), BTreeMap::new())
    }
    fn add_raw(&self, raw: &[u8]) -> Result<B256, String> {
        if self.0.forward {
            Ok(keccak256(raw))
        } else {
            Err("this read-only daemon takes no transaction".into())
        }
    }
    fn pending_nonce(&self, _who: Address) -> Option<u64> {
        None
    }
    fn gas_price(&self) -> U256 {
        self.0
            .manifest()
            .and_then(|m| self.0.header_of(m.head_hash))
            .and_then(|h| h.base_fee)
            .unwrap_or_default()
    }
}

struct Net(Arc<Source>, String);

fn no_net() -> RpcError {
    RpcError::server("this read-only daemon has no peers")
}

impl NetApi for Net {
    fn client_version(&self) -> String {
        self.1.clone()
    }
    fn network_id(&self) -> u64 {
        self.0.chain_id
    }
    fn peer_count(&self) -> usize {
        0
    }
    fn listening(&self) -> bool {
        false
    }
    fn node_info(&self) -> NodeInfo {
        NodeInfo {
            id: String::new(),
            name: self.1.clone(),
            enode: String::new(),
            enr: String::new(),
            ip: String::new(),
            listen_addr: String::new(),
            network: self.0.chain_id,
            genesis: B256::ZERO,
            head: B256::ZERO,
            listener_port: 0,
            discovery_port: 0,
            eth_version: 0,
        }
    }
    fn peers(&self) -> Vec<PeerInfo> {
        Vec::new()
    }
    fn add_peer(&self, _enode: &str, _trusted: bool) -> Result<bool, RpcError> {
        Err(no_net())
    }
    fn remove_peer(&self, _enode: &str, _trusted: bool) -> Result<bool, RpcError> {
        Err(no_net())
    }
}

struct Consensus;

fn no_consensus<T>() -> Result<T, RpcError> {
    Err(RpcError::server(
        "this read-only daemon keeps no consensus snapshots",
    ))
}

impl ConsensusApi for Consensus {
    fn snapshot(&self, _hash: B256) -> Result<Snapshot, RpcError> {
        no_consensus()
    }
    fn masternodes(&self, _hash: B256) -> Result<Vec<Address>, RpcError> {
        no_consensus()
    }
    fn round(&self, _hash: B256) -> Result<u64, RpcError> {
        no_consensus()
    }
    fn penalties(&self, _hash: B256) -> Result<Vec<Address>, RpcError> {
        no_consensus()
    }
    fn standbynodes(&self, _hash: B256) -> Result<Vec<Address>, RpcError> {
        no_consensus()
    }
    fn epoch_info(&self, _epoch: u64) -> Result<EpochInfo, RpcError> {
        no_consensus()
    }
    fn epoch_switches_between(&self, _begin: B256, _end: B256) -> Result<Vec<u64>, RpcError> {
        no_consensus()
    }
    fn missed_rounds(&self, _hash: B256) -> Result<MissedRounds, RpcError> {
        no_consensus()
    }
}

/// What the daemon is started with.
pub struct Options {
    pub http: SocketAddr,
    /// Also serve WebSocket on the same port.
    pub ws: bool,
    pub apis: Vec<String>,
    pub forward_url: Option<String>,
    /// What `web3_clientVersion` answers: the node's name.
    pub client: String,
    /// `xone fork`: branches over the state of this block, `None` for the head at start.
    pub fork: Option<Option<u64>>,
}

/// The server over the datadir of `cfg`, whose chain flags are set.
pub fn open(cfg: &crate::Config, o: &Options) -> Result<Arc<Rpc>, String> {
    let (_, spec, genesis) = crate::datadir::prepare_chain(cfg).map_err(|e| e.to_string())?;
    let genesis_hash = genesis.hash(&spec).map_err(|e| e.to_string())?;
    let store = cfg.datadir.join("xone");
    let db = store.join("chain.mdbx");
    if !db.exists() {
        return Err(format!("{}: no chain database", db.display()));
    }
    xone_db::mdbx::refuse_newer_schema_read_only(&db)?;
    let dir = OsDir::open_read_only(&store).map_err(|e| format!("{}: {e}", store.display()))?;
    let reader = StoreReader::open_live(
        &db,
        dir,
        match spec.pq_v06_sidecar_block {
            xone_chainspec::ForkBlock::At(n) => Some(n),
            xone_chainspec::ForkBlock::Never | xone_chainspec::ForkBlock::Unscheduled => None,
        },
    )
    .map_err(|e| e.to_string())?;
    let fork = match o.fork {
        None => None,
        Some(at) => {
            let head = manifest_of(&reader)?
                .ok_or("the datadir has no committed block")?
                .head_number;
            let n = at.unwrap_or(head);
            let hash = reader
                .hash(n)
                .map_err(|e| e.to_string())?
                .filter(|_| n <= head)
                .ok_or(format!("--fork-block {n}: the head is {head}"))?;
            Some(Arc::new(Branches::new((n, hash))))
        }
    };
    let source = Arc::new(Source {
        fork: fork.clone(),
        chain_id: spec.chain_id,
        spec,
        reader,
        code_cache: Arc::default(),
        forward: o.forward_url.is_some(),
        genesis: genesis_hash,
    });
    if let Some(n) = o.apis.iter().find(|a| !ALLOWED.contains(&a.as_str())) {
        return Err(format!(
            "--http.api: {n:?} is not served by a read-only daemon; allowed: {}",
            ALLOWED.join(", ")
        ));
    }
    let mut lim = super::rpc::limits(&cfg.limits, cfg.sync.cache_mb);
    if let Some(url) = &o.forward_url {
        lim.txforward = xone_rpc::txforward::TxForward(
            Some(Arc::new(super::historical::Archive::for_flag(
                url,
                "--rpc.tx-forward-url",
            )?)),
            Default::default(),
        );
        lim.txforward_local = false;
    }
    let gas_cap = lim.call_gas_cap;
    let mut reg = xone_rpc::policy::registry(&o.apis).map_err(|e| e.to_string())?;
    let refused: BTreeSet<&str> = reg
        .names()
        .into_iter()
        .filter(|m| !read_only(m, o.forward_url.is_some()))
        .collect();
    for m in refused {
        reg.take(m);
    }
    if let Some(b) = &fork {
        // refuse now a block whose state the datadir does not hold
        source
            .state_of(b.pin.1, |_| ())
            .map_err(|e| format!("--fork-block {}: {e}", b.pin.0))?;
        super::local_fork::register(&mut reg, b)?;
        eprintln!(
            "fork: chain id {}, pinned block {} {}",
            source.chain_id, b.pin.0, b.pin.1
        );
    }
    let be = Backend {
        chain: Arc::new(Chain(source.clone())),
        state: Arc::new(State(source.clone(), gas_cap)),
        pool: Arc::new(Pool(source.clone())),
        net: Arc::new(Net(source, o.client.clone())),
        consensus: Arc::new(Consensus),
    };
    let mut rpc = Rpc::new(be, lim);
    let r = Arc::get_mut(&mut rpc).ok_or("rpc: listener handle already shared")?;
    r.reg = reg;
    r.transport = "http";
    Ok(rpc)
}

/// Serves until the process is stopped.
pub fn serve(cfg: &crate::Config, o: &Options) -> Result<(), String> {
    let rpc = open(cfg, o)?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    rt.block_on(async {
        let l = tokio::net::TcpListener::bind(o.http)
            .await
            .map_err(|e| format!("{}: {e}", o.http))?;
        let at = l.local_addr().map_err(|e| e.to_string())?;
        eprintln!("rpcdaemon: read-only daemon on {at}");
        if o.ws {
            xone_rpc::transport::serve_http_and_ws(rpc.clone(), rpc, l).await;
        } else {
            xone_rpc::transport::serve_http(rpc, l).await;
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::read_only;

    #[test]
    fn only_reading_methods_pass() {
        for m in [
            "eth_call",
            "eth_getLogs",
            "eth_getBlockByNumber",
            "debug_traceCall",
            "trace_transaction",
            "ots_getBlockDetails",
        ] {
            assert!(read_only(m, false), "{m}");
        }
        for m in [
            "eth_sendTransaction",
            "eth_sendRawTransaction",
            "eth_signTransaction",
            "debug_setHead",
            "debug_startCPUProfile",
            "admin_addPeer",
            "engine_forkchoiceUpdatedV3",
            "miner_start",
            "personal_listAccounts",
        ] {
            assert!(!read_only(m, false), "{m}");
        }
        assert!(read_only("eth_sendRawTransaction", true));
    }
}
