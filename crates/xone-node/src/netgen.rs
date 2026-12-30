//! `xone network init` (first slice): the files of a private XDPoS network of `M`
//! masternodes on one host, from the devnet genesis (the layout of `ops/devnet/gen.py`, through
//! [`crate::dev::chain_with`]).
//!
//! `<out>/genesis.json`, `<out>/forks.json` (for `--override.genesis` and `--chainspec`), and per node
//! `k` (1-based) `<out>/node<k>/config.toml`, `<out>/node<k>/data/nodekey`,
//! `<out>/node<k>/data/static-nodes.json` (every other node) and `<out>/node<k>/validator.key` (the
//! masternode's secret key, hex, mode 0600; it signs nothing until the operator imports it into a
//! keystore). Every node listens on `127.0.0.1`, every port from `--base-port` ([`node_ports`]).

use std::{
    io::Write as _,
    path::{Path, PathBuf},
};

use alloy_primitives::{keccak256, Address};
use secp256k1::{PublicKey, SecretKey};

use crate::Config;

#[derive(Clone, Debug)]
pub struct Plan {
    pub masternodes: usize,
    pub period: u64,
    pub chain_id: u64,
    pub base_port: u16,
    /// The V2 switch block (`--v2` is 0, `--switch-block` 0 or 900, [`crate::dev::SWITCH_BLOCKS`]); `None` keeps
    /// the devnet's 2700, where a V1 chain of more than one masternode stops after block 900 (M2 co-signature).
    pub switch_block: Option<u64>,
    /// Which upgrades the network runs ([`crate::dev::Upgrades`]).
    pub upgrades: crate::dev::Upgrades,
    /// `--pq` (`pq-devnet` build and `private-latest` only): the PQ rows, an ML-DSA-65 keystore per
    /// masternode and role under `<out>/pq` and the role-key registry prefilled with their public keys.
    pub pq: bool,
    /// `--pq-pair mldsa87` (with `--pq`): ML-DSA-87 role keys (id `0x0003`) instead of ML-DSA-65, and the
    /// chain PQ policy row with the `ecdsa+mldsa87` pair ([`MLDSA87_POLICY_ROW`]). Default off.
    pub pq_mldsa87: bool,
    /// `--keys DIR`: key sets made beforehand instead of fresh ones ([`given_validators`]; with `--pq`
    /// also `DIR/password` and `DIR/pq/<address>-<role>.json`).
    pub keys: Option<PathBuf>,
    /// `--faucet ADDR[:WEI]` (`private-latest` only): one more funded genesis account, at most
    /// [`crate::dev::TEST_ACCOUNT_CAP`] wei, carved from the treasury.
    pub faucet: Option<(Address, alloy_primitives::U256)>,
    /// `--treasury` (required, except for a shadow fork), `--foundation` and `--rewards`: who holds XDC
    /// mainnet's supply and which reward the chain pays ([`crate::dev::Supply`]).
    pub supply: crate::dev::Supply,
    /// `--pq-backup [BLOCK]` (with `--pq`): `pqBackupSwitchBlock` = BLOCK (5400 when no value is given)
    /// in the genesis `config`, an SLH-DSA-SHA2-128s backup keystore per masternode
    /// (`<out>/pq/<address>-backup.json`) and its commitment in the role-key registry. `None` keeps `--pq`
    /// as it is.
    pub pq_backup: Option<u64>,
    /// `--pq-v05` (with `--pq`): a v0.5 network. The genesis `config` keeps the canonical WP v0.5 rows
    /// (`pqVerifyBlock` and `pqV05Stage1Block` at [`crate::dev::PQ_BLOCK`]), the v0.5 `PQRegistry` at `0x...009b`
    /// is installed with each masternode's seal key as its candidate key, and the legacy role-key
    /// registry `0x...5051` is not installed. Default off: `--pq` alone is unchanged.
    pub pq_v05: bool,
}

/// `--faucet ADDR[:WEI]`: the address (`0x` or `xdc` prefix) and its balance, the per-account test cap
/// ([`crate::dev::TEST_ACCOUNT_CAP`], 1,000,000 XDC) when no amount is given. A larger amount is refused.
pub fn parse_faucet(s: &str) -> Result<(Address, alloy_primitives::U256), String> {
    let cap = crate::dev::TEST_ACCOUNT_CAP.to_string();
    let (a, w) = s.split_once(':').unwrap_or((s, &cap));
    let wei: alloy_primitives::U256 = w
        .trim()
        .parse()
        .map_err(|_| format!("--faucet {s}: not a wei amount"))?;
    check_faucet(wei)?;
    Ok((parse_address("--faucet", a)?, wei))
}

/// An address flag: `0x` or `xdc` prefix.
pub fn parse_address(flag: &str, a: &str) -> Result<Address, String> {
    let a = a.trim();
    a.strip_prefix("xdc")
        .map_or(a.to_owned(), |r| format!("0x{r}"))
        .parse()
        .map_err(|_| format!("{flag} {a}: not an address"))
}

fn check_faucet(wei: alloy_primitives::U256) -> Result<(), String> {
    if wei > alloy_primitives::U256::from(crate::dev::TEST_ACCOUNT_CAP) {
        return Err(format!(
            "--faucet: {wei} wei is above the cap of {} wei (1,000,000 XDC) per test account",
            crate::dev::TEST_ACCOUNT_CAP
        ));
    }
    Ok(())
}

/// The `--keys` validator keys: `DIR/v<i>/validator.key` (hex secp256k1 secret, `0x` optional) for `i` in
/// `0..masternodes`. A set past the last masternode is refused, so no key set is left out unseen.
fn given_validators(dir: &Path, masternodes: usize) -> Result<Vec<SecretKey>, String> {
    if dir.join(format!("v{masternodes}")).exists() {
        return Err(format!(
            "--keys {}: holds more key sets than --masternodes {masternodes}",
            dir.display()
        ));
    }
    (0..masternodes)
        .map(|i| {
            let f = dir.join(format!("v{i}")).join("validator.key");
            let text = std::fs::read_to_string(&f).map_err(|e| format!("{}: {e}", f.display()))?;
            let t = text.trim();
            alloy_primitives::hex::decode(t.strip_prefix("0x").unwrap_or(t))
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
                .and_then(|b| SecretKey::from_secret_bytes(b).ok())
                .ok_or_else(|| format!("{}: not a hex secp256k1 secret key", f.display()))
        })
        .collect()
}

/// The genesis account of `--faucet`.
fn faucet_fixture(plan: &Plan) -> crate::dev::Fixture {
    let mut f = crate::dev::Fixture::default();
    if let Some((a, wei)) = plan.faucet {
        f.accounts
            .insert(a, serde_json::json!({ "balance": format!("{wei:#x}") }));
    }
    f
}

/// The listeners of one node, all from `--base-port` so the nodes of one host never collide: node `k`
/// (0-based) has p2p `base + k`, HTTP `base + 100 + k`, metrics `base + 200 + k` (as the PQ lab script),
/// WS `base + 300 + k`, authrpc `base + 400 + k` and pprof `base + 500 + k`. `--masternodes` is at most 100,
/// the spacing of the ranges, so they never overlap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodePorts {
    pub p2p: u16,
    pub http: u16,
    pub metrics: u16,
    pub ws: u16,
    pub authrpc: u16,
    pub pprof: u16,
}

/// The offset of the last port range of [`NodePorts`] above `--base-port`.
pub const PORT_SPAN: u16 = 500;

/// The ports of node `k` (0-based) for `base`; the caller checked `base + PORT_SPAN + k` fits.
pub fn node_ports(base: u16, k: usize) -> NodePorts {
    let at = |off: u16| {
        base.saturating_add(off)
            .saturating_add(u16::try_from(k).unwrap_or(u16::MAX))
    };
    NodePorts {
        p2p: at(0),
        http: at(100),
        metrics: at(200),
        ws: at(300),
        authrpc: at(400),
        pprof: at(500),
    }
}

/// What was written, for the summary line.
pub struct Made {
    pub masternodes: Vec<Address>,
    pub enodes: Vec<String>,
    pub genesis_hash: String,
    /// More summary lines to print (addresses, key hashes, paths; never key material).
    pub notes: Vec<String>,
}

fn key() -> Result<SecretKey, String> {
    loop {
        let mut b = [0u8; 32];
        getrandom::fill(&mut b).map_err(|e| e.to_string())?;
        if let Ok(k) = SecretKey::from_secret_bytes(b) {
            return Ok(k);
        }
    }
}

/// The account address of a secp256k1 key.
pub fn address_of(k: &SecretKey) -> Address {
    let p = PublicKey::from_secret_key(k).serialize_uncompressed();
    Address::from_slice(&keccak256(&p[1..])[12..])
}

/// Writes a new owner-only file; refuses to overwrite.
fn secret_file(path: &Path, body: &str) -> Result<(), String> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(body.as_bytes())
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("{}: {e}", path.display()))
}

fn write(path: &Path, body: &str) -> Result<(), String> {
    std::fs::write(path, body).map_err(|e| format!("{}: {e}", path.display()))
}

/// Writes the network of `plan` into `out`, which must not exist or be empty.
pub fn init(out: &Path, plan: &Plan) -> Result<Made, String> {
    init_with(out, plan, None)
}

/// What a shadow fork took from the source state.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Taken {
    /// The source block and its state root (the dump's first line).
    pub number: u64,
    pub root: String,
    pub accounts: usize,
    pub slots: usize,
    /// Accounts left to the new genesis (protocol contracts, the dev account, a local validator).
    pub replaced: usize,
}

/// reads a `xone db dump` JSONL (every account by address, every slot by key) into genesis
/// alloc entries, without the accounts in `reserved`.
pub fn state_from_dump(
    dump: impl std::io::BufRead,
    reserved: &std::collections::BTreeSet<Address>,
) -> Result<(crate::dev::Fixture, Taken), String> {
    use serde_json::{json, Map, Value};
    let mut t = Taken::default();
    let mut accounts = std::collections::BTreeMap::new();
    let mut first = true;
    for line in dump.lines() {
        let line = line.map_err(|e| e.to_string())?;
        if line.trim().is_empty() {
            continue;
        }
        let v: Value = serde_json::from_str(&line).map_err(|e| format!("dump: {e}"))?;
        if first {
            first = false;
            t.root = v["root"].as_str().unwrap_or_default().to_owned();
            t.number = v["number"].as_u64().unwrap_or(0);
            continue;
        }
        let a: Address = v["address"]
            .as_str()
            .ok_or("dump: an account without its address (a missing preimage)")?
            .parse()
            .map_err(|e| format!("dump: address: {e}"))?;
        if reserved.contains(&a) {
            t.replaced += 1;
            continue;
        }
        let bal = v["balance"].as_str().unwrap_or("0");
        let bal = if let Some(h) = bal.strip_prefix("0x") {
            alloy_primitives::U256::from_str_radix(h, 16)
        } else {
            alloy_primitives::U256::from_str_radix(bal, 10)
        }
        .map_err(|e| format!("dump: balance of {a}: {e}"))?;
        let mut e = Map::new();
        e.insert("balance".into(), json!(format!("{bal:#x}")));
        let nonce = v["nonce"].as_u64().unwrap_or(0);
        if nonce != 0 {
            e.insert("nonce".into(), json!(format!("{nonce:#x}")));
        }
        if let Some(c) = v["code"].as_str() {
            e.insert("code".into(), json!(c));
        }
        if let Some(st) = v["storage"].as_object() {
            t.slots += st.len();
            e.insert("storage".into(), Value::Object(st.clone()));
        }
        accounts.insert(a, Value::Object(e));
        t.accounts += 1;
    }
    if first {
        return Err("dump: empty".into());
    }
    Ok((
        crate::dev::Fixture {
            accounts,
            digest: None,
        },
        t,
    ))
}

/// The checks before anything is written (`supplied`: not a shadow fork, so the supply inputs are
/// checked too), then `out` made and canonical, and fresh masternode and node keys.
fn start(
    out: &Path,
    plan: &Plan,
    supplied: bool,
) -> Result<(PathBuf, Vec<SecretKey>, Vec<SecretKey>), String> {
    if !(1..=100).contains(&plan.masternodes) {
        return Err("--masternodes: 1 to 100".into());
    }
    if usize::from(u16::MAX - plan.base_port) < usize::from(PORT_SPAN) + plan.masternodes {
        return Err("--base-port: too high for that many nodes".into());
    }
    if std::fs::read_dir(out).is_ok_and(|mut d| d.next().is_some()) {
        return Err(format!("{} is not empty", out.display()));
    }
    // the supply inputs are checked before anything is written
    if supplied && plan.supply.treasury.is_none() {
        return Err("--treasury ADDR: required, the account of this network's operator that holds XDC mainnet's supply less the stakes and test funds".into());
    }
    if supplied {
        crate::dev::check_network_supply(&plan.supply, plan.upgrades, &faucet_fixture(plan))?;
    }
    std::fs::create_dir_all(out).map_err(|e| format!("{}: {e}", out.display()))?;
    let out = out
        .canonicalize()
        .map_err(|e| format!("{}: {e}", out.display()))?;
    let mut validators = Vec::with_capacity(plan.masternodes);
    let mut node_keys = Vec::with_capacity(plan.masternodes);
    for _ in 0..plan.masternodes {
        validators.push(key()?);
        node_keys.push(key()?);
    }
    Ok((out, validators, node_keys))
}

/// [`init`], with the accounts of `state` in the genesis (a shadow fork).
pub fn init_with(
    out: &Path,
    plan: &Plan,
    state: Option<&crate::dev::Fixture>,
) -> Result<Made, String> {
    let (out, mut validators, node_keys) = start(out, plan, state.is_none())?;
    if let Some(dir) = &plan.keys {
        validators = given_validators(dir, plan.masternodes)?;
    }
    let addrs: Vec<Address> = validators.iter().map(address_of).collect();
    if plan.pq {
        return init_pq(&out, plan, state, &addrs, validators, node_keys);
    }
    if plan.pq_backup.is_some() {
        return Err("--pq-backup needs --pq".into());
    }
    let (genesis, table) = match state {
        None => {
            if plan.faucet.is_some()
                && (plan.upgrades != crate::dev::Upgrades::PrivateLatest
                    || plan.switch_block.is_some_and(|b| b != 900))
            {
                return Err("--faucet needs --upgrades private-latest".into());
            }
            crate::dev::chain_supplied(
                &addrs,
                plan.period,
                plan.chain_id,
                plan.upgrades,
                plan.switch_block,
                &faucet_fixture(plan),
                &plan.supply,
            )?
        }
        Some(_) if plan.switch_block.is_some() => {
            return Err("--v2 and --switch-block do not combine with a shadow fork".into())
        }
        Some(_) if plan.faucet.is_some() || plan.keys.is_some() => {
            return Err("--faucet and --keys do not combine with a shadow fork".into())
        }
        Some(st) => {
            // a fresh local key that is also a source account keeps the source account out
            let mut st = st.clone();
            for a in &addrs {
                st.accounts.remove(a);
            }
            crate::dev::chain_with_state(&addrs, plan.period, plan.chain_id, &st)?
        }
    };
    write_network(&out, plan, &genesis, &table, &validators, &node_keys, None)
}

/// Writes the genesis, the fork table and the node directories; `pq` is the PQ key directory and password file
/// of `--pq`, which every node's config names.
fn write_network(
    out: &Path,
    plan: &Plan,
    genesis: &str,
    table: &str,
    validators: &[SecretKey],
    node_keys: &[SecretKey],
    pq: Option<&(PathBuf, PathBuf)>,
) -> Result<Made, String> {
    let addrs: Vec<Address> = validators.iter().map(address_of).collect();
    let (gpath, tpath) = (out.join("genesis.json"), out.join("forks.json"));
    write(&gpath, genesis)?;
    write(&tpath, table)?;
    // Name a reward schedule gap before the genesis is published
    let spec = xone_chainspec::load_custom(table).map_err(|e| format!("forks.json: {e}"))?;
    crate::datadir::check_reward_schedule(&spec, false).map_err(|e| e.to_string())?;
    let ports: Vec<u16> = (0..plan.masternodes)
        .map(|i| node_ports(plan.base_port, i).p2p)
        .collect();
    let enodes: Vec<String> = node_keys
        .iter()
        .zip(&ports)
        .map(|(k, p)| {
            let id = PublicKey::from_secret_key(k).serialize_uncompressed();
            format!(
                "enode://{}@127.0.0.1:{p}",
                alloy_primitives::hex::encode(&id[1..])
            )
        })
        .collect();
    let json = |v: &[String]| serde_json::to_string_pretty(v).map_err(|e| e.to_string());
    write(&out.join("static-nodes.json"), &json(&enodes)?)?;
    for (i, (vk, nk)) in validators.iter().zip(node_keys).enumerate() {
        let dir = out.join(format!("node{}", i + 1));
        let data = dir.join("data");
        std::fs::create_dir_all(&data).map_err(|e| format!("{}: {e}", data.display()))?;
        secret_file(
            &dir.join("validator.key"),
            &alloy_primitives::hex::encode(vk.to_secret_bytes()),
        )?;
        secret_file(
            &data.join("nodekey"),
            &alloy_primitives::hex::encode(nk.to_secret_bytes()),
        )?;
        let others: Vec<String> = enodes
            .iter()
            .enumerate()
            .filter(|(j, _)| *j != i)
            .map(|(_, e)| e.clone())
            .collect();
        write(&data.join("static-nodes.json"), &json(&others)?)?;
        let mut c = Config {
            datadir: data,
            override_genesis: Some(gpath.clone()),
            // `--pq-pair mldsa87`: the genesis carries the policy row and stands alone
            chainspec: (!plan.pq_mldsa87).then(|| tpath.clone()),
            ..Config::default()
        };
        let p = node_ports(plan.base_port, i);
        c.p2p.port = p.p2p;
        c.p2p.no_discover = true;
        // a private network: a restart of every signer at once must not stall it (ADR-010 section 16)
        c.mining.cold_start = true;
        // the canonical ladder: dynamicGasLimitBlock 1, ceiling 420,000,000 (mainnet's plateau)
        if plan.upgrades == crate::dev::Upgrades::PrivateLatest {
            c.mining.gas_limit = Some(crate::dev::CANONICAL_GAS_CEIL);
        }
        c.http.enabled = true;
        c.http.port = p.http;
        c.ws.port = p.ws;
        c.authrpc.port = p.authrpc;
        c.metrics.port = p.metrics;
        c.pprof.port = p.pprof;
        if let (Some((dir, password)), Some(a)) = (pq, addrs.get(i)) {
            c.mining.pq_key = Some(dir.join(format!("{}-seal.json", pq_name(*a))));
            c.mining.password_file = Some(password.clone());
        }
        write(
            &dir.join("config.toml"),
            &c.to_toml().map_err(|e| e.to_string())?,
        )?;
    }
    let hash = serde_json::from_str::<serde_json::Value>(table)
        .ok()
        .and_then(|t| {
            t["networks"]["dev"]["genesis"]["hash"]
                .as_str()
                .map(str::to_owned)
        })
        .ok_or("the fork table has no genesis hash")?;
    Ok(Made {
        masternodes: addrs,
        enodes,
        genesis_hash: hash,
        notes: Vec::new(),
    })
}

/// The file name stem of a masternode's PQ keystores: its address in lower-case hex, no prefix.
fn pq_name(a: Address) -> String {
    alloy_primitives::hex::encode(a.as_slice())
}

/// `--pq`: the [`crate::dev::Upgrades::PrivateLatest`] network with the PQ rows `pqBlock`
/// ([`crate::dev::PQ_BLOCK`]) and `pqConsensusBlock` ([`crate::dev::PQ_CONSENSUS_BLOCK`]) in the genesis `config`,
/// a fresh ML-DSA-65 key per masternode and role (seal, vote, timeout) in `<out>/pq/<address>-<role>.json` (0600,
/// the password in `<out>/pq/password`), and the role-key registry predeploy (0x...5051) prefilled with their public
/// keys, valid from the epoch of `pqConsensusBlock`. Only in a `pq-devnet` build.
#[cfg(not(feature = "pq-devnet"))]
fn init_pq(
    _: &Path,
    _: &Plan,
    _: Option<&crate::dev::Fixture>,
    _: &[Address],
    _: Vec<SecretKey>,
    _: Vec<SecretKey>,
) -> Result<Made, String> {
    Err("--pq: this build has no pq-devnet feature".into())
}

/// The chain PQ policy row that `--pq-pair mldsa87` writes into the genesis `config`:
/// the `ecdsa+mldsa87` consensus pair, ML-DSA-87 accounts, minCategory 5, registration 1800 and hybrid 3600.
pub const MLDSA87_POLICY_ROW: &str = r#"{
  "version": 1,
  "consensus": { "pair": "ecdsa+mldsa87", "mode": "hybrid", "aggregate": "none" },
  "accounts": { "schemes": [3], "mode": "hybrid" },
  "minCategory": 5,
  "activation": { "registration": 1800, "hybrid": 3600, "pqOnly": null }
}"#;

/// The v0.5 `PQRegistry` predeploy (0x...009b) of `--pq --pq-v05`: the chain's epoch and gap in
/// slot 0 (freeze and deadline unset), and each `(masternode, seal public key)` as the active
/// candidate key (slot 3) from epoch 0, under PQ id `alg`.
#[cfg(feature = "pq-devnet")]
pub fn pq_v05_registry_account(
    alg: u16,
    keys: &[(Address, alloy_primitives::Bytes)],
) -> Result<serde_json::Value, String> {
    use serde_json::{json, Map, Value};
    use xone_consensus::v2::pq_registry_a1 as a1;
    let alloc = xone_consensus::v2::pq_v05_wiring::registry_genesis_alloc(&a1::RegistryConfig {
        epoch_len: 900,
        gap_len: 450,
        freeze_block: crate::dev::PQ_V05_STAGE3_BLOCK,
        deadline1_block: crate::dev::PQ_CONSENSUS_BLOCK,
    })
    .map_err(|e| format!("v0.5 PQRegistry genesis: {e:?}"))?;
    let word = |v: alloy_primitives::U256| {
        format!("0x{}", alloy_primitives::hex::encode(v.to_be_bytes::<32>()))
    };
    let mut storage = Map::new();
    for (slot, v) in alloc.storage {
        storage.insert(format!("{slot}"), json!(word(v)));
    }
    for (a, pk) in keys {
        for (slot, v) in a1::candidate_genesis_writes(*a, alg, 0, pk) {
            storage.insert(format!("{slot}"), json!(word(v)));
        }
    }
    Ok(json!({
        "balance": "0x0",
        "nonce": "0x1",
        "code": format!("0x{}", alloy_primitives::hex::encode(&alloc.code)),
        "storage": Value::Object(storage),
    }))
}

/// The role-key registry predeploy (0x...5051) of `--pq`: epoch 900, gap 450, and each `(masternode, role,
/// ML-DSA-65 public key)` registered from the epoch of [`crate::dev::PQ_CONSENSUS_BLOCK`].
#[cfg(feature = "pq-devnet")]
pub fn pq_registry_account(
    keys: &[(
        Address,
        xone_primitives::pq_registry::Role,
        alloy_primitives::Bytes,
    )],
) -> serde_json::Value {
    pq_registry_account_for(xone_consensus::v2::hybrid::ML_DSA_65, keys)
}

/// [`pq_registry_account`] with the keys registered under PQ id `alg` (ML-DSA-87 for `--pq-pair mldsa87`).
#[cfg(feature = "pq-devnet")]
pub fn pq_registry_account_for(
    alg: u16,
    keys: &[(
        Address,
        xone_primitives::pq_registry::Role,
        alloy_primitives::Bytes,
    )],
) -> serde_json::Value {
    pq_registry_account_at(alg, keys, crate::dev::PQ_CONSENSUS_BLOCK)
}

/// Builds the role-key registry with keys valid from the epoch of `consensus_block`.
#[cfg(feature = "pq-devnet")]
pub(crate) fn pq_registry_account_at(
    alg: u16,
    keys: &[(
        Address,
        xone_primitives::pq_registry::Role,
        alloy_primitives::Bytes,
    )],
    consensus_block: u64,
) -> serde_json::Value {
    use serde_json::{json, Map, Value};
    use xone_primitives::pq_registry::{self as reg, RoleKey};
    let (epoch, gap) = (900u64, 450u64);
    let valid_from_epoch = reg::epoch_index(consensus_block, epoch);
    let word = |v: alloy_primitives::U256| {
        format!("0x{}", alloy_primitives::hex::encode(v.to_be_bytes::<32>()))
    };
    let mut storage = Map::new();
    storage.insert(
        word(alloy_primitives::U256::ZERO),
        json!(word(alloy_primitives::U256::from(epoch))),
    );
    storage.insert(
        word(alloy_primitives::U256::from(1)),
        json!(word(alloy_primitives::U256::from(gap))),
    );
    for (a, role, public_key) in keys {
        let rk = RoleKey {
            alg_id: alg,
            public_key: public_key.clone(),
            valid_from_epoch,
            valid_to_epoch: 0,
        };
        for (slot, v) in reg::writes(*a, *role, 0, &rk) {
            storage.insert(format!("{slot}"), json!(word(v)));
        }
    }
    json!({
        "balance": "0x0",
        "nonce": "0x1",
        "code": format!("0x{}", reg::PQ_ROLE_REGISTRY_RUNTIME_HEX.trim()),
        "storage": Value::Object(storage),
    })
}

#[cfg(feature = "pq-devnet")]
fn init_pq(
    out: &Path,
    plan: &Plan,
    state: Option<&crate::dev::Fixture>,
    addrs: &[Address],
    validators: Vec<SecretKey>,
    node_keys: Vec<SecretKey>,
) -> Result<Made, String> {
    use crate::dev::{PQ_BLOCK, PQ_CONSENSUS_BLOCK};
    use serde_json::{json, Value};
    use std::os::unix::fs::DirBuilderExt as _;
    use xone_consensus::v2::hybrid::{PqKey, ML_DSA_65, ML_DSA_87};
    use xone_primitives::pq_registry::{self as reg, Role};
    let alg = if plan.pq_mldsa87 {
        ML_DSA_87
    } else {
        ML_DSA_65
    };
    if plan.upgrades != crate::dev::Upgrades::PrivateLatest {
        return Err("--pq needs --upgrades private-latest".into());
    }
    if state.is_some() || plan.switch_block.is_some_and(|b| b != 900) {
        return Err("--pq runs V1 to block 900 and takes no shadow state".into());
    }
    let roles = [
        ("seal", Role::Seal),
        ("vote", Role::Vote),
        ("timeout", Role::Timeout),
    ];
    // `--keys DIR`: the password and keystores made beforehand, each opened as the node opens it
    let given = match &plan.keys {
        Some(dir) => {
            let pw_file = dir.join("password");
            let pass = xone_signer::local_keystore::read_password_file(&pw_file)
                .map_err(|e| format!("{}: {e}", pw_file.display()))?;
            let text = std::fs::read_to_string(&pw_file)
                .map_err(|e| format!("{}: {e}", pw_file.display()))?;
            Some((dir.join("pq"), pass, text))
        }
        None => None,
    };
    let mut files = vec![];
    let mut publics = vec![];
    // v0.5: the one candidate key of a masternode in PQRegistry 0x...009b is its seal key, and it
    // checks the vote and timeout roles too, so all three role files hold the seal key.
    let mut v05_seal: Option<(PqFile, alloy_primitives::Bytes)> = None;
    for a in addrs {
        for (name, role) in roles {
            let (key, public_key) = match &given {
                Some((dir, pass, _)) => {
                    let hex = pq_name(*a);
                    let path = [format!("{hex}-{name}.json"), format!("0x{hex}-{name}.json")]
                        .into_iter()
                        .map(|n| dir.join(n))
                        .find(|p| p.is_file())
                        .ok_or_else(|| format!("--keys: no pq/{hex}-{name}.json"))?;
                    let k = PqKey::open(&path, pass)?;
                    if k.id() != alg {
                        return Err(format!(
                            "--keys: {} is PQ id {:#06x}, not the --pq-pair id {alg:#06x}",
                            path.display(),
                            k.id()
                        ));
                    }
                    let public_key = k.public_key();
                    let text = std::fs::read_to_string(&path)
                        .map_err(|e| format!("{}: {e}", path.display()))?;
                    (PqFile::Given(text), public_key)
                }
                None => {
                    let mut seed = [0u8; 32];
                    getrandom::fill(&mut seed).map_err(|e| e.to_string())?;
                    let public_key = PqKey::from_seed_for(alg, &seed)
                        .ok_or("--pq: no key of this PQ id")?
                        .public_key();
                    (PqFile::Seed(seed), public_key)
                }
            };
            let (key, public_key) = if !plan.pq_v05 {
                (key, public_key)
            } else if role == Role::Seal {
                v05_seal = Some((key.clone(), public_key.clone()));
                (key, public_key)
            } else {
                v05_seal
                    .clone()
                    .ok_or("--pq-v05: the seal key is made before the vote and timeout keys")?
            };
            publics.push((*a, role, public_key.clone()));
            files.push((format!("{}-{name}.json", pq_name(*a)), key, public_key));
        }
    }
    let mut extra = faucet_fixture(plan);
    if plan.pq_v05 {
        // v0.5: PQRegistry 0x...009b with each masternode's seal key as its candidate key;
        // the legacy role-key registry 0x...5051 is not installed
        let seal: Vec<(Address, alloy_primitives::Bytes)> = publics
            .iter()
            .filter(|(_, role, _)| *role == Role::Seal)
            .map(|(a, _, pk)| (*a, pk.clone()))
            .collect();
        extra.accounts.insert(
            xone_consensus::v2::pq_registry_a1::PQ_REGISTRY_A1_ADDRESS,
            pq_v05_registry_account(alg, &seal)?,
        );
    } else {
        let registry = pq_registry_account_for(alg, &publics);
        extra
            .accounts
            .insert(reg::PQ_ROLE_REGISTRY_ADDRESS, registry);
    }
    // `--pq-backup`: one SLH-DSA-SHA2-128s key per masternode, its commitment in the registry
    let mut backups = vec![];
    if let Some(switch) = plan.pq_backup {
        if switch <= PQ_CONSENSUS_BLOCK || !switch.is_multiple_of(900) {
            return Err(format!(
                "--pq-backup {switch}: must be a multiple of the epoch 900 after pqConsensusBlock {PQ_CONSENSUS_BLOCK}"
            ));
        }
        for a in addrs {
            // `--keys DIR`: `DIR/pq/<address>-backup.json`, opened as the node opens it and copied as it is
            let (key, text) = match &given {
                Some((dir, pass, _)) => {
                    let path = dir.join(format!("{}-backup.json", pq_name(*a)));
                    let key = xone_consensus::v2::hybrid::BackupKey::open(&path, pass)
                        .map_err(|e| format!("--keys: {e}"))?;
                    let text = std::fs::read_to_string(&path)
                        .map_err(|e| format!("{}: {e}", path.display()))?;
                    (key, Some(text))
                }
                None => {
                    let mut seeds = zeroize::Zeroizing::new([0u8; 48]);
                    getrandom::fill(seeds.as_mut_slice()).map_err(|e| e.to_string())?;
                    (
                        xone_consensus::v2::hybrid::BackupKey::from_secret(&seeds),
                        None,
                    )
                }
            };
            backups.push((*a, key, text));
        }
    }
    // v0.5: the backup public key goes into slot 15 of 0x...009b, active from the switch epoch
    if let (true, Some(switch)) = (plan.pq_v05, plan.pq_backup) {
        let registry = extra
            .accounts
            .get_mut(&xone_consensus::v2::pq_registry_a1::PQ_REGISTRY_A1_ADDRESS)
            .ok_or("--pq-v05: no PQRegistry 0x...009b")?;
        for (a, key, _) in &backups {
            for (slot, v) in xone_consensus::v2::pq_registry_a1::candidate_backup_genesis_writes(
                *a,
                reg::BACKUP_ALG,
                switch / 900,
                &key.public_key(),
            ) {
                registry["storage"][format!("{slot}")] = json!(format!(
                    "0x{}",
                    alloy_primitives::hex::encode(v.to_be_bytes::<32>())
                ));
            }
        }
    }
    if let Some(registry) = extra.accounts.get_mut(&reg::PQ_ROLE_REGISTRY_ADDRESS) {
        for (a, key, _) in &backups {
            let c = reg::backup_commitment(reg::BACKUP_ALG, &key.public_key());
            for (slot, v) in reg::backup_writes(*a, reg::BACKUP_ALG, c, 0, 0) {
                registry["storage"][format!("{slot}")] = json!(format!(
                    "0x{}",
                    alloy_primitives::hex::encode(v.to_be_bytes::<32>())
                ));
            }
        }
    }
    let (genesis, table) = crate::dev::chain_supplied(
        addrs,
        plan.period,
        plan.chain_id,
        crate::dev::Upgrades::PrivateLatest,
        Some(900),
        &extra,
        &plan.supply,
    )?;
    // the rows are read from the genesis `config` (also with `--chainspec`); `config` is not hashed
    let mut g: Value = serde_json::from_str(&genesis).map_err(|e| e.to_string())?;
    if let Some(switch) = plan.pq_backup {
        g["config"][xone_chainspec::PQ_BACKUP_SWITCH_BLOCK_KEY] = json!(switch);
    }
    g["config"][xone_chainspec::PQ_BLOCK_KEY] = json!(PQ_BLOCK);
    g["config"][xone_chainspec::PQ_CONSENSUS_BLOCK_KEY] = json!(PQ_CONSENSUS_BLOCK);
    if plan.pq_v05 {
        // the canonical ladder already schedules pqVerifyBlock and Stage 1 at PQ_BLOCK (5400)
    }
    if plan.pq_mldsa87 {
        // a policy row is never read from a genesis paired with a --chainspec table, so this genesis
        // stands alone: the table's fork blocks go into its `config` and the nodes run without
        // `chainspec` (as labs/pq/signet does); `config` is not hashed, so the genesis hash is the table's
        let t: Value = serde_json::from_str(&table).map_err(|e| e.to_string())?;
        if let Some(blocks) = t["networks"]["dev"]["blocks"].as_object() {
            for (k, v) in blocks {
                let n = v
                    .as_u64()
                    .or_else(|| v.as_str().and_then(|s| s.parse().ok()));
                if let Some(n) = n {
                    g["config"][k] = json!(n);
                }
            }
        }
        let row: Value = serde_json::from_str(MLDSA87_POLICY_ROW).map_err(|e| e.to_string())?;
        g["config"][xone_chainspec::PQ_POLICY_KEY] = row;
    }
    let genesis = serde_json::to_string_pretty(&g).map_err(|e| e.to_string())?;
    let dir = out.join("pq");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    let pw = match &given {
        Some((_, _, text)) => text.clone(),
        None => {
            let mut pw = [0u8; 24];
            getrandom::fill(&mut pw).map_err(|e| e.to_string())?;
            alloy_primitives::hex::encode(pw)
        }
    };
    let password = dir.join("password");
    secret_file(&password, &pw)?;
    let pw = xone_signer::Password::new(pw.into_bytes());
    for (file, key, public_key) in files {
        let ks = match key {
            PqFile::Given(text) => text,
            PqFile::Seed(seed) => xone_signer::pq_keystore::encrypt(
                alg,
                seed.as_slice(),
                &public_key,
                &pw,
                xone_signer::keystore_dir::Kdf::Standard,
            )
            .map_err(|e| format!("{file}: {e}"))?,
        };
        secret_file(&dir.join(&file), &ks)?;
    }
    for (a, key, text) in backups {
        let file = format!("{}-backup.json", pq_name(a));
        let ks = match text {
            Some(text) => text,
            None => xone_signer::pq_keystore::encrypt(
                reg::BACKUP_ALG,
                key.secret_bytes().as_slice(),
                &key.public_key(),
                &pw,
                xone_signer::keystore_dir::Kdf::Standard,
            )
            .map_err(|e| format!("{file}: {e}"))?,
        };
        secret_file(&dir.join(&file), &ks)?;
    }
    write_network(
        out,
        plan,
        &genesis,
        &table,
        &validators,
        &node_keys,
        Some(&(dir, password)),
    )
}

/// A PQ keystore of `--pq`: a fresh seed to encrypt, or a `--keys` file copied as it is.
#[cfg(feature = "pq-devnet")]
#[derive(Clone)]
enum PqFile {
    Seed([u8; 32]),
    Given(String),
}

/// The node directory of node `k` (1-based) under `out`.
pub fn node_dir(out: &Path, k: usize) -> PathBuf {
    out.join(format!("node{k}"))
}

/// `--pq-v06-native`: the profile of a post-quantum devnet whose masternodes hold leanSig
/// (`0x0017`) consensus keys from genesis and no ML-DSA key.
#[derive(Clone, Debug)]
pub struct NativeV06 {
    /// `--devnet`: epoch 90, gap 45; else epoch 900, gap 450 and every block above 60 times 10.
    pub devnet: bool,
    /// `--leaves-log2`: the leaves of each leanSig key, `2^n` from leaf 0 (17..=32).
    pub leaves_log2: u32,
    /// `--genesis-time`: the genesis timestamp (default now); `bogotaTime` is 600 s later.
    pub genesis_time: Option<u64>,
    /// `--stage4`: `pqV05Stage4Block`, absent when `None`.
    pub stage4: Option<u64>,
    /// `--lightkdf`: the light scrypt parameters for the key files (tests).
    pub light_kdf: bool,
    /// `--first-v2`: a chain born at v0.6: one `pqV06NativeBlock` row at the V2 switch block in
    /// place of the stage rows and the two consensus rows, so leanSig signs from the first V2 block.
    pub first_v2: bool,
    /// `--leansig-p2-switch <block>`: a switch from leanSig `0x0017` to `0x0018` at the first
    /// epoch-switch block at or above `block` (`pqLeanSigP2ConsensusBlock`, a multiple of the epoch
    /// above `pqLeanSigConsensusBlock`). Each masternode also gets a `0x0018` key
    /// (`pq/<address>-leansig-p2.json`), held in `PQRegistry` as its backup key from epoch 0, and
    /// `pqLeanSigP2Block` is the `pqLeanSigV06Block` block. `None`: no `0x0018` row.
    pub leansig_p2_switch: Option<u64>,
}

/// The funded post-quantum test accounts of [`init_v06_native`], in XDC.
pub const NATIVE_TEST_ACCOUNTS: [(&str, u64); 4] = [
    ("relayer", 10_000_000),
    ("faucet", 10_000_000),
    ("test-1", 1_000_000),
    ("test-2", 1_000_000),
];

#[cfg(not(feature = "pq-devnet"))]
pub fn init_v06_native(_: &Path, _: &Plan, _: &NativeV06) -> Result<Made, String> {
    Err("--pq-v06-native: this build has no pq-devnet feature".into())
}

/// `--pq-v06-native`: the [`crate::dev::Upgrades::PrivateLatest`] network moved to the early schedule
/// of chain 5150 (epoch `E` = 90 with `--devnet`, else 900): base rows at or below `E` as the
/// ladder divided by 10, every later one at `E + 1` with the post-quantum rows, `pqConsensusBlock` and
/// `pqLeanSigConsensusBlock` at `2 E`, V2 from `E`. `PQRegistry` 0x...009b holds the leanSig runtime
/// and each masternode's leanSig key (`pq/<address>-leansig.json`) from registry epoch 0, its 0x88
/// owner in slot 14; the CREATE2 deployer and the frame verifier are in the alloc, and four funded
/// ML-DSA-65 frame accounts (`accounts/`), paid from the treasury. Also writes `schedule.json`,
/// `pop.json` (each key's proof of possession at leaf 0) and `accounts.json`.
#[cfg(feature = "pq-devnet")]
pub fn init_v06_native(out: &Path, plan: &Plan, n: &NativeV06) -> Result<Made, String> {
    use alloy_primitives::{B256, U256};
    use serde_json::{json, Map, Value};
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    use xone_consensus::v2::{hybrid::LEANSIG, pq_registry_a1 as a1};
    use xone_evm::pq_frame_account as fa;
    if !(17..=32).contains(&n.leaves_log2) {
        return Err("--leaves-log2: 17..=32".into());
    }
    if plan.pq
        || plan.keys.is_some()
        || plan.faucet.is_some()
        || plan.switch_block.is_some()
        || plan.upgrades != crate::dev::Upgrades::PrivateLatest
    {
        return Err("--pq-v06-native makes its own schedule and keys: no --pq, --keys, --faucet, --v2, --switch-block or --upgrades other than private-latest".into());
    }
    if n.first_v2 && n.stage4.is_some() {
        return Err("--first-v2 has no stage rows: no --stage4".into());
    }
    let (out, validators, node_keys) = start(out, plan, true)?;
    let addrs: Vec<Address> = validators.iter().map(address_of).collect();
    let (genesis, table) = crate::dev::chain_supplied(
        &addrs,
        plan.period,
        plan.chain_id,
        crate::dev::Upgrades::PrivateLatest,
        Some(900),
        &crate::dev::Fixture::default(),
        &plan.supply,
    )?;
    let mut g: Value = serde_json::from_str(&genesis).map_err(|e| e.to_string())?;
    let mut t: Value = serde_json::from_str(&table).map_err(|e| e.to_string())?;
    let e: u64 = if n.devnet { 90 } else { 900 };
    // a block of the devnet profile on this profile: at or below 60 as it is, 90 the epoch, 91 the
    // block after it, 180 two epochs
    let at = |d: u64| match d {
        0..=60 => d,
        91 => e + 1,
        _ => d / 90 * e,
    };
    {
        let c = g["config"].as_object_mut().ok_or("genesis config")?;
        let net = &mut t["networks"]["dev"];
        for (k, v) in crate::dev::PRIVATE_LATEST {
            let d = if v >= 100 { v / 10 } else { v };
            let b = at(d.min(91));
            c.insert(k.into(), json!(b));
            net["blocks"][k] = json!(b.to_string());
        }
        crate::dev::set_effective(net);
        // the post-quantum rows, none left from the canonical ladder
        c.retain(|k, _| !k.starts_with("pq") && k != "restrictedEcrecoverBlock");
        // a chain born at v0.6 has the precompiles from its switch block and no stage rows
        let early = if n.first_v2 { e } else { at(91) };
        for k in [
            "pqBlock",
            "pqVerifyBlock",
            "pqFixedVerifyBlock",
            "pqVerifyExtendedBlock",
            "pqLeanSigV06Block",
            "pqV06SidecarBlock",
            "pqV06SealProofBlock",
            "pqEcdsaFreezeBlock",
            "pqFrameEcdsaFreezeBlock",
            "restrictedEcrecoverBlock",
            "pqV05Stage1Block",
            "pqV05Stage2Block",
            "pqV05Stage3Block",
        ] {
            if n.first_v2 && k.starts_with("pqV05Stage") {
                continue;
            }
            let b = match k {
                "pqBlock" if n.first_v2 => early,
                _ => at(91),
            };
            c.insert(k.into(), json!(b));
        }
        if n.first_v2 {
            c.insert("pqV06NativeBlock".into(), json!(e));
        } else {
            c.insert("pqConsensusBlock".into(), json!(at(180)));
            c.insert("pqLeanSigConsensusBlock".into(), json!(at(180)));
        }
        if let Some(p2) = n.leansig_p2_switch {
            let lean = if n.first_v2 { e } else { at(180) };
            if p2 % e != 0 || p2 <= lean {
                return Err(format!(
                    "--leansig-p2-switch {p2}: a multiple of the epoch {e} above {lean}"
                ));
            }
            c.insert("pqLeanSigP2Block".into(), json!(at(91)));
            c.insert("pqLeanSigP2ConsensusBlock".into(), json!(p2));
        }
        if let Some(s4) = n.stage4 {
            c.insert("pqV05Stage4Block".into(), json!(s4));
        }
        let ts = n.genesis_time.unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs())
        });
        c.insert("bogotaTime".into(), json!(ts + 600));
        c.insert("xdcFrameFeeRule".into(), json!("burn"));
        g["timestamp"] = json!(format!("{ts:#x}"));
    }
    // XDPoS in the genesis and the fork table, each value of the table's own type
    for (x, table_side) in [
        (&mut g["config"]["XDPoS"], false),
        (&mut t["networks"]["dev"]["xdpos"], true),
    ] {
        let put = |slot: &mut Value, v: u64| {
            *slot = if slot.is_string() || (table_side && slot.is_null()) {
                json!(v.to_string())
            } else {
                json!(v)
            };
        };
        put(&mut x["epoch"], e);
        put(&mut x["gap"], e / 2);
        put(&mut x["rewardCheckpoint"], e);
        put(&mut x["v2"]["switchBlock"], e);
        let epoch_key = if table_side {
            "switchEpoch"
        } else {
            "SwitchEpoch"
        };
        x["v2"][epoch_key] = json!(1);
        if n.devnet {
            // the tiered config of round 1800 on round 180, minimumSigningTx 3 in a 90-block epoch
            let all = x["v2"]["allConfigs"]
                .as_object_mut()
                .ok_or("XDPoS v2 allConfigs")?;
            let round = crate::dev::TIERED_REWARD_ROUND.to_string();
            let mut c = all.remove(&round).ok_or("no tiered V2 config")?;
            c["switchRound"] = json!(crate::dev::TIERED_REWARD_ROUND / 10);
            c["minimumSigningTx"] = json!(3);
            all.insert((crate::dev::TIERED_REWARD_ROUND / 10).to_string(), c);
        }
        if x["v2"].get("config").is_some() {
            x["v2"]["config"] = x["v2"]["allConfigs"]["0"].clone();
        }
    }
    let dir = out.join("pq");
    let accounts_dir = out.join("accounts");
    for d in [&dir, &accounts_dir] {
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(d)
            .map_err(|e| format!("{}: {e}", d.display()))?;
    }
    let mut pw = [0u8; 24];
    getrandom::fill(&mut pw).map_err(|e| e.to_string())?;
    let pw = alloy_primitives::hex::encode(pw);
    let password = dir.join("password");
    secret_file(&password, &pw)?;
    let pw = xone_signer::Password::new(pw.into_bytes());
    // the leanSig keys, as many at once as the host has cores
    let last = u32::try_from((1u64 << n.leaves_log2) - 1).unwrap_or(u32::MAX);
    let par = std::thread::available_parallelism().map_or(1, usize::from);
    let mut keys = Vec::with_capacity(addrs.len());
    let mut p2_keys = Vec::new();
    let lanes: &[(&str, xone_consensus::v2::hybrid::Lean)] = match n.leansig_p2_switch {
        Some(_) => &[
            ("leansig", xone_consensus::v2::hybrid::Lean::V06),
            ("leansig-p2", xone_consensus::v2::hybrid::Lean::P2),
        ],
        None => &[("leansig", xone_consensus::v2::hybrid::Lean::V06)],
    };
    let jobs: Vec<(Address, &str, xone_consensus::v2::hybrid::Lean)> = addrs
        .iter()
        .flat_map(|a| lanes.iter().map(move |(f, l)| (*a, *f, *l)))
        .collect();
    for chunk in jobs.chunks(par) {
        let built: Vec<Result<_, String>> = std::thread::scope(|s| {
            let hs: Vec<_> = chunk
                .iter()
                .map(|&(a, suffix, lane)| {
                    let path = dir.join(format!("{}-{suffix}.json", pq_name(a)));
                    let pw = &pw;
                    s.spawn(move || {
                        crate::keystore::new_lean_key_file(lane, &path, pw, (0, last), n.light_kdf)
                            .map(|k| (path, k))
                    })
                })
                .collect();
            hs.into_iter()
                .map(|h| {
                    h.join()
                        .map_err(|_| "a leanSig key thread failed".to_owned())?
                })
                .collect()
        });
        for k in built {
            let (path, key) = k?;
            match key.lane() {
                xone_consensus::v2::hybrid::Lean::V06 => keys.push((path, key)),
                xone_consensus::v2::hybrid::Lean::P2 => p2_keys.push((path, key)),
            }
        }
    }
    let word = |v: U256| format!("0x{}", alloy_primitives::hex::encode(v.to_be_bytes::<32>()));
    let mut storage = Map::new();
    let slot0 = xone_consensus::v2::pq_v05_wiring::pack_config_slot0(&a1::RegistryConfig {
        epoch_len: e,
        gap_len: e / 2,
        freeze_block: at(91),
        deadline1_block: 0,
    });
    storage.insert(word(U256::ZERO), json!(word(slot0)));
    let mut pop = vec![];
    let mut notes = vec![];
    for (a, (path, key)) in addrs.iter().zip(&mut keys) {
        let pk = key.public_key().clone();
        for (slot, v) in a1::candidate_genesis_writes(*a, LEANSIG, 0, &pk) {
            storage.insert(format!("{slot}"), json!(word(v)));
        }
        // the 0x88 owner of every generated candidate is the candidate itself
        storage.insert(
            format!(
                "{}",
                a1::mapping_address_slot(*a, a1::SLOT_CANDIDATE_REGISTERED_OWNER)
            ),
            json!(word(U256::from_be_slice(a.as_slice()))),
        );
        // the proof of possession a registration would carry: abi.encode(uint16 scheme, keyHash)
        let kh = a1::key_hash(LEANSIG, &pk);
        let mut payload = U256::from(LEANSIG).to_be_bytes::<32>().to_vec();
        payload.extend_from_slice(kh.as_slice());
        let digest = a1::framed_digest(
            POP_CAND_TAG,
            plan.chain_id,
            a1::PQ_REGISTRY_A1_ADDRESS,
            *a,
            0,
            &payload,
        )
        .ok_or("PoP digest")?;
        let sig = key.sign_pop(&digest)?;
        pop.push(json!({
            "candidate": format!("{a:#x}"),
            "publicKey": format!("0x{}", alloy_primitives::hex::encode(&pk)),
            "keyHash": format!("{kh:#x}"),
            "popDigest": format!("{digest:#x}"),
            "leaf": 0,
            "signature": format!("0x{}", alloy_primitives::hex::encode(&sig)),
        }));
        notes.push(format!(
            "masternode {a}: leanSig key {} (keyHash {kh:#x}, leaves 0..={last})",
            path.display()
        ));
    }
    // the 0x0018 keys: each masternode's backup key from epoch 0. An epoch counts only the key of
    // its own scheme, so the 0x0017 key signs until the switch and the 0x0018 key from it.
    let p2 = xone_consensus::v2::hybrid::LEANSIG_P2;
    for (a, (path, key)) in addrs.iter().zip(&mut p2_keys) {
        let pk = key.public_key().clone();
        for (slot, v) in a1::candidate_backup_genesis_writes(*a, p2, 0, &pk) {
            storage.insert(format!("{slot}"), json!(word(v)));
        }
        let kh = a1::key_hash(p2, &pk);
        let mut payload = U256::from(p2).to_be_bytes::<32>().to_vec();
        payload.extend_from_slice(kh.as_slice());
        let digest = a1::framed_digest(
            POP_CAND_TAG,
            plan.chain_id,
            a1::PQ_REGISTRY_A1_ADDRESS,
            *a,
            0,
            &payload,
        )
        .ok_or("PoP digest")?;
        let sig = key.sign_pop(&digest)?;
        pop.push(json!({
            "candidate": format!("{a:#x}"),
            "scheme": p2,
            "publicKey": format!("0x{}", alloy_primitives::hex::encode(&pk)),
            "keyHash": format!("{kh:#x}"),
            "popDigest": format!("{digest:#x}"),
            "leaf": 0,
            "signature": format!("0x{}", alloy_primitives::hex::encode(&sig)),
        }));
        notes.push(format!(
            "masternode {a}: leanSig 0x0018 key {} (backup key, keyHash {kh:#x}, leaves 0..={last})",
            path.display()
        ));
    }
    let alloc = g["alloc"].as_object_mut().ok_or("genesis alloc")?;
    let code = match n.leansig_p2_switch {
        Some(_) => xone_executor::pq_registry_leansig_p2_code(),
        None => xone_executor::pq_registry_leansig_code(),
    }
    .map_err(|e| format!("{e:?}"))?;
    let contract = |code: &[u8], storage: Map<String, Value>| {
        json!({
            "balance": "0x0",
            "nonce": "0x1",
            "code": format!("0x{}", alloy_primitives::hex::encode(code)),
            "storage": Value::Object(storage),
        })
    };
    let hex_key = |a: Address| alloy_primitives::hex::encode(a.as_slice());
    alloc.insert(
        hex_key(a1::PQ_REGISTRY_A1_ADDRESS),
        contract(&code, storage),
    );
    alloc.insert(
        hex_key(fa::CREATE2_DEPLOYER_ADDRESS),
        contract(fa::CREATE2_DEPLOYER_CODE, Map::new()),
    );
    alloc.insert(
        hex_key(fa::PQ_FRAME_VERIFIER_ADDRESS),
        contract(&fa::pq_frame_verifier_code(), Map::new()),
    );
    // the funded frame accounts, paid from the treasury so the supply stays mainnet's
    let mldsa65 = xone_consensus::v2::hybrid::ML_DSA_65;
    let kdf = if n.light_kdf {
        xone_signer::keystore_dir::Kdf::Light
    } else {
        xone_signer::keystore_dir::Kdf::Standard
    };
    let mut accounts = vec![];
    let mut paid = U256::ZERO;
    for (name, xdc) in NATIVE_TEST_ACCOUNTS {
        let (secret, pk) = crate::pq_account::new_key(mldsa65)?;
        let file = accounts_dir.join(format!("{name}.json"));
        let ks = xone_signer::pq_keystore::encrypt(mldsa65, &secret, &pk, &pw, kdf)
            .map_err(|e| format!("{}: {e}", file.display()))?;
        secret_file(&file, &ks)?;
        let kh = fa::pq_key_hash(mldsa65, &pk);
        let addr = fa::derive_pq_frame_account_address(kh, B256::ZERO);
        let bal = U256::from(xdc) * U256::from(10u64).pow(U256::from(18));
        if alloc.contains_key(&hex_key(addr)) {
            return Err(format!(
                "{name}: frame account {addr} is already in the genesis"
            ));
        }
        alloc.insert(hex_key(addr), json!({ "balance": format!("{bal:#x}") }));
        paid += bal;
        accounts.push(json!({
            "name": name,
            "scheme": mldsa65,
            "schemeName": crate::pq_account::scheme_name(mldsa65),
            "frameAddress": format!("{addr:#x}"),
            "keyHash": format!("{kh:#x}"),
            "salt": format!("{:#x}", B256::ZERO),
            "balance": format!("{bal:#x}"),
            "keyFile": format!("accounts/{name}.json"),
            "passwordFile": "pq/password",
        }));
        notes.push(format!(
            "account {name}: ML-DSA-65 frame account {addr:#x}, {xdc} XDC, {}",
            file.display()
        ));
    }
    let treasury = plan.supply.treasury.ok_or("--treasury: required")?;
    let tb = &mut alloc
        .get_mut(&hex_key(treasury))
        .ok_or("the treasury is not in the genesis")?["balance"];
    let held = crate::dev::parse_wei(tb.as_str().unwrap_or("0"))?;
    let rest = held
        .checked_sub(paid)
        .ok_or("the treasury cannot pay the test accounts")?;
    *tb = json!(format!("{rest:#x}"));
    // the genesis hash and state root of this alloc, in the fork table
    let genesis = serde_json::to_string_pretty(&g).map_err(|e| e.to_string())?;
    let spec = xone_chainspec::load_custom(&t.to_string()).map_err(|e| e.to_string())?;
    let gb = xone_chainspec::Genesis::from_json(&genesis).map_err(|e| e.to_string())?;
    let hash = gb.hash(&spec).map_err(|e| e.to_string())?;
    t["networks"]["dev"]["genesis"] =
        json!({ "hash": hash.to_string(), "stateRoot": gb.state_root().to_string() });
    let mut made = write_network(
        &out,
        plan,
        &genesis,
        &t.to_string(),
        &validators,
        &node_keys,
        Some(&(dir, password)),
    )?;
    for k in 1..=plan.masternodes {
        let d = node_dir(&out, k);
        for d in [d.join("data"), d] {
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("{}: {e}", d.display()))?;
        }
    }
    let c = &g["config"];
    let mut schedule: std::collections::BTreeMap<String, Value> = c
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(k, v)| (k.ends_with("Block") || k.ends_with("Time")) && v.is_u64())
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let x = &c["XDPoS"];
    schedule.insert(
        "XDPoS".into(),
        json!({
            "period": x["period"], "epoch": x["epoch"], "gap": x["gap"], "reward": x["reward"],
            "rewardCheckpoint": x["rewardCheckpoint"], "v2.switchBlock": x["v2"]["switchBlock"],
            "v2.configRounds": x["v2"]["allConfigs"].as_object().map(|a| a.keys().cloned().collect::<Vec<_>>()),
        }),
    );
    schedule.insert("xdcFrameFeeRule".into(), c["xdcFrameFeeRule"].clone());
    let pretty = |v: &Value| serde_json::to_string_pretty(v).map_err(|e| e.to_string());
    write(&out.join("schedule.json"), &pretty(&json!(schedule))?)?;
    write(&out.join("pop.json"), &pretty(&json!(pop))?)?;
    write(&out.join("accounts.json"), &pretty(&json!(accounts))?)?;
    notes.push(format!(
        "{} and the leanSig key files' password {}; schedule.json, pop.json and accounts.json in {}",
        "post-quantum keys under pq/ and accounts/",
        out.join("pq/password").display(),
        out.display()
    ));
    made.notes = notes;
    Ok(made)
}

/// The proof-of-possession tag of `PQRegistry` candidate keys (as `xone pq leansig-rotate`).
#[cfg(feature = "pq-devnet")]
const POP_CAND_TAG: &str = "XDC-PQ-V05-POP-CAND";
