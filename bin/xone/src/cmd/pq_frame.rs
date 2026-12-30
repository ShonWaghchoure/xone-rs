//! Post-freeze Type `0x06` (EIP-8141) PQ frame-account operator commands:
//! - `xone pq frame-address`: derive the deterministic CREATE2 PQ frame account address for an
//!   `xone-pq-2` account keystore (created by `xone pq account-keygen`).
//! - `xone pq frame-send`: build, sign and submit a Type `0x06` PQ frame transaction
//!   (`[PROOF(0x009c), (DEPLOY(0x4e59...956c)?), VERIFY(sender), SENDER(to, value, data)]`).
//! - `xone pq onboard-newcomer`: end-to-end post-freeze newcomer validator onboarding calling
//!   `PQRegistry.onboardPQNewcomer` (and optionally `PQOwnerVault.vaultProposePQ` with `--propose`)
//!   over Type `0x06` PQ frame transactions.

#[cfg(feature = "pq-devnet")]
use alloy_primitives::{hex, keccak256, Address, Bytes, B256, U256};
use clap::ArgMatches;
#[cfg(feature = "pq-devnet")]
use serde_json::{json, Value};
#[cfg(feature = "pq-devnet")]
use xone_consensus::v2::pq_registry_a1::{self as a1, PQ_REGISTRY_A1_ADDRESS};
#[cfg(feature = "pq-devnet")]
use xone_evm::frame::{Frame, Mode};
#[cfg(feature = "pq-devnet")]
use xone_evm::pq_frame_account::{
    build_signed_pq_frame_tx, derive_pq_frame_account_address, pq_key_hash, PqFrameTxRequest,
    CREATE2_DEPLOYER_ADDRESS, DEFAULT_DEPLOY_EXEC_GAS, DEFAULT_DEPLOY_STATE_GAS,
    DEFAULT_PROOF_EXEC_GAS, DEFAULT_VERIFY_EXEC_GAS, PQ_FRAME_VERIFIER_ADDRESS,
};

/// Default minimum stake for `PQOwnerVault.vaultProposePQ` (10,000,000 XDC in wei).
pub const DEFAULT_PROPOSE_STAKE_WEI: &str = "10000000000000000000000000";

/// Default execution and state gas of the `onboardPQNewcomer` SENDER frame. QNet 5051
/// (24 Dec 2026) estimated 17.5M in all; 3M execution gas ran out, 8M + 20M state gas worked.
#[cfg(feature = "pq-devnet")]
const ONBOARD_GAS: u64 = 8_000_000;
#[cfg(feature = "pq-devnet")]
const ONBOARD_STATE_GAS: u64 = 20_000_000;

#[cfg(feature = "pq-devnet")]
fn client(m: &ArgMatches) -> Result<xone_rpc_client::Client, String> {
    let url = m
        .get_one::<String>("rpc")
        .map_or("http://127.0.0.1:8545", String::as_str);
    xone_rpc_client::Client::new(url).map_err(|e| format!("--rpc {url}: {e}"))
}

#[cfg(feature = "pq-devnet")]
fn qty_u256(v: &Value) -> Result<U256, String> {
    v.as_str()
        .and_then(|s| U256::from_str_radix(s.trim_start_matches("0x"), 16).ok())
        .ok_or_else(|| format!("not a quantity: {v}"))
}

#[cfg(feature = "pq-devnet")]
fn qty_u64(v: &Value) -> Result<u64, String> {
    u64::try_from(qty_u256(v)?).map_err(|e| e.to_string())
}

#[cfg(feature = "pq-devnet")]
fn qty_u128(v: &Value) -> Result<u128, String> {
    u128::try_from(qty_u256(v)?).map_err(|e| e.to_string())
}

#[cfg(feature = "pq-devnet")]
fn parse_addr(flag: &str, s: &str) -> Result<Address, String> {
    s.parse::<Address>()
        .map_err(|e| format!("--{flag} {s}: {e}"))
}

#[cfg(feature = "pq-devnet")]
fn parse_u256(flag: &str, s: &str) -> Result<U256, String> {
    let s = s.trim();
    match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(h) => U256::from_str_radix(h, 16),
        None => U256::from_str_radix(s, 10),
    }
    .map_err(|e| format!("--{flag} {s}: {e}"))
}

#[cfg(feature = "pq-devnet")]
fn parse_u64(flag: &str, s: &str) -> Result<u64, String> {
    let s = s.trim();
    match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(h) => u64::from_str_radix(h, 16),
        None => s.parse::<u64>(),
    }
    .map_err(|e| format!("--{flag} {s}: {e}"))
}

#[cfg(feature = "pq-devnet")]
fn parse_salt(m: &ArgMatches) -> Result<B256, String> {
    match m.get_one::<String>("salt") {
        Some(s) => s.parse::<B256>().map_err(|e| format!("--salt {s}: {e}")),
        None => Ok(B256::ZERO),
    }
}

#[cfg(feature = "pq-devnet")]
fn hex_or_file(flag: &str, s: &str) -> Result<Vec<u8>, String> {
    if let Some(path) = s.strip_prefix('@') {
        let raw = std::fs::read(path).map_err(|e| format!("--{flag} {path}: {e}"))?;
        let text = String::from_utf8_lossy(&raw);
        let t = text.trim();
        if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
            hex::decode(h).map_err(|e| format!("--{flag} {path}: {e}"))
        } else {
            Ok(raw)
        }
    } else {
        hex::decode(s.trim_start_matches("0x").trim_start_matches("0X"))
            .map_err(|e| format!("--{flag}: {e}"))
    }
}

#[cfg(feature = "pq-devnet")]
fn abi_word_u64(v: u64) -> [u8; 32] {
    U256::from(v).to_be_bytes::<32>()
}

#[cfg(feature = "pq-devnet")]
fn abi_pad_bytes(data: &[u8]) -> Vec<u8> {
    let padded = data.len().div_ceil(32).saturating_mul(32);
    let mut out = Vec::with_capacity(32 + padded);
    out.extend_from_slice(&abi_word_u64(u64::try_from(data.len()).unwrap_or(0)));
    out.extend_from_slice(data);
    out.resize(32 + padded, 0u8);
    out
}

/// ABI-encode `PQRegistry.onboardPQNewcomer(OnboardNewcomerArgs)`.
#[cfg(feature = "pq-devnet")]
#[allow(
    clippy::too_many_arguments,
    reason = "one argument per ABI field of onboardPQNewcomer"
)]
pub fn encode_onboard_newcomer_calldata(
    owner: Address,
    candidate: Address,
    owner_scheme: u16,
    owner_pk: &[u8],
    owner_pop_sig: &[u8],
    cand_scheme: u16,
    cand_pk: &[u8],
    cand_pop_sig: &[u8],
) -> Vec<u8> {
    let parts = [
        abi_pad_bytes(owner_pk),
        abi_pad_bytes(owner_pop_sig),
        abi_pad_bytes(cand_pk),
        abi_pad_bytes(cand_pop_sig),
    ];
    let mut offs = [0u64; 4];
    let mut cur: u64 = 8 * 32;
    for (i, p) in parts.iter().enumerate() {
        offs[i] = cur;
        cur = cur.saturating_add(u64::try_from(p.len()).unwrap_or(0));
    }
    let sel =
        &keccak256("onboardPQNewcomer((address,address,uint16,bytes,bytes,uint16,bytes,bytes))")
            [..4];
    let mut out = Vec::with_capacity(4 + 32 + usize::try_from(cur).unwrap_or(0));
    out.extend_from_slice(sel);
    out.extend_from_slice(&abi_word_u64(32));
    out.extend_from_slice(owner.into_word().as_slice());
    out.extend_from_slice(candidate.into_word().as_slice());
    out.extend_from_slice(&abi_word_u64(u64::from(owner_scheme)));
    out.extend_from_slice(&abi_word_u64(offs[0]));
    out.extend_from_slice(&abi_word_u64(offs[1]));
    out.extend_from_slice(&abi_word_u64(u64::from(cand_scheme)));
    out.extend_from_slice(&abi_word_u64(offs[2]));
    out.extend_from_slice(&abi_word_u64(offs[3]));
    for p in &parts {
        out.extend_from_slice(p);
    }
    out
}

/// Compute the `XDC-PQ-V05-ONBOARD-NEWCOMER` digest signed by both cold owner and newcomer candidate.
#[cfg(feature = "pq-devnet")]
#[allow(
    clippy::too_many_arguments,
    reason = "one argument per ABI field of onboardPQNewcomer"
)]
pub fn onboard_newcomer_digest(
    chain_id: u64,
    owner: Address,
    candidate: Address,
    nonce: u64,
    owner_scheme: u16,
    owner_pk: &[u8],
    cand_scheme: u16,
    cand_pk: &[u8],
) -> Result<B256, String> {
    let owner_kh = a1::key_hash(owner_scheme, owner_pk);
    let cand_kh = a1::key_hash(cand_scheme, cand_pk);
    let mut payload = Vec::with_capacity(5 * 32);
    payload.extend_from_slice(owner.into_word().as_slice());
    payload.extend_from_slice(&abi_word_u64(u64::from(owner_scheme)));
    payload.extend_from_slice(owner_kh.as_slice());
    payload.extend_from_slice(&abi_word_u64(u64::from(cand_scheme)));
    payload.extend_from_slice(cand_kh.as_slice());
    a1::framed_digest(
        "XDC-PQ-V05-ONBOARD-NEWCOMER",
        chain_id,
        PQ_REGISTRY_A1_ADDRESS,
        candidate,
        nonce,
        &payload,
    )
    .ok_or_else(|| "failed to compute XDC-PQ-V05-ONBOARD-NEWCOMER digest".to_owned())
}

#[cfg(feature = "pq-devnet")]
fn sig_len_for_scheme(scheme_id: u16) -> Result<usize, String> {
    xone_primitives::pq_scheme::scheme(scheme_id)
        .filter(|s| s.account && !s.stateful)
        .map(|s| s.signature)
        .ok_or_else(|| {
            format!(
                "scheme {scheme_id:#06x} is not a stateless PQ account scheme supported by 0x0101"
            )
        })
}

#[cfg(feature = "pq-devnet")]
fn open_account_key(
    key_flag: &str,
    pw_flag: &str,
    m: &ArgMatches,
) -> Result<xone_node::pq_account::PqSecret, String> {
    let key_path = m
        .get_one::<String>(key_flag)
        .ok_or_else(|| format!("--{key_flag} is required"))?;
    let pw_path = m
        .get_one::<String>(pw_flag)
        .or_else(|| m.get_one::<String>("password"))
        .ok_or_else(|| format!("--{pw_flag} (or --password) is required"))?;
    xone_node::pq_account::open(
        std::path::Path::new(key_path),
        std::path::Path::new(pw_path),
    )
}

#[cfg(feature = "pq-devnet")]
fn has_code(rpc: &xone_rpc_client::Client, addr: Address) -> Result<bool, String> {
    let v = rpc
        .raw("eth_getCode", json!([format!("{addr:#x}"), "latest"]))
        .map_err(|e| format!("eth_getCode({addr:#x}): {e}"))?;
    Ok(v.as_str().is_some_and(|s| s.len() > 2))
}

#[cfg(feature = "pq-devnet")]
fn fetch_fees(
    rpc: &xone_rpc_client::Client,
    m: &ArgMatches,
    total_gas: u64,
) -> Result<(u128, u128), String> {
    let priority = match m.get_one::<String>("max-priority-fee") {
        Some(s) => u128::try_from(parse_u256("max-priority-fee", s)?)
            .map_err(|_| "--max-priority-fee exceeds u128".to_owned())?,
        None => rpc
            .raw("eth_maxPriorityFeePerGas", json!([]))
            .ok()
            .and_then(|v| qty_u128(&v).ok())
            .unwrap_or(1_000_000_000u128),
    };
    let max_fee = match m.get_one::<String>("max-fee") {
        Some(s) => u128::try_from(parse_u256("max-fee", s)?)
            .map_err(|_| "--max-fee exceeds u128".to_owned())?,
        None => {
            let base = rpc
                .raw("eth_getBlockByNumber", json!(["latest", false]))
                .ok()
                .and_then(|b| b.get("baseFeePerGas").cloned())
                .and_then(|v| qty_u128(&v).ok())
                .unwrap_or(12_500_000_000u128);
            let per_gas = base.saturating_mul(2).saturating_add(priority);
            per_gas.saturating_mul(u128::from(total_gas.max(500_000)))
        }
    };
    Ok((max_fee, priority))
}

#[cfg(feature = "pq-devnet")]
#[allow(
    clippy::too_many_arguments,
    reason = "one argument per caller-controlled field of the Type 0x06 frame transaction"
)]
fn submit_frame_call(
    rpc: &xone_rpc_client::Client,
    m: &ArgMatches,
    secret: &xone_node::pq_account::PqSecret,
    salt: B256,
    to: Address,
    value: U256,
    data: Vec<u8>,
    exec_gas: u64,
    state_gas: u64,
    nonce_override: Option<u64>,
    force_deploy: bool,
    dry_run: bool,
) -> Result<Value, String> {
    let scheme_id = secret.algorithm;
    let sig_len = sig_len_for_scheme(scheme_id)?;
    let key_hash = pq_key_hash(scheme_id, &secret.public_key);
    let sender = derive_pq_frame_account_address(key_hash, salt);

    if !has_code(rpc, PQ_FRAME_VERIFIER_ADDRESS)? {
        return Err(format!(
            "PQ frame verifier {PQ_FRAME_VERIFIER_ADDRESS:#x} has no code on this chain; activate pqPostFreezeOnboardingBlock before submitting post-freeze Type 0x06 transactions"
        ));
    }
    let sender_deployed = has_code(rpc, sender)?;
    let include_deploy = force_deploy || !sender_deployed;
    if include_deploy && !has_code(rpc, CREATE2_DEPLOYER_ADDRESS)? {
        return Err(format!(
            "CREATE2 deployer {CREATE2_DEPLOYER_ADDRESS:#x} has no code on this chain; activate pqPostFreezeOnboardingBlock before deploying a new PQ frame account"
        ));
    }

    let chain_id = qty_u64(
        &rpc.raw("eth_chainId", json!([]))
            .map_err(|e| format!("eth_chainId: {e}"))?,
    )?;
    let nonce = match nonce_override {
        Some(n) => n,
        None => qty_u64(
            &rpc.raw(
                "eth_getTransactionCount",
                json!([format!("{sender:#x}"), "pending"]),
            )
            .map_err(|e| format!("eth_getTransactionCount: {e}"))?,
        )?,
    };

    let total_gas = DEFAULT_PROOF_EXEC_GAS
        .saturating_add(if include_deploy {
            DEFAULT_DEPLOY_EXEC_GAS.saturating_add(DEFAULT_DEPLOY_STATE_GAS)
        } else {
            0
        })
        .saturating_add(DEFAULT_VERIFY_EXEC_GAS)
        .saturating_add(exec_gas)
        .saturating_add(state_gas)
        .saturating_add(50_000);
    let (max_fee, max_priority_fee) = fetch_fees(rpc, m, total_gas)?;

    let bal = qty_u256(
        &rpc.raw("eth_getBalance", json!([format!("{sender:#x}"), "latest"]))
            .map_err(|e| format!("eth_getBalance: {e}"))?,
    )?;
    let need = value.saturating_add(U256::from(max_fee));
    if !dry_run && bal < need {
        return Err(format!(
            "PQ frame account {sender:#x} balance {bal} wei is below value + max_fee ({need} wei); fund {sender:#x} first"
        ));
    }

    let tx = build_signed_pq_frame_tx(
        &PqFrameTxRequest {
            chain_id,
            nonce,
            scheme_id,
            pk: secret.public_key.clone(),
            sig_len,
            salt,
            include_deploy,
            max_fee,
            max_priority_fee,
            proof_exec_gas: DEFAULT_PROOF_EXEC_GAS,
            deploy_exec_gas: DEFAULT_DEPLOY_EXEC_GAS,
            deploy_state_gas: DEFAULT_DEPLOY_STATE_GAS,
            verify_exec_gas: DEFAULT_VERIFY_EXEC_GAS,
            sender_frames: vec![Frame {
                mode: Mode::Sender,
                flags: 0,
                to: Some(to),
                execution_gas: exec_gas,
                state_gas,
                value,
                data: Bytes::from(data),
            }],
        },
        |sig_hash| xone_node::pq_account::sign(scheme_id, &secret.secret, sig_hash),
    )?;
    let raw = tx.encode();
    let raw_hex = format!("0x{}", hex::encode(&raw));
    let tx_hash = if dry_run {
        format!("{:#x}", xone_executor::tx::tx_hash(&raw))
    } else {
        rpc.raw("eth_sendRawTransaction", json!([&raw_hex]))
            .map_err(|e| format!("eth_sendRawTransaction: {e}"))?
            .as_str()
            .ok_or_else(|| "eth_sendRawTransaction returned non-string hash".to_owned())?
            .to_owned()
    };

    Ok(json!({
        "txHash": tx_hash,
        "sender": format!("{sender:#x}"),
        "to": format!("{to:#x}"),
        "nonce": nonce,
        "chainId": chain_id,
        "deployedInTx": include_deploy,
        "value": value.to_string(),
        "maxFee": max_fee.to_string(),
        "dryRun": dry_run,
        "rawTx": raw_hex,
    }))
}

/// `xone pq frame-address`: derive the deterministic CREATE2 PQ frame account address.
pub fn frame_address(m: &ArgMatches) -> Result<String, String> {
    #[cfg(not(feature = "pq-devnet"))]
    {
        let _ = m;
        Err("xone pq frame-address requires a --features pq-devnet build".to_owned())
    }
    #[cfg(feature = "pq-devnet")]
    {
        let secret = open_account_key("key", "password", m)?;
        let salt = parse_salt(m)?;
        let _ = sig_len_for_scheme(secret.algorithm)?;
        let kh = pq_key_hash(secret.algorithm, &secret.public_key);
        let addr = derive_pq_frame_account_address(kh, salt);
        if m.get_flag("json") {
            return Ok(format!(
                "{}
",
                json!({
                    "address": format!("{addr:#x}"),
                    "schemeId": secret.algorithm,
                    "scheme": xone_node::pq_account::scheme_name(secret.algorithm),
                    "keyHash": format!("{kh:#x}"),
                    "salt": format!("{salt:#x}"),
                    "deployer": format!("{CREATE2_DEPLOYER_ADDRESS:#x}"),
                    "verifier": format!("{PQ_FRAME_VERIFIER_ADDRESS:#x}"),
                })
            ));
        }
        Ok(format!(
            "frame account: {addr:#x}
scheme:        {:#06x} ({})
key hash:      {kh:#x}
salt:          {salt:#x}
deployer:      {CREATE2_DEPLOYER_ADDRESS:#x}
verifier:      {PQ_FRAME_VERIFIER_ADDRESS:#x}
",
            secret.algorithm,
            xone_node::pq_account::scheme_name(secret.algorithm),
        ))
    }
}

/// `xone pq frame-send`: submit a Type `0x06` PQ frame transaction.
pub fn frame_send(m: &ArgMatches) -> Result<String, String> {
    #[cfg(not(feature = "pq-devnet"))]
    {
        let _ = m;
        Err("xone pq frame-send requires a --features pq-devnet build".to_owned())
    }
    #[cfg(feature = "pq-devnet")]
    {
        let rpc = client(m)?;
        let secret = open_account_key("key", "password", m)?;
        let salt = parse_salt(m)?;
        let to = parse_addr(
            "to",
            m.get_one::<String>("to")
                .ok_or_else(|| "--to is required".to_owned())?,
        )?;
        let value = match m.get_one::<String>("value") {
            Some(s) => parse_u256("value", s)?,
            None => U256::ZERO,
        };
        let data = match m.get_one::<String>("data") {
            Some(s) => hex_or_file("data", s)?,
            None => Vec::new(),
        };
        let exec_gas = match m.get_one::<String>("gas") {
            Some(s) => parse_u64("gas", s)?,
            None => 1_000_000,
        };
        let state_gas = match m.get_one::<String>("state-gas") {
            Some(s) => parse_u64("state-gas", s)?,
            None => 500_000,
        };
        let nonce = m
            .get_one::<String>("nonce")
            .map(|s| parse_u64("nonce", s))
            .transpose()?;
        let force_deploy = m.get_flag("deploy");
        let dry_run = m.get_flag("dry-run");
        let out = submit_frame_call(
            &rpc,
            m,
            &secret,
            salt,
            to,
            value,
            data,
            exec_gas,
            state_gas,
            nonce,
            force_deploy,
            dry_run,
        )?;
        if m.get_flag("json") {
            return Ok(format!(
                "{out}
"
            ));
        }
        Ok(format!(
            "txHash:       {}
sender:       {}
to:           {}
nonce:        {}
deployedInTx: {}
dryRun:       {}
",
            out["txHash"].as_str().unwrap_or(""),
            out["sender"].as_str().unwrap_or(""),
            out["to"].as_str().unwrap_or(""),
            out["nonce"],
            out["deployedInTx"],
            out["dryRun"],
        ))
    }
}

/// `--gas` and `--state-gas` of `onboard-newcomer`, or their defaults.
#[cfg(feature = "pq-devnet")]
fn onboard_gas(m: &ArgMatches) -> Result<(u64, u64), String> {
    let get = |flag: &str, default: u64| {
        m.get_one::<String>(flag)
            .map_or(Ok(default), |s| parse_u64(flag, s))
    };
    Ok((
        get("gas", ONBOARD_GAS)?,
        get("state-gas", ONBOARD_STATE_GAS)?,
    ))
}

/// The vault operations `--propose` sends after `onboardPQNewcomer` mines. `0x88.propose` is
/// `onlyKYCWhitelisted` and a new vault has no KYC, so `vaultUploadKYCPQ` goes first.
#[cfg(feature = "pq-devnet")]
fn propose_ops(
    candidate: Address,
    stake: U256,
    kyc: Option<&str>,
) -> Result<Vec<super::pq_v05::VaultOp>, String> {
    let kyc = kyc.filter(|k| !k.is_empty()).ok_or(
        "--propose needs --kyc <string>: 0x88.propose is onlyKYCWhitelisted and a new vault has \
         no KYC, so it must call vaultUploadKYCPQ first. Pass --kyc, or onboard without --propose \
         and then run `xone pq vault upload-kyc` and `xone pq vault propose`",
    )?;
    Ok(vec![
        super::pq_v05::VaultOp::UploadKyc {
            kyc: kyc.to_owned(),
        },
        super::pq_v05::VaultOp::Propose {
            target: candidate,
            value: stake,
        },
    ])
}

/// Why a mined frame transaction failed, or `None` when it and its SENDER frame succeeded.
#[cfg(feature = "pq-devnet")]
fn receipt_error(
    rec: &Value,
    what: &str,
    tx_hash: &str,
    gas: u64,
    state_gas: u64,
) -> Option<String> {
    let sender = rec["frameReceipts"].as_array().and_then(|f| f.last());
    let ok = |v: &Value| v.as_str() == Some("0x1");
    if ok(&rec["status"]) && sender.is_none_or(|f| ok(&f["status"])) {
        return None;
    }
    let used = |k: &str| sender.and_then(|f| qty_u64(&f[k]).ok());
    let (e, st) = (used("executionGasUsed"), used("stateGasUsed"));
    if e >= Some(gas) || st >= Some(state_gas) {
        return Some(format!(
            "{what} tx {tx_hash} ran out of gas: the SENDER frame used {} of {gas} execution gas \
             (--gas) and {} of {state_gas} state gas (--state-gas); send it again with more gas",
            e.unwrap_or_default(),
            st.unwrap_or_default(),
        ));
    }
    Some(format!("{what} tx {tx_hash} reverted on-chain"))
}

/// Waits up to 60 seconds for `tx_hash` to mine and fails with [`receipt_error`].
#[cfg(feature = "pq-devnet")]
fn wait_mined(
    rpc: &xone_rpc_client::Client,
    tx_hash: &str,
    what: &str,
    gas: u64,
    state_gas: u64,
) -> Result<(), String> {
    for _ in 0..60 {
        let rec = rpc
            .raw("eth_getTransactionReceipt", json!([tx_hash]))
            .map_err(|e| format!("eth_getTransactionReceipt: {e}"))?;
        if !rec.is_null() {
            return receipt_error(&rec, what, tx_hash, gas, state_gas).map_or(Ok(()), Err);
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    Err(format!("timed out waiting for {what} tx {tx_hash} to mine"))
}

/// `xone pq onboard-newcomer`: end-to-end post-freeze newcomer validator onboarding via Type `0x06`.
pub fn onboard_newcomer(m: &ArgMatches) -> Result<String, String> {
    #[cfg(not(feature = "pq-devnet"))]
    {
        let _ = m;
        Err("xone pq onboard-newcomer requires a --features pq-devnet build".to_owned())
    }
    #[cfg(feature = "pq-devnet")]
    {
        let rpc = client(m)?;
        let relayer = open_account_key("key", "password", m)?;
        let owner_secret = open_account_key("owner-key", "owner-password", m)?;
        let cand_secret = open_account_key("candidate-key", "candidate-password", m)?;
        let salt = parse_salt(m)?;
        let owner = parse_addr(
            "owner",
            m.get_one::<String>("owner")
                .ok_or_else(|| "--owner is required".to_owned())?,
        )?;
        let candidate = parse_addr(
            "candidate",
            m.get_one::<String>("candidate")
                .ok_or_else(|| "--candidate is required".to_owned())?,
        )?;
        let dry_run = m.get_flag("dry-run");
        let propose = m.get_flag("propose");
        let stake = parse_u256(
            "stake",
            m.get_one::<String>("stake")
                .map_or(DEFAULT_PROPOSE_STAKE_WEI, String::as_str),
        )?;

        let vault_ops = if propose {
            if dry_run {
                return Err(
                    "--propose cannot be combined with --dry-run because the vault address is read after onboardPQNewcomer mines"
                        .to_owned(),
                );
            }
            propose_ops(
                candidate,
                stake,
                m.get_one::<String>("kyc").map(String::as_str),
            )?
        } else {
            Vec::new()
        };

        // Check PQRegistry.frozen() before building the transaction.
        let frozen_sel = format!("0x{}", hex::encode(&keccak256("frozen()")[..4]));
        let frozen_res = rpc
            .raw(
                "eth_call",
                json!([{"to": format!("{PQ_REGISTRY_A1_ADDRESS:#x}"), "data": frozen_sel}, "latest"]),
            )
            .map_err(|e| format!("eth_call PQRegistry.frozen(): {e}"))?;
        let is_frozen = qty_u256(&frozen_res).unwrap_or(U256::ZERO) != U256::ZERO;
        if !is_frozen {
            return Err(format!(
                "PQRegistry ({PQ_REGISTRY_A1_ADDRESS:#x}) reports frozen() == false (slot 0 freezeBlock is unset or not yet reached); activate pqPostFreezeOnboardingBlock so onboardPQNewcomer does not revert with NotFrozenYet()"
            ));
        }

        let chain_id = qty_u64(
            &rpc.raw("eth_chainId", json!([]))
                .map_err(|e| format!("eth_chainId: {e}"))?,
        )?;
        let cand_nonce_slot = a1::mapping_address_slot(candidate, a1::SLOT_NONCE);
        let cand_nonce = qty_u64(
            &rpc.raw(
                "eth_getStorageAt",
                json!([
                    format!("{PQ_REGISTRY_A1_ADDRESS:#x}"),
                    format!("{cand_nonce_slot:#x}"),
                    "latest"
                ]),
            )
            .map_err(|e| format!("eth_getStorageAt PQRegistry.nonces: {e}"))?,
        )?;

        let digest = onboard_newcomer_digest(
            chain_id,
            owner,
            candidate,
            cand_nonce,
            owner_secret.algorithm,
            &owner_secret.public_key,
            cand_secret.algorithm,
            &cand_secret.public_key,
        )?;
        let owner_pop = xone_node::pq_account::sign(
            owner_secret.algorithm,
            &owner_secret.secret,
            digest.as_slice(),
        )?;
        let cand_pop = xone_node::pq_account::sign(
            cand_secret.algorithm,
            &cand_secret.secret,
            digest.as_slice(),
        )?;
        let onboard_data = encode_onboard_newcomer_calldata(
            owner,
            candidate,
            owner_secret.algorithm,
            &owner_secret.public_key,
            &owner_pop,
            cand_secret.algorithm,
            &cand_secret.public_key,
            &cand_pop,
        );

        let (onboard_gas, onboard_state_gas) = onboard_gas(m)?;

        let onboard_out = submit_frame_call(
            &rpc,
            m,
            &relayer,
            salt,
            PQ_REGISTRY_A1_ADDRESS,
            U256::ZERO,
            onboard_data,
            onboard_gas,
            onboard_state_gas,
            None,
            false,
            dry_run,
        )?;

        let mut propose_out: Option<Value> = None;
        let mut kyc_out: Option<Value> = None;
        let mut vault_addr: Option<Address> = None;

        if !dry_run {
            wait_mined(
                &rpc,
                onboard_out["txHash"].as_str().unwrap_or(""),
                "onboardPQNewcomer",
                onboard_gas,
                onboard_state_gas,
            )?;
        }
        if !vault_ops.is_empty() {
            let vault_slot = a1::mapping_address_slot(candidate, a1::SLOT_VAULT);
            let vault_raw = qty_u256(
                &rpc.raw(
                    "eth_getStorageAt",
                    json!([
                        format!("{PQ_REGISTRY_A1_ADDRESS:#x}"),
                        format!("{vault_slot:#x}"),
                        "latest"
                    ]),
                )
                .map_err(|e| format!("eth_getStorageAt PQRegistry.vaults: {e}"))?,
            )?;
            let vault = Address::from_word(B256::from(vault_raw));
            if vault.is_zero() {
                return Err(format!(
                    "PQRegistry.vaults({candidate:#x}) is still zero after onboardPQNewcomer"
                ));
            }
            vault_addr = Some(vault);
        }
        for op in vault_ops {
            let vault = vault_addr.unwrap_or_default();
            let vault_nonce = qty_u64(
                &rpc.raw(
                    "eth_getStorageAt",
                    json!([
                        format!("{vault:#x}"),
                        format!("{:#x}", B256::ZERO),
                        "latest"
                    ]),
                )
                .map_err(|e| format!("eth_getStorageAt PQOwnerVault.vaultNonce: {e}"))?,
            )?;
            let digest = super::pq_v05::vault_digest(chain_id, vault, vault_nonce, &op);
            let sig = xone_node::pq_account::sign(
                owner_secret.algorithm,
                &owner_secret.secret,
                digest.as_slice(),
            )?;
            let data = super::pq_v05::vault_calldata(
                &op,
                owner_secret.algorithm,
                &owner_secret.public_key,
                &sig,
            );
            // uploadKYC used 0.11M execution and 0.29M state gas on QNet 5051 (block 23,321).
            let (what, value, gas, state_gas) = match op {
                super::pq_v05::VaultOp::Propose { value, .. } => {
                    ("vaultProposePQ", value, 1_000_000, 2_000_000)
                }
                _ => ("vaultUploadKYCPQ", U256::ZERO, 1_500_000, 1_000_000),
            };
            let out = submit_frame_call(
                &rpc, m, &relayer, salt, vault, value, data, gas, state_gas, None, false, false,
            )?;
            wait_mined(
                &rpc,
                out["txHash"].as_str().unwrap_or(""),
                what,
                gas,
                state_gas,
            )?;
            if what == "vaultProposePQ" {
                propose_out = Some(out);
            } else {
                kyc_out = Some(out);
            }
        }

        if m.get_flag("json") {
            return Ok(format!(
                "{}
",
                json!({
                    "owner": format!("{owner:#x}"),
                    "candidate": format!("{candidate:#x}"),
                    "candidateNonce": cand_nonce,
                    "onboardDigest": format!("{digest:#x}"),
                    "onboardTx": onboard_out,
                    "vault": vault_addr.map(|v| format!("{v:#x}")),
                    "uploadKycTx": kyc_out,
                    "proposeTx": propose_out,
                })
            ));
        }
        let mut s = format!(
            "onboardTx:    {}
sender:       {}
owner:        {owner:#x}
candidate:    {candidate:#x}
deployedInTx: {}
",
            onboard_out["txHash"].as_str().unwrap_or(""),
            onboard_out["sender"].as_str().unwrap_or(""),
            onboard_out["deployedInTx"],
        );
        if let Some(v) = vault_addr {
            s += &format!(
                "vault:        {v:#x}
"
            );
        }
        if let Some(k) = kyc_out {
            s += &format!(
                "uploadKycTx:  {}
",
                k["txHash"].as_str().unwrap_or("")
            );
        }
        if let Some(p) = propose_out {
            s += &format!(
                "proposeTx:    {}
stake:        {} wei
",
                p["txHash"].as_str().unwrap_or(""),
                stake,
            );
        }
        Ok(s)
    }
}

#[cfg(all(test, feature = "pq-devnet"))]
mod tests {
    use super::super::pq_v05::VaultOp;
    use super::*;

    #[test]
    fn dry_run_hash_is_the_frame_identifying_hash_not_keccak_of_raw() {
        // tests-hegota-devnet@v0.1.0 transaction_hash vector `name_empty-proof`
        let raw = hex::decode("06f8bd01c007941111111111111111111111111111111111111111f893f85f0380942222222222222222222222222222222222222222c4821f408080b84000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000000cf010380c58301388080808412345678e10280943333333333333333333333333333333333333333c48275308080830080ffce880de0b6b3a7640000843b9aca00c0").unwrap();
        let h = xone_executor::tx::tx_hash(&raw);
        assert_eq!(
            format!("{h:#x}"),
            "0x0a120eec750116dcba2c8c001d20ea388199c761339319ae48f17847923ed974"
        );
        assert_ne!(h, keccak256(&raw));
    }

    #[test]
    fn onboard_gas_defaults_cover_the_live_5051_estimate() {
        // QNet 5051: 17.5M estimated; 3M execution gas ran out (0x370725d0..4994), 8M + 20M worked.
        let cmd = crate::flags::command()
            .find_subcommand("pq")
            .and_then(|c| c.find_subcommand("onboard-newcomer"))
            .unwrap()
            .clone()
            .no_binary_name(false);
        let base = [
            "x",
            "--key",
            "k",
            "--password",
            "p",
            "--owner",
            "o",
            "--owner-key",
            "ok",
        ];
        let base = [&base[..], &["--candidate", "c", "--candidate-key", "ck"]].concat();
        let m = cmd.clone().try_get_matches_from(&base).unwrap();
        let (gas, state_gas) = onboard_gas(&m).unwrap();
        assert!(
            gas >= 8_000_000 && state_gas >= 20_000_000,
            "{gas} {state_gas}"
        );
        assert!(gas + state_gas >= 17_500_000);
        let m = cmd
            .try_get_matches_from([&base[..], &["--gas", "9", "--state-gas", "7"]].concat())
            .unwrap();
        assert_eq!(onboard_gas(&m), Ok((9, 7)));
    }

    #[test]
    fn receipt_error_names_out_of_gas() {
        let rec = |status: &str, e: &str| {
            json!({"status": status, "frameReceipts": [
                {"status": "0x1", "executionGasUsed": "0x10", "stateGasUsed": "0x0"},
                {"status": status, "executionGasUsed": e, "stateGasUsed": "0x0"},
            ]})
        };
        assert_eq!(
            receipt_error(&rec("0x1", "0x10"), "x", "0xab", 3_000_000, 1),
            None
        );
        let oog = receipt_error(&rec("0x0", "0x2dc6c0"), "x", "0xab", 3_000_000, 15_000_000);
        assert!(oog.unwrap().contains("ran out of gas"));
        let rev = receipt_error(&rec("0x0", "0x10"), "x", "0xab", 3_000_000, 15_000_000);
        assert_eq!(rev.unwrap(), "x tx 0xab reverted on-chain");
    }

    #[test]
    fn propose_uploads_kyc_first_or_refuses() {
        let c = Address::repeat_byte(1);
        let stake = U256::from(5);
        let err = propose_ops(c, stake, None).unwrap_err();
        assert!(
            err.contains("--kyc") && err.contains("xone pq vault upload-kyc"),
            "{err}"
        );
        assert!(propose_ops(c, stake, Some("")).is_err());
        assert_eq!(
            propose_ops(c, stake, Some("k")).unwrap(),
            vec![
                VaultOp::UploadKyc { kyc: "k".into() },
                VaultOp::Propose {
                    target: c,
                    value: stake
                },
            ]
        );
    }
}
