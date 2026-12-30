//! `XDPoS_getConfig` (XinFinOrg/XDPoSChain `params/chainconfigview`, EIP-7910 shape
//! with `activationBlock`). XDPoSChain master methods, pinned at `cb1ef79`.

use crate::json::{addr, hex, q};
use alloy_primitives::{address, Address};
use serde_json::{json, Map, Value};
use xone_chainspec::{eip7910, ChainSpec, ForkBlock};

/// HISTORY_STORAGE_ADDRESS (EIP-2935), the same address as geth `params.HistoryStorageAddress`.
const HISTORY_STORAGE: Address = address!("0000f90827f1c53a10cb7a02335b175320002935");
const MASTERNODE_VOTING: Address = address!("0000000000000000000000000000000000000088");
const BLOCK_SIGNERS: Address = address!("0000000000000000000000000000000000000089");
const RANDOMIZE: Address = address!("0000000000000000000000000000000000000090");
const XDCX: Address = address!("0000000000000000000000000000000000000091");
const TRADING_STATE: Address = address!("0000000000000000000000000000000000000092");
const XDCX_LENDING: Address = address!("0000000000000000000000000000000000000093");
const XDCX_LENDING_FINALIZED: Address = address!("0000000000000000000000000000000000000094");

/// The current / next / last config view at `head`, or an error if the chain has no genesis hash.
pub fn get_config(spec: &ChainSpec, head: u64) -> Value {
    let forks = gather_fork_blocks(spec);
    let (current, next, last) = config_blocks(&forks, head);
    json!({
        "current": current.map(|b| assemble(spec, b)),
        "next": next.map(|b| assemble(spec, b)),
        "last": last.map(|b| assemble(spec, b)),
    })
}

/// Unique scheduled block forks, matching a running geth after its built-in backfill:
/// every modelled `*Block` that is a concrete height, every effective predicate height, and
/// the V2 switch. The far-future placeholder (`ForkBlock::Unscheduled`) is left out, so a
/// head past the last real fork reports no `next` / `last`. Block 0 is skipped as in
/// `ChainConfig.GatherForks`.
pub fn gather_fork_blocks(spec: &ChainSpec) -> Vec<u64> {
    let mut blocks = spec.fork_blocks();
    // Scheduled post-quantum rows are fork boundaries of this view too, so current / next /
    // last and the fork id move at each of them and activeForks is read at that height.
    blocks.extend(pq_fork_rows(spec).into_iter().filter_map(|(_, f)| match f {
        ForkBlock::At(n) if n != 0 => Some(n),
        _ => None,
    }));
    blocks.sort_unstable();
    blocks.dedup();
    blocks
}

/// `(current, next, last)` activation blocks at `head`, after `chainconfigview.configBlocks`.
pub fn config_blocks(forks: &[u64], head: u64) -> (Option<u64>, Option<u64>, Option<u64>) {
    if forks.is_empty() {
        return (Some(0), None, None);
    }
    let idx = match forks.binary_search(&head) {
        Ok(i) => i + 1,
        Err(i) => i,
    };
    let current = if idx > 0 {
        Some(forks[idx - 1])
    } else {
        Some(0)
    };
    if idx >= forks.len() {
        return (current, None, None);
    }
    let next = Some(forks[idx]);
    let last = forks.last().copied();
    (current, next, last)
}

fn assemble(spec: &ChainSpec, block: u64) -> Value {
    let passed: Vec<u64> = gather_fork_blocks(spec)
        .into_iter()
        .filter(|b| *b <= block)
        .collect();
    let fork = eip7910::fork_hash(spec.genesis_hash, &passed);
    json!({
        "activationBlock": block,
        "chainId": q(spec.chain_id),
        "forkId": hex(&fork),
        "activeForks": active_forks(spec, block),
        "precompiles": precompiles(spec, block),
        "systemContracts": system_contracts(spec, block),
    })
}

/// geth `ActiveForks`: names sorted in ascending ASCII order.
fn active_forks(spec: &ChainSpec, n: u64) -> Vec<&'static str> {
    let e = &spec.effective;
    let on = |fb: ForkBlock| fb.is_active(n);
    let or_e = |raw: ForkBlock, eff: ForkBlock| raw.is_active(n) || eff.is_active(n);
    let mut names = Vec::new();
    let mut add = |ok: bool, name: &'static str| {
        if ok {
            names.push(name);
        }
    };
    add(on(spec.amsterdam), "Amsterdam");
    add(on(spec.berlin), "Berlin");
    add(on(spec.byzantium), "Byzantium");
    add(on(spec.cancun), "Cancun");
    add(
        or_e(spec.constantinople, e.constantinople),
        "Constantinople",
    );
    add(on(spec.denylist), "Denylist");
    add(on(spec.dynamic_gas_limit), "DynamicGasLimit");
    add(spec.is_eip1559(n), "EIP1559");
    add(on(spec.eip158), "EIP158");
    add(on(spec.gas2500x), "Gas2500x");
    add(or_e(spec.gas50x, e.gas50x), "Gas50x");
    add(on(spec.homestead), "Homestead");
    add(spec.is_istanbul(n), "Istanbul");
    add(on(spec.london), "London");
    add(on(spec.merge), "Merge");
    add(on(spec.osaka), "Osaka");
    add(spec.is_petersburg(n), "Petersburg");
    add(on(spec.prague), "Prague");
    add(on(spec.shanghai), "Shanghai");
    add(on(spec.eip155), "SpuriousDragon");
    add(or_e(spec.tip2019, e.tip2019), "TIP2019");
    add(on(spec.tip_base_fee_burn), "TIPBaseFeeBurn");
    add(on(spec.tip_epoch_halving), "TIPEpochHalving");
    add(on(spec.tip_fixed_reward), "TIPFixedReward");
    add(on(spec.tip_foundation_wallet), "TIPFoundationWallet");
    add(on(spec.tip_increase_masternodes), "TIPIncreaseMasternodes");
    add(
        or_e(spec.tip_no_halving_mn_reward, e.tip_no_halving_mn_reward),
        "TIPNoHalvingMNReward",
    );
    add(on(spec.tip_proportional_reward), "TIPProportionalReward");
    add(or_e(spec.tip_randomize, e.tip_randomize), "TIPRandomize");
    add(or_e(spec.tip_signing, e.tip_signing), "TIPSigning");
    add(or_e(spec.tip_trc21_fee, e.tip_trc21_fee), "TIPTRC21Fee");
    add(on(spec.tip_upgrade_penalty), "TIPUpgradePenalty");
    add(or_e(spec.tip_xdcx, e.tip_xdcx), "TIPXDCX");
    add(
        or_e(spec.tip_xdcx_cancellation_fee, e.tip_xdcx_cancellation_fee),
        "TIPXDCXCancellationFee",
    );
    // Lending follows the XDCX window when the raw row is unset (live Apothem lists it).
    add(
        on(spec.tip_xdcx_lending) || e.tip_xdcx.is_active(n),
        "TIPXDCXLending",
    );
    add(spec.is_tip_xdcx_receiver(n), "TIPXDCXReceiver");
    add(on(spec.eip150), "TangerineWhistle");
    add(
        or_e(spec.tip_xdcx_miner_disable, e.tip_xdcx_miner_disable),
        "XDCxDisable",
    );
    add(
        !spec.ethereum_rules && spec.xdpos.v2.as_ref().is_some_and(|v| n >= v.switch_block),
        "XDPoSV2",
    );
    // Post-quantum rows, named by their genesis config key. Every lowercase pq name sorts
    // after the classical names above, and these are in ascending key order.
    for (key, row) in pq_fork_rows(spec) {
        add(on(row), key);
    }
    names
}

/// Every post-quantum fork row of spec, keyed by its genesis config key.
fn pq_fork_rows(spec: &ChainSpec) -> [(&'static str, ForkBlock); 28] {
    [
        ("pqBackupSwitchBlock", spec.pq_backup_switch_block),
        ("pqBlock", spec.pq_block),
        ("pqConsensusBlock", spec.pq_consensus_block),
        (
            "pqDevnetTreasuryFundBlock",
            spec.pq_devnet_treasury_fund_block,
        ),
        ("pqEcdsaFreezeBlock", spec.pq_ecdsa_freeze_block),
        (
            "pqExtendedMeasuredGasBlock",
            spec.pq_extended_measured_gas_block,
        ),
        ("pqFixedVerifyBlock", spec.pq_fixed_verify_block),
        ("pqFrameEcdsaFreezeBlock", spec.pq_frame_ecdsa_freeze_block),
        (
            "pqGapCommitSpecEpochBlock",
            spec.pq_gap_commit_spec_epoch_block,
        ),
        ("pqLeanSigConsensusBlock", spec.pq_leansig_consensus_block),
        ("pqLeanSigP2Block", spec.pq_leansig_p2_block),
        (
            "pqLeanSigP2ConsensusBlock",
            spec.pq_leansig_p2_consensus_block,
        ),
        ("pqLeanSigV06Block", spec.pq_leansig_v06_block),
        ("pqMeasuredGasBlock", spec.pq_measured_gas_block),
        (
            "pqPostFreezeOnboardingBlock",
            spec.pq_post_freeze_onboarding_block,
        ),
        ("pqRegistryUpgradeBlock", spec.pq_registry_upgrade_block),
        (
            "pqRegistryV2UpgradeBlock",
            spec.pq_registry_v2_upgrade_block,
        ),
        ("pqStrictBlock", spec.pq_strict_block),
        ("pqTxBlock", spec.pq_tx_block),
        ("pqV05Stage1Block", spec.pq_v05_stage1_block),
        ("pqV05Stage2Block", spec.pq_v05_stage2_block),
        ("pqV05Stage3Block", spec.pq_v05_stage3_block),
        ("pqV05Stage4Block", spec.pq_v05_stage4_block),
        ("pqV06NativeBlock", spec.pq_v06_native_block),
        ("pqV06SealProofBlock", spec.pq_v06_seal_proof_block),
        ("pqV06SidecarBlock", spec.pq_v06_sidecar_block),
        ("pqVerifyBlock", spec.pq_verify_block),
        ("pqVerifyExtendedBlock", spec.pq_verify_extended_block),
    ]
}

fn precompiles(spec: &ChainSpec, n: u64) -> Value {
    let mut m = Map::new();
    let mut add = |name: &str, a: Address| {
        m.insert(name.into(), addr(a));
    };
    add(
        "ECREC",
        address!("0000000000000000000000000000000000000001"),
    );
    add(
        "SHA256",
        address!("0000000000000000000000000000000000000002"),
    );
    add(
        "RIPEMD160",
        address!("0000000000000000000000000000000000000003"),
    );
    add("ID", address!("0000000000000000000000000000000000000004"));
    if !spec.byzantium.is_active(n) && !spec.effective.constantinople.is_active(n) {
        return Value::Object(m);
    }
    add(
        "MODEXP",
        address!("0000000000000000000000000000000000000005"),
    );
    add(
        "BN256_ADD",
        address!("0000000000000000000000000000000000000006"),
    );
    add(
        "BN256_MUL",
        address!("0000000000000000000000000000000000000007"),
    );
    add(
        "BN256_PAIRING",
        address!("0000000000000000000000000000000000000008"),
    );
    let xdcx_on = !spec.ethereum_rules
        && !spec.effective.tip_xdcx_miner_disable.is_active(n)
        && !spec.tip_xdcx_miner_disable.is_active(n);
    if xdcx_on && (spec.is_istanbul(n) || spec.byzantium.is_active(n)) {
        add(
            "RING_SIG_VERIFY",
            address!("000000000000000000000000000000000000001e"),
        );
        add(
            "BULLET_PROOF_VERIFY",
            address!("0000000000000000000000000000000000000028"),
        );
        add(
            "XDCX_LAST_PRICE",
            address!("0000000000000000000000000000000000000029"),
        );
        add(
            "XDCX_EPOCH_PRICE",
            address!("000000000000000000000000000000000000002a"),
        );
    }
    if spec.is_istanbul(n) {
        add(
            "BLAKE2F",
            address!("0000000000000000000000000000000000000009"),
        );
    }
    if spec.prague.is_active(n) || spec.osaka.is_active(n) {
        add(
            "KZG_POINT_EVALUATION",
            address!("000000000000000000000000000000000000000a"),
        );
        add(
            "BLS12_G1ADD",
            address!("000000000000000000000000000000000000000b"),
        );
        add(
            "BLS12_G1MSM",
            address!("000000000000000000000000000000000000000c"),
        );
        add(
            "BLS12_G2ADD",
            address!("000000000000000000000000000000000000000d"),
        );
        add(
            "BLS12_G2MSM",
            address!("000000000000000000000000000000000000000e"),
        );
        add(
            "BLS12_PAIRING_CHECK",
            address!("000000000000000000000000000000000000000f"),
        );
        add(
            "BLS12_MAP_FP_TO_G1",
            address!("0000000000000000000000000000000000000010"),
        );
        add(
            "BLS12_MAP_FP2_TO_G2",
            address!("0000000000000000000000000000000000000011"),
        );
    }
    if spec.osaka.is_active(n) {
        add(
            "P256VERIFY",
            address!("0000000000000000000000000000000000000100"),
        );
    }
    // Post-quantum verify precompiles, from the precompile row the executor runs at n
    // (empty in a build without pq-devnet). The generic PQ_VERIFY at 0x0101 also lists each
    // scheme id it accepts at n as PQ_VERIFY_SCHEME_<id>, mapped to 0x0101.
    if let Ok(rules) = xone_evm::spec::rules(spec, n) {
        let row = xone_evm::precompiles::row(spec, &rules, n);
        for p in row.pq_verify_precompiles() {
            add(p.name, p.address);
            if p.name == PQ_VERIFY {
                for id in pq_verify_scheme_ids(&row) {
                    add(&format!("PQ_VERIFY_SCHEME_{id:#06x}"), p.address);
                }
            }
        }
    }
    Value::Object(m)
}

const PQ_VERIFY: &str = "PQ_VERIFY";

/// Scheme ids the generic PQ_VERIFY at 0x0101 accepts on row: the core ids 0x0002, 0x0003,
/// 0x0004, 0x0006 and 0x0008; 0x0009..=0x0016 from pqVerifyExtendedBlock; leanSig 0x0017 from
/// pqLeanSigV06Block (only with the extended row); leanSig 0x0018 from pqLeanSigP2Block.
fn pq_verify_scheme_ids(row: &xone_evm::precompiles::PrecompileRow) -> Vec<u16> {
    let mut ids = vec![0x0002, 0x0003, 0x0004, 0x0006, 0x0008];
    if row.pq_verify_extended {
        ids.extend(0x0009..=0x0016);
    }
    if row.pq_verify_extended && row.pq_leansig_v06 {
        ids.push(0x0017);
    }
    if row.pq_verify_extended && row.pq_leansig_p2 {
        ids.push(0x0018);
    }
    ids
}

fn system_contracts(spec: &ChainSpec, n: u64) -> Value {
    let e = &spec.effective;
    let mut m = Map::new();
    let mut add = |name: &str, a: Address| {
        if !a.is_zero() {
            m.insert(name.into(), addr(a));
        }
    };
    if !spec.ethereum_rules {
        add("MASTERNODE_VOTING_SMC", MASTERNODE_VOTING);
        if !e.tip_signing.is_active(n) && !spec.tip_signing.is_active(n) {
            add("BLOCK_SIGNERS", BLOCK_SIGNERS);
        }
        if e.tip_randomize.is_active(n) || spec.tip_randomize.is_active(n) {
            add("RANDOMIZE_SMC", RANDOMIZE);
        }
        let (trc21, listing, relayer, lending) = xone_chainspec::smc_addresses(spec.chain_id);
        if e.tip_xdcx.is_active(n) || spec.tip_xdcx.is_active(n) {
            add("XDCX_LISTING_SMC", listing);
            add("RELAYER_REGISTRATION_SMC", relayer);
        }
        if spec.tip_xdcx_lending.is_active(n) || e.tip_xdcx.is_active(n) {
            add("LENDING_REGISTRATION_SMC", lending);
        }
        if spec.is_tip_xdcx_receiver(n) {
            add("XDCX_ADDRESS", XDCX);
            add("TRADING_STATE_ADDRESS", TRADING_STATE);
            add("XDCX_LENDING_ADDRESS", XDCX_LENDING);
            add(
                "XDCX_LENDING_FINALIZED_TRADE_ADDRESS",
                XDCX_LENDING_FINALIZED,
            );
        }
        if e.tip_trc21_fee.is_active(n) || spec.tip_trc21_fee.is_active(n) {
            add("TRC21_ISSUER_SMC", spec.trc21_issuer.unwrap_or(trc21));
        }
    }
    if spec.prague.is_active(n) {
        add("HISTORY_STORAGE_ADDRESS", HISTORY_STORAGE);
    }
    Value::Object(m)
}

#[cfg(test)]
mod tests {
    use super::*;
    use xone_chainspec::{apothem, mainnet, ForkBlock};

    #[test]
    fn config_blocks_match_the_go_vectors() {
        assert_eq!(config_blocks(&[1000], 2000), (Some(1000), None, None));
        assert_eq!(config_blocks(&[1000, 2000], 3000), (Some(2000), None, None));
        assert_eq!(
            config_blocks(&[1000, 2000, 3000], 1500),
            (Some(1000), Some(2000), Some(3000))
        );
        assert_eq!(config_blocks(&[], 25), (Some(0), None, None));
        assert_eq!(config_blocks(&[1000], 1000), (Some(1000), None, None));
        assert_eq!(
            config_blocks(&[1000, 2000], 500),
            (Some(0), Some(1000), Some(2000))
        );
    }

    #[test]
    fn apothem_at_the_last_scheduled_fork_matches_the_live_node() {
        // Through TIPProportionalReward (84_733_000) the fork id stays 0x74a32537. The next
        // scheduled fork is TIPBaseFeeBurn at 87_065_000.
        let spec = apothem();
        let head = 84_733_000u64;
        let v = get_config(&spec, head);
        let current = v["current"].as_object().expect("current");
        assert_eq!(current["activationBlock"], json!(head));
        assert_eq!(current["chainId"], json!("0x33"));
        assert_eq!(current["forkId"], json!("0x74a32537"));
        assert_eq!(v["next"]["activationBlock"], json!(87_065_000u64));
        assert_eq!(v["last"]["activationBlock"], json!(87_065_000u64));
        assert_eq!(v["next"]["forkId"], json!("0x0d55210b"));
        let pre = current["precompiles"].as_object().unwrap();
        for k in [
            "ECREC",
            "SHA256",
            "RIPEMD160",
            "ID",
            "MODEXP",
            "BN256_ADD",
            "BN256_MUL",
            "BN256_PAIRING",
            "BLAKE2F",
            "KZG_POINT_EVALUATION",
            "BLS12_G1ADD",
            "BLS12_G1MSM",
            "BLS12_G2ADD",
            "BLS12_G2MSM",
            "BLS12_PAIRING_CHECK",
            "BLS12_MAP_FP_TO_G1",
            "BLS12_MAP_FP2_TO_G2",
        ] {
            assert!(pre.contains_key(k), "missing precompile {k}: {pre:?}");
        }
        assert!(!pre.contains_key("RING_SIG_VERIFY"));
        assert!(!pre.contains_key("P256VERIFY"));
        let sys = current["systemContracts"].as_object().unwrap();
        assert_eq!(
            sys["MASTERNODE_VOTING_SMC"],
            json!("0x0000000000000000000000000000000000000088")
        );
        assert_eq!(
            sys["RANDOMIZE_SMC"],
            json!("0x0000000000000000000000000000000000000090")
        );
        assert_eq!(
            sys["TRC21_ISSUER_SMC"],
            json!("0x0e2c88753131ce01c7551b726b28bfd04e44003f")
        );
        assert_eq!(
            sys["XDCX_LISTING_SMC"],
            json!("0x14b2bf043b9c31827a472ce4f94294fe9a6277e0")
        );
        assert_eq!(
            sys["RELAYER_REGISTRATION_SMC"],
            json!("0xa1996f69f47ba14cb7f661010a7c31974277958c")
        );
        assert_eq!(
            sys["LENDING_REGISTRATION_SMC"],
            json!("0x28d7fc2cf5c18203aacd7459efc6af0643c97be8")
        );
        assert_eq!(
            sys["HISTORY_STORAGE_ADDRESS"],
            json!("0x0000f90827f1c53a10cb7a02335b175320002935")
        );
        assert!(!sys.contains_key("BLOCK_SIGNERS"));
        let forks: Vec<_> = current["activeForks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap())
            .collect();
        assert!(forks.windows(2).all(|w| w[0] <= w[1]), "{forks:?}");
        for name in [
            "Berlin",
            "Byzantium",
            "Cancun",
            "EIP1559",
            "Homestead",
            "Istanbul",
            "Prague",
            "TIPProportionalReward",
            "TIPXDCX",
            "XDCxDisable",
            "XDPoSV2",
        ] {
            assert!(forks.contains(&name), "missing fork {name}: {forks:?}");
        }
        assert!(!forks.contains(&"TIPBaseFeeBurn"), "{forks:?}");
    }

    #[test]
    fn apothem_base_fee_burn_crosses_at_87065000() {
        let spec = apothem();
        for head in [87_064_999u64, 87_065_000, 87_065_001] {
            let v = get_config(&spec, head);
            let current = v["current"].as_object().expect("current");
            let forks: Vec<_> = current["activeForks"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_str().unwrap())
                .collect();
            if head < 87_065_000 {
                assert_eq!(current["activationBlock"], json!(84_733_000u64), "{head}");
                assert_eq!(current["forkId"], json!("0x74a32537"), "{head}");
                assert!(!forks.contains(&"TIPBaseFeeBurn"), "{head}: {forks:?}");
                assert_eq!(v["next"]["activationBlock"], json!(87_065_000u64));
            } else {
                assert_eq!(current["activationBlock"], json!(87_065_000u64), "{head}");
                assert_eq!(current["forkId"], json!("0x0d55210b"), "{head}");
                assert!(forks.contains(&"TIPBaseFeeBurn"), "{head}: {forks:?}");
                assert!(v["next"].is_null(), "{head}: {v}");
                assert!(v["last"].is_null(), "{head}: {v}");
            }
        }
    }

    #[test]
    fn a_head_before_the_first_fork_reports_genesis_and_the_scheduled_tail() {
        let spec = apothem();
        // homestead is block 1, so head 0 is before every gathered fork except none at 0
        let forks = gather_fork_blocks(&spec);
        assert_eq!(forks.first().copied(), Some(1));
        let (current, next, last) = config_blocks(&forks, 0);
        assert_eq!(current, Some(0));
        assert_eq!(next, Some(1));
        assert_eq!(last, forks.last().copied());
    }

    #[test]
    fn mainnet_system_contracts_use_the_built_in_mainnet_addresses() {
        let spec = mainnet();
        // After TIPXDCX and TIPSigning on mainnet (both well below the V2 switch).
        let v = get_config(&spec, 80_000_000);
        let sys = v["current"]["systemContracts"].as_object().unwrap();
        assert_eq!(
            sys["TRC21_ISSUER_SMC"],
            json!("0x8c0faeb5c6bed2129b8674f262fd45c4e9468bee")
        );
        assert_eq!(
            sys["XDCX_LISTING_SMC"],
            json!("0xde34dd0f536170993e8cff639ddffcf1a85d3e53")
        );
    }

    #[test]
    fn the_foundation_wallet_and_burn_rows_enter_the_xdc_fork_id() {
        let mut s = apothem();
        let head = 90_000_000;
        let id = |s: &ChainSpec, n: u64| get_config(s, n)["current"]["forkId"].clone();
        let plain = gather_fork_blocks(&s);
        assert!(plain.contains(&87_065_000));
        let before = id(&s, head);
        s.tip_foundation_wallet = ForkBlock::At(84_733_000);
        s.tip_base_fee_burn = ForkBlock::At(84_733_000);
        assert_eq!(
            gather_fork_blocks(&s),
            plain
                .iter()
                .copied()
                .filter(|n| *n != 87_065_000)
                .collect::<Vec<_>>()
        );
        assert_ne!(id(&s, head), before);
        s.tip_base_fee_burn = ForkBlock::At(head);
        let mut want = plain.clone();
        want.retain(|n| *n != 87_065_000);
        want.push(head);
        want.sort_unstable();
        assert_eq!(gather_fork_blocks(&s), want);
        assert_eq!(id(&s, head - 1), id(&s, 87_065_000));
        assert_ne!(id(&s, head), before);
        let at = |n: u64| active_forks(&s, n);
        assert!(at(head).contains(&"TIPBaseFeeBurn"));
        assert!(!at(head - 1).contains(&"TIPBaseFeeBurn"));
        assert!(at(head).contains(&"TIPFoundationWallet"));
        assert!(!at(84_732_999).contains(&"TIPFoundationWallet"));
        assert!(at(head).windows(2).all(|w| w[0] <= w[1]));
    }
    fn fork_names(v: &Value, which: &str) -> Vec<String> {
        match v[which]["activeForks"].as_array() {
            Some(a) => a.iter().map(|x| x.as_str().unwrap().to_owned()).collect(),
            None => Vec::new(),
        }
    }

    #[test]
    fn classical_chains_list_no_post_quantum_fork_or_precompile() {
        for spec in [mainnet(), apothem()] {
            let v = get_config(&spec, 90_000_000);
            for which in ["current", "next", "last"] {
                let forks = fork_names(&v, which);
                assert!(
                    forks.iter().all(|f| !f.starts_with("pq")),
                    "{which}: {forks:?}"
                );
                if let Some(pre) = v[which]["precompiles"].as_object() {
                    assert!(
                        pre.keys().all(|k| !k.starts_with("PQ_VERIFY")
                            && !k.starts_with("VERIFY_")
                            && k != "MLDSA44VERIFY"),
                        "{which}: {pre:?}"
                    );
                }
            }
        }
    }

    /// Chain 5051 (built-in QNet) and a chain 5150 spec (QNet rows plus the 5150 v0.6 rows:
    /// pqV06SidecarBlock 3,960 and pqLeanSigV06Block 31,050, and a pqLeanSigConsensusBlock).
    #[cfg(feature = "pq-devnet")]
    #[test]
    fn pq_chains_list_active_post_quantum_forks_and_verify_schemes() {
        use xone_chainspec::qnet;
        let qnet_spec = qnet();
        assert_eq!(qnet_spec.chain_id, 5051);
        let mut c5150 = qnet();
        c5150.chain_id = 5150;
        c5150.pq_v06_sidecar_block = ForkBlock::At(3_960);
        c5150.pq_leansig_v06_block = ForkBlock::At(31_050);
        c5150.pq_leansig_consensus_block = ForkBlock::At(36_000);

        let schemes = |v: &Value| -> Vec<String> {
            v["current"]["precompiles"]
                .as_object()
                .unwrap()
                .keys()
                .filter(|k| k.starts_with("PQ_VERIFY_SCHEME_"))
                .cloned()
                .collect()
        };
        let pre = |v: &Value| v["current"]["precompiles"].as_object().unwrap().clone();

        for (spec, head) in [(&qnet_spec, 107_100u64), (&c5150, 36_000u64)] {
            let v = get_config(spec, head);
            assert_eq!(
                v["current"]["chainId"],
                json!(format!("{:#x}", spec.chain_id))
            );
            let forks = fork_names(&v, "current");
            assert!(forks.windows(2).all(|w| w[0] <= w[1]), "{forks:?}");
            for name in [
                "pqBlock",
                "pqConsensusBlock",
                "pqVerifyBlock",
                "pqVerifyExtendedBlock",
            ] {
                assert!(
                    forks.iter().any(|f| f == name),
                    "{} missing {name}: {forks:?}",
                    spec.chain_id
                );
            }
            let p = pre(&v);
            assert_eq!(
                p["PQ_VERIFY"],
                json!("0x0000000000000000000000000000000000000101")
            );
            for id in ["0x0013", "0x0014", "0x0015", "0x0016", "0x0017"] {
                let key = format!("PQ_VERIFY_SCHEME_{id}");
                if id == "0x0017" && spec.chain_id == 5051 {
                    continue;
                }
                assert_eq!(
                    p.get(&key),
                    Some(&json!("0x0000000000000000000000000000000000000101")),
                    "{} missing {key}: {p:?}",
                    spec.chain_id
                );
            }
        }

        // 5150 names its v0.6 rows once they are active, and not before.
        let at = get_config(&c5150, 36_000);
        let forks = fork_names(&at, "current");
        for name in [
            "pqV06SidecarBlock",
            "pqLeanSigV06Block",
            "pqLeanSigConsensusBlock",
        ] {
            assert!(forks.iter().any(|f| f == name), "missing {name}: {forks:?}");
        }
        let before = fork_names(&get_config(&c5150, 3_959), "current");
        assert!(
            !before.iter().any(|f| f == "pqV06SidecarBlock"),
            "{before:?}"
        );
        let before_lean = get_config(&c5150, 31_049);
        assert!(!fork_names(&before_lean, "current")
            .iter()
            .any(|f| f == "pqLeanSigV06Block"));
        assert!(!pre(&before_lean).contains_key("PQ_VERIFY_SCHEME_0x0017"));

        // Before pqBlock / pqVerifyBlock (5,400 on QNet) no PQ verify precompile is listed.
        let early = get_config(&qnet_spec, 5_399);
        let forks = fork_names(&early, "current");
        assert!(!forks.iter().any(|f| f == "pqBlock"), "{forks:?}");
        let p = pre(&early);
        assert!(!p.contains_key("PQ_VERIFY"), "{p:?}");
        assert!(schemes(&early).is_empty(), "{p:?}");
    }
}
