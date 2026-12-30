#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! `xone network init`: the generated files load, list every masternode, and the
//! genesis bytes depend only on the inputs.

use alloy_primitives::Address;
use xone_node::{
    dev::{chain_with, Upgrades},
    netgen::{init, node_dir, Plan},
    Config,
};

#[test]
fn same_masternodes_give_the_same_genesis_bytes() {
    let v = [
        Address::repeat_byte(1),
        Address::repeat_byte(2),
        Address::repeat_byte(3),
    ];
    let a = chain_with(&v, 2, 4242, Upgrades::Devnet).unwrap();
    assert_eq!(chain_with(&v, 2, 4242, Upgrades::Devnet).unwrap(), a);
    assert_ne!(
        chain_with(&v[..2], 2, 4242, Upgrades::Devnet).unwrap().0,
        a.0
    );
    let g: serde_json::Value = serde_json::from_str(&a.0).unwrap();
    let extra = g["extraData"].as_str().unwrap();
    assert_eq!(extra.len(), 2 + 2 * (32 + 3 * 20 + 65));
    for x in v {
        assert!(extra.contains(&alloy_primitives::hex::encode(x)));
    }
    assert_eq!(g["config"]["chainId"], 4242);
    assert!(chain_with(&[], 2, 4242, Upgrades::Devnet).is_err());
}

#[test]
fn init_writes_a_loadable_network() {
    let out = std::env::temp_dir().join(format!("xone-netgen-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out);
    let plan = Plan {
        masternodes: 3,
        period: 2,
        chain_id: 4242,
        base_port: 31000,
        switch_block: None,
        upgrades: xone_node::dev::Upgrades::Devnet,
        pq: false,
        pq_mldsa87: false,
        keys: None,
        faucet: None,
        supply: xone_node::dev::Supply::treasury(alloy_primitives::Address::repeat_byte(0x7e)),
        pq_backup: None,
        pq_v05: false,
    };
    let made = init(&out, &plan).unwrap();
    assert_eq!(made.masternodes.len(), 3);
    assert_eq!(made.enodes.len(), 3);
    assert!(made.genesis_hash.starts_with("0x"));
    let genesis = std::fs::read_to_string(out.join("genesis.json")).unwrap();
    let table = std::fs::read_to_string(out.join("forks.json")).unwrap();
    let spec = xone_chainspec::load_custom(&table).unwrap();
    let g = xone_chainspec::Genesis::from_json(&genesis).unwrap();
    assert_eq!(g.hash(&spec).unwrap().to_string(), made.genesis_hash);
    for k in 1..=3 {
        let d = node_dir(&out, k);
        let c =
            Config::from_toml(&std::fs::read_to_string(d.join("config.toml")).unwrap()).unwrap();
        assert_eq!(c.p2p.port, 31000 + u16::try_from(k - 1).unwrap());
        // a private network restarts after all its signers stopped (ADR-010 section 16)
        assert!(c.mining.cold_start);
        assert_eq!(
            c.override_genesis.as_deref(),
            Some(out.canonicalize().unwrap().join("genesis.json").as_path())
        );
        let peers: Vec<String> = serde_json::from_str(
            &std::fs::read_to_string(c.datadir.join("static-nodes.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(peers.len(), 2);
        assert!(!peers.contains(&made.enodes[k - 1]));
        // the node key is the one its enode names
        let nk = xone_node::services::net::load_or_create_key(&c.datadir).unwrap();
        let id = alloy_primitives::hex::encode(xone_net::rlpx::peer_id(&nk));
        assert!(made.enodes[k - 1].contains(&id));
        // the validator key belongs to masternode k
        let vk = std::fs::read_to_string(d.join("validator.key")).unwrap();
        let vk = secp256k1::SecretKey::from_secret_bytes(
            alloy_primitives::hex::decode(vk.trim())
                .unwrap()
                .try_into()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(xone_node::netgen::address_of(&vk), made.masternodes[k - 1]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(d.join("validator.key"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(m & 0o777, 0o600);
        }
    }
    // never over an existing network
    assert!(init(&out, &plan).is_err());
    let _ = std::fs::remove_dir_all(&out);
}

/// `--v2`: the chain starts in V2 and its genesis block is the first epoch switch. Without that switch a node
/// had no epoch to build the first V2 block on ("epoch switch of the parent of block 0 is not available").
#[test]
fn v2_network_starts_with_the_genesis_as_epoch_switch() {
    let out = std::env::temp_dir().join(format!("xone-netgen-v2-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out);
    let plan = Plan {
        masternodes: 4,
        period: 2,
        chain_id: 4242,
        base_port: 31100,
        switch_block: Some(0),
        upgrades: xone_node::dev::Upgrades::Devnet,
        pq: false,
        pq_mldsa87: false,
        keys: None,
        faucet: None,
        supply: xone_node::dev::Supply::treasury(alloy_primitives::Address::repeat_byte(0x7e)),
        pq_backup: None,
        pq_v05: false,
    };
    let made = init(&out, &plan).unwrap();
    let genesis = std::fs::read_to_string(out.join("genesis.json")).unwrap();
    let table = std::fs::read_to_string(out.join("forks.json")).unwrap();
    let spec = xone_chainspec::load_custom(&table).unwrap();
    assert_eq!(spec.xdpos.v2.as_ref().unwrap().switch_block, 0);
    let g = xone_chainspec::Genesis::from_json(&genesis).unwrap();
    assert_eq!(g.hash(&spec).unwrap().to_string(), made.genesis_hash);
    let core = xone_node::services::core::Core::open(spec, &g, &out.join("core"), 0).unwrap();
    let h = core.hist.read();
    let w = h
        .switch_of(0)
        .expect("the genesis block is an epoch switch");
    assert_eq!(w.number, 0);
    assert_eq!(h.switch_masternodes(w).len(), 4);
    drop(h);
    let _ = std::fs::remove_dir_all(&out);
}

/// `--upgrades mainnet`: every mainnet upgrade at a real block is scheduled, in mainnet order, and
/// nothing mainnet lacks; the default profile is the pinned devnet schedule.
#[test]
fn mainnet_upgrades_follow_mainnet_order() {
    let v = [Address::repeat_byte(1)];
    let row = |u| {
        let (_, t) = chain_with(&v, 2, 4242, u).unwrap();
        let t: serde_json::Value = serde_json::from_str(&t).unwrap();
        xone_chainspec::load_custom(&t.to_string()).unwrap();
        t["networks"]["dev"].clone()
    };
    let b =
        |n: &serde_json::Value, k: &str| n["blocks"][k].as_str().map(|s| s.parse::<u64>().unwrap());
    let n = row(Upgrades::Mainnet);
    // mainnet order: tip2019 < tipSigning < tipRandomize < tipIncreaseMasternodes < XDCx group
    // < London group (with Shanghai) < gas50x < XDCx receiver off < EIP-1559 < Cancun
    let order = [
        "tip2019Block",
        "tipSigningBlock",
        "tipRandomizeBlock",
        "tipIncreaseMasternodesBlock",
        "tipXDCXBlock",
        "shanghaiBlock",
        "gas50xBlock",
        "tipXDCXReceiverDisableBlock",
        "eip1559Block",
        "cancunBlock",
    ];
    let at: Vec<u64> = order.iter().map(|k| b(&n, k).unwrap()).collect();
    assert_eq!(at, (1..=10).map(|k| k * 100).collect::<Vec<_>>());
    assert_eq!(b(&n, "londonBlock"), b(&n, "shanghaiBlock"));
    assert_eq!(b(&n, "denylistBlock"), b(&n, "tipXDCXBlock"));
    assert_eq!(b(&n, "pragueBlock"), None);
    assert_eq!(b(&n, "tipUpgradePenaltyBlock"), None);
    assert_eq!(b(&n, "amsterdamBlock"), None);
    assert_eq!(n["effective"]["tipRandomize"], "300");
    assert_eq!(n["effective"]["tipXDCXReceiverDisable"], "800");
    assert_eq!(n["effective"]["istanbul"], "500");
    assert_eq!(n["xdpos"]["reward"], 5000);
    assert_eq!(n["xdpos"]["v2"]["allConfigs"]["0"]["timeoutPeriod"], 60);
    let all = row(Upgrades::All);
    assert_eq!(b(&all, "pragueBlock"), Some(1100));
    assert_eq!(b(&all, "osakaBlock"), Some(1200));
    let d = row(Upgrades::Devnet);
    assert_eq!(b(&d, "pragueBlock"), Some(50_000));
    assert_eq!(b(&d, "shanghaiBlock"), None);
}

/// With no `--upgrades`, `network init` runs the `all` schedule; `devnet` stays selectable and unchanged.
#[test]
fn default_upgrades_is_all_and_devnet_is_explicit() {
    assert_eq!(Upgrades::default(), Upgrades::All);
    assert_eq!("devnet".parse::<Upgrades>(), Ok(Upgrades::Devnet));
    let out = std::env::temp_dir().join(format!("xone-netgen-default-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out);
    let plan = |upgrades| Plan {
        masternodes: 1,
        period: 2,
        chain_id: 4242,
        base_port: 31200,
        switch_block: Some(0),
        upgrades,
        pq: false,
        pq_mldsa87: false,
        keys: None,
        faucet: None,
        supply: xone_node::dev::Supply::treasury(alloy_primitives::Address::repeat_byte(0x7e)),
        pq_backup: None,
        pq_v05: false,
    };
    let rows = |p: &Plan| {
        init(&out, p).unwrap();
        let f: serde_json::Value =
            serde_json::from_slice(&std::fs::read(out.join("forks.json")).unwrap()).unwrap();
        let _ = std::fs::remove_dir_all(&out);
        f["networks"]["dev"]["blocks"].to_string()
    };
    let all = rows(&plan(Upgrades::default()));
    assert_eq!(all, rows(&plan(Upgrades::All)));
    assert_ne!(all, rows(&plan(Upgrades::Devnet)));
    assert!(all.contains("1100") && all.contains("1200"));
}

fn pq_plan(masternodes: usize) -> Plan {
    Plan {
        masternodes,
        period: 2,
        chain_id: 5052,
        base_port: 31400,
        switch_block: None,
        upgrades: Upgrades::PrivateLatest,
        pq: true,
        pq_mldsa87: false,
        keys: None,
        faucet: None,
        supply: xone_node::dev::Supply::treasury(alloy_primitives::Address::repeat_byte(0x7e)),
        pq_backup: None,
        pq_v05: false,
    }
}

/// `--pq` needs a `pq-devnet` build.
#[cfg(not(feature = "pq-devnet"))]
#[test]
fn pq_is_refused_without_the_pq_devnet_feature() {
    let out = std::env::temp_dir().join(format!("xone-netgen-nopq-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out);
    let e = init(&out, &pq_plan(2)).err().unwrap();
    assert!(e.contains("pq-devnet"), "{e}");
    let _ = std::fs::remove_dir_all(&out);
}

/// `--upgrades private-latest --pq` puts `pqBlock` 5400 and `pqConsensusBlock` 6300 in the genesis
/// `config`, writes a keystore per masternode and role that opens with the generated password, prefills the
/// registry with the same public keys from the hybrid epoch on, and names the seal key in each node config.
#[cfg(feature = "pq-devnet")]
#[test]
fn private_latest_pq_writes_the_keys_the_registry_and_the_rows() {
    use alloy_primitives::{B256, U256};
    use xone_chainspec::ForkBlock;
    use xone_consensus::v2::hybrid::PqKey;
    use xone_primitives::pq_registry::{self as reg, KeyState, Role};
    let out = std::env::temp_dir().join(format!("xone-netgen-pq-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out);
    let mut wrong = pq_plan(2);
    wrong.upgrades = Upgrades::All;
    assert!(init(&out, &wrong).is_err(), "--pq needs private-latest");
    let made = init(&out, &pq_plan(2)).unwrap();
    let json = std::fs::read_to_string(out.join("genesis.json")).unwrap();
    // as a node reads them: the fork table (`--chainspec`), the PQ rows from the genesis file
    let table = std::fs::read_to_string(out.join("forks.json")).unwrap();
    let mut spec = xone_chainspec::load_custom(&table).unwrap();
    spec.read_pq_rows_from_genesis(&json, &xone_chainspec::Genesis::from_json(&json).unwrap())
        .unwrap();
    spec.check_pq_rows().unwrap();
    assert_eq!(spec.pq_block, ForkBlock::At(5400));
    assert_eq!(spec.pq_consensus_block, ForkBlock::At(6300));
    let g: serde_json::Value = serde_json::from_str(&json).unwrap();
    let storage =
        &g["alloc"][alloy_primitives::hex::encode(reg::PQ_ROLE_REGISTRY_ADDRESS)]["storage"];
    let sload = |s: B256| {
        storage[s.to_string()]
            .as_str()
            .map_or(U256::ZERO, |v| v.parse().unwrap())
    };
    assert_eq!(sload(B256::ZERO), U256::from(900), "epoch slot");
    let pw = xone_signer::Password::new(std::fs::read(out.join("pq/password")).unwrap());
    let hybrid = reg::epoch_index(6300, 900);
    for a in &made.masternodes {
        let stem = alloy_primitives::hex::encode(a.as_slice());
        for (name, role) in [
            ("seal", Role::Seal),
            ("vote", Role::Vote),
            ("timeout", Role::Timeout),
        ] {
            let key = PqKey::open(&out.join(format!("pq/{stem}-{name}.json")), &pw).unwrap();
            match reg::read(*a, role, hybrid, sload) {
                KeyState::Active(k) => assert_eq!(k.public_key, key.public_key(), "{a} {name}"),
                other => panic!("{a} {name}: {other:?}"),
            }
            assert_eq!(
                reg::read(*a, role, hybrid - 1, sload),
                KeyState::Unregistered
            );
        }
    }
    let cfg = std::fs::read_to_string(node_dir(&out, 1).join("config.toml")).unwrap();
    assert!(
        cfg.contains("-seal.json") && cfg.contains("pq/password"),
        "{cfg}"
    );
    std::fs::remove_dir_all(&out).unwrap();
}

/// `--pq --pq-pair mldsa87`: ML-DSA-87 role keys (id 3, 2,592-byte public keys) in the
/// keystores and the registry, the `ecdsa+mldsa87` policy row in a genesis that stands alone (the
/// fork blocks in its `config`, no `chainspec` in the node configs), the same genesis hash as the
/// table, and a key set that `PqKeys` accepts for that chain and refuses for an ML-DSA-65 one.
#[cfg(feature = "pq-devnet")]
#[test]
fn pq_pair_mldsa87_writes_id_3_keys_and_the_policy_row() {
    use alloy_primitives::{B256, U256};
    use xone_chainspec::ForkBlock;
    use xone_consensus::v2::hybrid::{PqKey, PqKeys, ML_DSA_87};
    use xone_primitives::pq_registry::{self as reg, KeyState, Role};
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().to_path_buf();
    let mut plan = pq_plan(2);
    plan.chain_id = 5057;
    plan.pq_mldsa87 = true;
    let made = init(&out, &plan).unwrap();
    let json = std::fs::read_to_string(out.join("genesis.json")).unwrap();
    let spec = xone_chainspec::ChainSpec::from_genesis_json(&json).unwrap();
    assert_eq!(spec.pq_consensus_id(), ML_DSA_87);
    assert_eq!(
        spec.pq_policy().unwrap().consensus.pair,
        xone_chainspec::PolicyPair::EcdsaMlDsa87
    );
    assert_eq!(spec.pq_block, ForkBlock::At(5400));
    assert_eq!(spec.pq_consensus_block, ForkBlock::At(6300));
    assert_eq!(
        spec.genesis_hash,
        made.genesis_hash.parse::<B256>().unwrap()
    );
    let g: serde_json::Value = serde_json::from_str(&json).unwrap();
    let storage =
        &g["alloc"][alloy_primitives::hex::encode(reg::PQ_ROLE_REGISTRY_ADDRESS)]["storage"];
    let sload = |s: B256| {
        storage[s.to_string()]
            .as_str()
            .map_or(U256::ZERO, |v| v.parse().unwrap())
    };
    let pw = xone_signer::Password::new(std::fs::read(out.join("pq/password")).unwrap());
    let hybrid = reg::epoch_index(6300, 900);
    let a = made.masternodes[0];
    let stem = alloy_primitives::hex::encode(a.as_slice());
    let open = |name: &str| PqKey::open(&out.join(format!("pq/{stem}-{name}.json")), &pw).unwrap();
    for (name, role) in [
        ("seal", Role::Seal),
        ("vote", Role::Vote),
        ("timeout", Role::Timeout),
    ] {
        let key = open(name);
        assert_eq!(key.id(), ML_DSA_87);
        assert_eq!(key.public_key().len(), 2_592);
        match reg::read(a, role, hybrid, sload) {
            KeyState::Active(k) => {
                assert_eq!(k.alg_id, ML_DSA_87);
                assert_eq!(k.public_key, key.public_key(), "{name}");
            }
            other => panic!("{name}: {other:?}"),
        }
    }
    assert!(PqKeys::new(&spec, open("vote"), open("timeout"), open("seal")).is_some());
    let mut row: serde_json::Value =
        serde_json::from_str(xone_node::netgen::MLDSA87_POLICY_ROW).unwrap();
    row["consensus"]["pair"] = "ecdsa+mldsa65".into();
    row["minCategory"] = 3.into();
    let mut g65 = g.clone();
    g65["config"][xone_chainspec::PQ_POLICY_KEY] = row;
    let ml65 = xone_chainspec::ChainSpec::from_genesis_json(&g65.to_string()).unwrap();
    assert_eq!(ml65.pq_consensus_id(), 0x0002);
    assert!(PqKeys::new(&ml65, open("vote"), open("timeout"), open("seal")).is_none());
    let cfg = std::fs::read_to_string(node_dir(&out, 1).join("config.toml")).unwrap();
    assert!(
        cfg.contains("-seal.json") && !cfg.contains("forks.json"),
        "{cfg}"
    );
}

/// `--keys DIR` (the 5051 devnet layout): four masternodes on chain id 5051 take the
/// validator keys of `v<i>/validator.key` and, with `--pq`, the ML-DSA-65 sets of
/// `pq/<address>-<role>.json` under `password`, opened as the node opens them, whose public keys
/// fill the genesis registry; the same files on an ML-DSA-87 plan are refused by PQ id, and a fifth
/// set beside four masternodes is refused.
#[test]
fn keys_dir_gives_the_validators_and_pq_sets() {
    use alloy_primitives::hex;
    let root = std::env::temp_dir().join(format!("xone-netgen-keys-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let keys = root.join("keys");
    let secret = |i: u8| [0x40 + i; 32];
    let mut want = vec![];
    for i in 0..4u8 {
        let d = keys.join(format!("v{i}"));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(
            d.join("validator.key"),
            format!("{}\n", hex::encode(secret(i))),
        )
        .unwrap();
        want.push(xone_node::netgen::address_of(
            &secp256k1::SecretKey::from_secret_bytes(secret(i)).unwrap(),
        ));
    }
    let pq = cfg!(feature = "pq-devnet");
    #[cfg(feature = "pq-devnet")]
    let pks = {
        use std::os::unix::fs::PermissionsExt;
        use xone_consensus::v2::hybrid::{PqKey, ML_DSA_65};
        std::fs::create_dir_all(keys.join("pq")).unwrap();
        std::fs::write(keys.join("password"), "lab-password\n").unwrap();
        // a password file must be owner-only, as the node reads it
        std::fs::set_permissions(
            keys.join("password"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        let pass = xone_signer::local_keystore::read_password_file(&keys.join("password")).unwrap();
        let mut pks = vec![];
        for (i, a) in want.iter().enumerate() {
            for (r, role) in ["seal", "vote", "timeout"].iter().enumerate() {
                let seed = [u8::try_from(3 * i + r).unwrap(); 32];
                let pk = PqKey::from_seed(&seed).public_key();
                let body = xone_signer::pq_keystore::encrypt(
                    ML_DSA_65,
                    &seed,
                    &pk,
                    &pass,
                    xone_signer::keystore_dir::Kdf::Light,
                )
                .unwrap();
                let f = keys
                    .join("pq")
                    .join(format!("{}-{role}.json", hex::encode(a)));
                std::fs::write(&f, body).unwrap();
                std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
                pks.push((*a, r, pk));
            }
        }
        pks
    };
    let plan = |out_keys| Plan {
        masternodes: 4,
        period: 2,
        chain_id: 5051,
        base_port: 31400,
        switch_block: None,
        upgrades: Upgrades::PrivateLatest,
        pq,
        pq_mldsa87: false,
        keys: Some(out_keys),
        faucet: Some(
            xone_node::netgen::parse_faucet("xdcfafafafafafafafafafafafafafafafafafafafa:5")
                .unwrap(),
        ),
        supply: xone_node::dev::Supply::treasury(alloy_primitives::Address::repeat_byte(0x7e)),
        pq_backup: None,
        pq_v05: false,
    };
    let out = root.join("net");
    let made = init(&out, &plan(keys.clone())).unwrap();
    assert_eq!(made.masternodes, want);
    let g = std::fs::read_to_string(out.join("genesis.json")).unwrap();
    let s = xone_chainspec::load_custom(&std::fs::read_to_string(out.join("forks.json")).unwrap())
        .unwrap();
    assert_eq!(s.chain_id, 5051);
    let alloc: serde_json::Value = serde_json::from_str(&g).unwrap();
    assert_eq!(
        alloc["alloc"]["fa".repeat(20)]["balance"],
        serde_json::json!("0x5"),
        "--faucet"
    );
    for k in 1..=4 {
        let d = node_dir(&out, k);
        let got = std::fs::read_to_string(d.join("validator.key")).unwrap();
        assert_eq!(got, hex::encode(secret(u8::try_from(k - 1).unwrap())));
    }
    #[cfg(feature = "pq-devnet")]
    {
        use xone_primitives::pq_registry::{self as reg, KeyState, Role, PQ_ROLE_REGISTRY_ADDRESS};
        let genesis: serde_json::Value = serde_json::from_str(&g).unwrap();
        assert_eq!(genesis["config"]["pqBlock"], serde_json::json!(5400));
        let st = &genesis["alloc"][hex::encode(PQ_ROLE_REGISTRY_ADDRESS)]["storage"];
        let sload = |slot: alloy_primitives::B256| {
            st[slot.to_string()]
                .as_str()
                .map_or(alloy_primitives::U256::ZERO, |v| v.parse().unwrap())
        };
        let hybrid = reg::epoch_index(6300, 900);
        for (a, r, pk) in &pks {
            let role = [Role::Seal, Role::Vote, Role::Timeout][*r];
            match reg::read(*a, role, hybrid, sload) {
                KeyState::Active(rec) => assert_eq!(&rec.public_key, pk, "{a} {role:?}"),
                other => panic!("{a} {role:?}: {other:?}"),
            }
        }
        // the given files are copied as they are, the password with them
        for a in &want {
            for role in ["seal", "vote", "timeout"] {
                let name = format!("{}-{role}.json", hex::encode(a));
                assert_eq!(
                    std::fs::read(out.join("pq").join(&name)).unwrap(),
                    std::fs::read(keys.join("pq").join(&name)).unwrap(),
                    "{name}"
                );
            }
        }
        assert_eq!(
            std::fs::read(out.join("pq/password")).unwrap(),
            std::fs::read(keys.join("password")).unwrap()
        );
    }
    // the PQ id of each given file is checked: the ML-DSA-65 files on an ML-DSA-87 plan are refused
    #[cfg(feature = "pq-devnet")]
    {
        let mut p87 = plan(keys.clone());
        p87.pq_mldsa87 = true;
        let e = init(&root.join("net87"), &p87).err().unwrap();
        assert!(e.contains("not the --pq-pair id 0x0003"), "{e}");
    }
    // a fifth key set: --masternodes would leave it out
    std::fs::create_dir_all(keys.join("v4")).unwrap();
    let e = init(&root.join("net2"), &plan(keys.clone())).err().unwrap();
    assert!(e.contains("more key sets"), "{e}");
    let _ = std::fs::remove_dir_all(&root);
}

/// The differences between two genesis files as paths: `+path` only in `ours`, `-path` only in
/// mainnet, `~path` in both with another value. An account's storage and code count as one value each,
/// numbers and `xdc` addresses are compared by value.
fn genesis_diff(mainnet: &serde_json::Value, ours: &serde_json::Value) -> Vec<String> {
    use serde_json::Value;
    fn norm(v: &Value) -> Value {
        match v {
            Value::Object(m) => Value::Object(
                m.iter()
                    .map(|(k, v)| {
                        let k = k.to_lowercase();
                        let k = k.strip_prefix("0x").unwrap_or(&k).to_owned();
                        (k, norm(v))
                    })
                    .collect(),
            ),
            Value::String(s) if s.len() <= 66 => {
                let t = s.to_lowercase();
                let t = t
                    .strip_prefix("xdc")
                    .map_or(t.clone(), |r| format!("0x{r}"));
                match t
                    .strip_prefix("0x")
                    .map(|h| alloy_primitives::U256::from_str_radix(h, 16))
                {
                    Some(Ok(n)) => Value::String(format!("{n:#x}")),
                    _ => Value::String(t),
                }
            }
            Value::Number(n) => Value::String(format!(
                "{:#x}",
                alloy_primitives::U256::from(n.as_u64().unwrap_or_default())
            )),
            v => v.clone(),
        }
    }
    fn walk(path: &str, a: &Value, b: &Value, out: &mut Vec<String>) {
        let leaf = path.ends_with(".storage") || path.ends_with(".code");
        match (a, b) {
            (Value::Object(x), Value::Object(y)) if !leaf => {
                let keys: std::collections::BTreeSet<&String> = x.keys().chain(y.keys()).collect();
                for k in keys {
                    let p = if path.is_empty() {
                        k.clone()
                    } else {
                        format!("{path}.{k}")
                    };
                    match (x.get(k), y.get(k)) {
                        (Some(_), None) => out.push(format!("-{p}")),
                        (None, Some(_)) => out.push(format!("+{p}")),
                        (Some(a), Some(b)) => walk(&p, a, b, out),
                        (None, None) => {}
                    }
                }
            }
            _ if a != b => out.push(format!("~{path}")),
            _ => {}
        }
    }
    let mut out = vec![];
    walk("", &norm(mainnet), &norm(ours), &mut out);
    out
}

/// The `private-latest` genesis of a 5051 devnet against the XDC mainnet genesis in the
/// repo (`crates/xone-chainspec/genesis/mainnet.json`): the same system contracts (0x88, 0x89, 0x90,
/// 0x99 code), the same XDPoS epoch, gap, reward and reward checkpoint, and every other difference on
/// the allow-list below, each with its reason. A difference not on the list, or a listed one that is
/// gone, fails the test.
#[test]
fn private_latest_genesis_differs_from_mainnet_only_where_intended() {
    let v: Vec<Address> = (1..=4u8).map(Address::repeat_byte).collect();
    let (g, _) =
        xone_node::dev::chain_private_latest(&v, 2, 5051, &xone_node::dev::Fixture::default())
            .unwrap();
    let ours: serde_json::Value = serde_json::from_str(&g).unwrap();
    let mainnet: serde_json::Value =
        serde_json::from_str(xone_chainspec::Network::Mainnet.genesis_json()).unwrap();
    let got = genesis_diff(&mainnet, &ours);
    // every intended difference and why; the PR body lists the same
    const ALLOWED: &[(&str, &str)] = &[
        ("~config.chainid", "the chain id (--chain-id)"),
        (
            "~extradata",
            "the signers: the V1 checkpoint list of the genesis",
        ),
        (
            "~alloc.0000000000000000000000000000000000000088.storage",
            "the signers as the 0x88 candidates",
        ),
        (
            "~alloc.0000000000000000000000000000000000000088.balance",
            "the signers' stake held by 0x88",
        ),
        (
            "+config.xdpos.v2",
            "the V2 switch (900) and config; mainnet keeps them in client code",
        ),
        (
            "+config.xdpos.skipv1validation",
            "false, the mainnet behaviour; a key of the devnet genesis",
        ),
        (
            "~config.xdpos.foudationwalletaddr",
            "the devnet foundation wallet, not the mainnet one",
        ),
        (
            "-config.eip150hash",
            "a zero hash on mainnet; no rule reads it",
        ),
        ("~timestamp", "the devnet genesis time"),
        (
            "~gaslimit",
            "420,000,000, XDC mainnet's block 1 gas limit, from the devnet genesis on",
        ),
        ("+basefeepergas", "the devnet genesis base fee field"),
        (
            "~alloc.0000000000000000000000000000000000000099.storage",
            "the devnet multisig owners",
        ),
        (
            "+alloc.0000000000000000000000000000000000000068",
            "the devnet team multisig (the code of 0x99), in place of mainnet's 746249c6",
        ),
        (
            "-alloc.746249c61f5832c5eed53172776b460491bdcd5c",
            "the mainnet team multisig",
        ),
        (
            "-alloc.54d4369719bf06b194c32f8be57e2605dd5b59e5",
            "the mainnet supply holder",
        ),
        (
            "+alloc.0101010101010101010101010101010101010101",
            "the treasury (the first signer by default): mainnet's supply less the stakes and test funds",
        ),
        (
            "+alloc.f39fd6e51aad88f6f4ce6ab8827279cfffb92266",
            "the funded dev account (dev::DEV_ACCOUNT)",
        ),
    ];
    // the genesis carries the whole schedule: every row past Byzantium is a row mainnet's genesis
    // lacks (mainnet keeps it in client code), and no other row is added
    let rows: Vec<String> = xone_node::dev::PRIVATE_LATEST
        .iter()
        .filter(|(k, _)| !xone_node::dev::PRIVATE_LATEST_GENESIS.contains(k))
        .map(|(k, _)| format!("+config.{}", k.to_lowercase()))
        .collect();
    // a `pq-devnet` build writes the canonical PQ ladder into the genesis `config` (and the v0.5
    // PQRegistry 0x...009b into the alloc); a build without it writes none of these
    let pq_rows: Vec<String> = if cfg!(feature = "pq-devnet") {
        [
            "bogotaTime",
            "pqBlock",
            "pqConsensusBlock",
            "pqEcdsaFreezeBlock",
            "pqExtendedMeasuredGasBlock",
            "pqFixedVerifyBlock",
            "pqFrameEcdsaFreezeBlock",
            "pqGapCommitSpecEpochBlock",
            "pqMeasuredGasBlock",
            "pqPostFreezeOnboardingBlock",
            "pqRegistryUpgradeBlock",
            "pqRegistryV2UpgradeBlock",
            "pqV05EquivocationPolicy",
            "pqV05Stage1Block",
            "pqV05Stage2Block",
            "pqV05Stage3Block",
            "pqV05Stage4Block",
            "pqVerifyBlock",
            "pqVerifyExtendedBlock",
            "restrictedEcrecoverBlock",
            "xdcFrameFeeRule",
        ]
        .iter()
        .map(|k| format!("+config.{}", k.to_lowercase()))
        .chain(["+alloc.000000000000000000000000000000000000009b".to_string()])
        .collect()
    } else {
        vec![]
    };
    let unlisted: Vec<&String> = got
        .iter()
        .filter(|d| {
            !ALLOWED.iter().any(|(p, _)| p == d) && !rows.contains(d) && !pq_rows.contains(d)
        })
        .collect();
    assert!(
        unlisted.is_empty(),
        "differences not on the allow-list: {unlisted:#?}"
    );
    let gone: Vec<&str> = ALLOWED
        .iter()
        .map(|(p, _)| *p)
        .chain(rows.iter().map(String::as_str))
        .chain(pq_rows.iter().map(String::as_str))
        .filter(|p| !got.iter().any(|d| d == p))
        .collect();
    assert!(
        gone.is_empty(),
        "allowed differences no longer there: {gone:?}"
    );
    // what must match: the system contracts' code, and the XDPoS epoch, gap and reward settings
    for a in ["88", "89", "90", "99"] {
        let a = format!("{a:0>40}");
        assert_eq!(
            ours["alloc"][&a]["code"], mainnet["alloc"][&a]["code"],
            "the code of 0x{a}"
        );
    }
    for k in ["epoch", "gap", "rewardCheckpoint", "period"] {
        assert_eq!(
            ours["config"]["XDPoS"][k], mainnet["config"]["XDPoS"][k],
            "XDPoS {k}"
        );
    }
    assert_eq!(
        ours["config"]["XDPoS"]["reward"],
        mainnet["config"]["XDPoS"]["reward"]
    );
    // Homestead to Byzantium at mainnet's blocks 1 to 4
    for k in [
        "homesteadBlock",
        "eip150Block",
        "eip155Block",
        "eip158Block",
        "byzantiumBlock",
    ] {
        assert_eq!(ours["config"][k], mainnet["config"][k], "{k}");
    }
    // the canonical genesis starts at 420,000,000 (see `~gaslimit` above), not mainnet's genesis 4,700,000
    assert_eq!(ours["gasLimit"], serde_json::json!("0x1908b100"));
    assert_eq!(mainnet["gasLimit"], serde_json::json!("0x47b760"));
    for k in [
        "difficulty",
        "nonce",
        "mixHash",
        "coinbase",
        "number",
        "gasUsed",
        "parentHash",
    ] {
        assert!(!got.iter().any(|d| d[1..].eq_ignore_ascii_case(k)), "{k}");
    }
    // seeded: a changed system contract or epoch is a difference no entry allows
    let mut bad = ours.clone();
    bad["alloc"]["0000000000000000000000000000000000000089"]["code"] = serde_json::json!("0x00");
    bad["config"]["XDPoS"]["epoch"] = serde_json::json!(450);
    let seeded = genesis_diff(&mainnet, &bad);
    for d in [
        "~alloc.0000000000000000000000000000000000000089.code",
        "~config.xdpos.epoch",
    ] {
        assert!(
            seeded.iter().any(|x| x == d) && !ALLOWED.iter().any(|(p, _)| *p == d),
            "{d}"
        );
    }
    let extra = ours["extraData"].as_str().unwrap();
    for a in &v {
        assert!(
            extra.contains(&alloy_primitives::hex::encode(a)),
            "signer {a}"
        );
    }
}

/// Every listener of every node comes from `--base-port`: four nodes on one host share no port, and none
/// is a fixed default (8545, 8546, 8551, 6060).
#[test]
fn every_node_port_comes_from_the_base_port_without_collisions() {
    let out = std::env::temp_dir().join(format!("xone-netgen-ports-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out);
    let plan = Plan {
        masternodes: 4,
        period: 2,
        chain_id: 5051,
        base_port: 14100,
        switch_block: None,
        upgrades: Upgrades::PrivateLatest,
        pq: false,
        pq_mldsa87: false,
        keys: None,
        faucet: None,
        supply: xone_node::dev::Supply::treasury(alloy_primitives::Address::repeat_byte(0x7e)),
        pq_backup: None,
        pq_v05: false,
    };
    init(&out, &plan).unwrap();
    let mut seen = std::collections::BTreeMap::new();
    for k in 1..=4 {
        let c = Config::from_file(&node_dir(&out, k).join("config.toml")).unwrap();
        let p = xone_node::netgen::node_ports(14100, k - 1);
        let got = [
            ("p2p", c.p2p.port),
            ("http", c.http.port),
            ("metrics", c.metrics.port),
            ("ws", c.ws.port),
            ("authrpc", c.authrpc.port),
            ("pprof", c.pprof.port),
        ];
        assert_eq!(
            got.map(|(_, v)| v),
            [p.p2p, p.http, p.metrics, p.ws, p.authrpc, p.pprof],
            "node {k}"
        );
        for (name, port) in got {
            assert!(
                (14100..=14100 + xone_node::netgen::PORT_SPAN + 3).contains(&port),
                "node {k} {name} {port}"
            );
            if let Some(other) = seen.insert(port, format!("node {k} {name}")) {
                panic!("port {port}: node {k} {name} and {other}");
            }
        }
    }
    assert_eq!(seen.len(), 4 * 6);
    // a base port too close to the top leaves no room for the ranges
    let mut high = plan.clone();
    high.base_port = u16::MAX - 100;
    assert!(init(&out.join("high"), &high).is_err());
    let _ = std::fs::remove_dir_all(&out);
}

/// The generated genesis alone gives the node the same fork schedule and XDPoS settings as genesis plus
/// forks.json: every fork row, the effective Istanbul and Petersburg, epoch, gap, reward, period, the V2
/// switch and every V2 config (one source, the fork table's XDPoS section).
#[test]
fn private_latest_genesis_alone_reads_as_genesis_with_the_fork_table() {
    use xone_chainspec::ChainSpec;
    let v = [Address::repeat_byte(1), Address::repeat_byte(2)];
    let (g, t) = chain_with(&v, 2, 5051, Upgrades::PrivateLatest).unwrap();
    let table = xone_chainspec::load_custom(&t).unwrap();
    let alone = ChainSpec::from_genesis_json(&g).unwrap();
    assert_eq!(alone.fork_rows(), table.fork_rows());
    assert_eq!(alone.effective, table.effective);
    assert_eq!(alone.chain_id, table.chain_id);
    assert_eq!(format!("{:?}", alone.xdpos), format!("{:?}", table.xdpos));
    let genesis: serde_json::Value = serde_json::from_str(&g).unwrap();
    let forks: serde_json::Value = serde_json::from_str(&t).unwrap();
    let (gx, tx) = (
        &genesis["config"]["XDPoS"],
        &forks["networks"]["dev"]["xdpos"],
    );
    for k in ["reward", "period", "epoch", "gap", "rewardCheckpoint"] {
        assert_eq!(gx[k], tx[k], "XDPoS {k}");
    }
    assert_eq!(gx["v2"]["allConfigs"], tx["v2"]["allConfigs"]);
    // the flag `pqDevnet` is not written: the PQ rows are the switch (a genesis that sets it beside
    // them is refused). A `pq-devnet` build writes the canonical PQ ladder into every private-latest
    // genesis, so the genesis alone is a PQ chain there; a build without it writes no PQ row
    assert!(genesis["config"].get("pqDevnet").is_none());
    assert_eq!(alone.pq_devnet(), cfg!(feature = "pq-devnet"));
    #[cfg(feature = "pq-devnet")]
    {
        use xone_chainspec::ForkBlock;
        assert_eq!(alone.pq_block, ForkBlock::At(xone_node::dev::PQ_BLOCK));
        assert_eq!(
            alone.pq_consensus_block,
            ForkBlock::At(xone_node::dev::PQ_CONSENSUS_BLOCK)
        );
        // the table carries no PQ row: a node started with `--chainspec` reads them from the genesis
        let mut paired = table.clone();
        paired
            .read_pq_rows_from_genesis(&g, &xone_chainspec::Genesis::from_json(&g).unwrap())
            .unwrap();
        assert_eq!(alone.pq_block, paired.pq_block);
        assert_eq!(alone.pq_consensus_block, paired.pq_consensus_block);
        assert_eq!(alone.pq_v05_stage1_block, paired.pq_v05_stage1_block);
    }
}

/// 100 nodes (the spacing of the port ranges) get distinct ports; 101 are refused.
#[test]
fn a_hundred_masternodes_fit_the_port_ranges() {
    let mut seen = std::collections::BTreeSet::new();
    for k in 0..100 {
        let p = xone_node::netgen::node_ports(14100, k);
        for port in [p.p2p, p.http, p.metrics, p.ws, p.authrpc, p.pprof] {
            assert!(seen.insert(port), "node {k} port {port} collides");
        }
    }
    let out = std::env::temp_dir().join(format!("xone-netgen-101-{}", std::process::id()));
    let plan = Plan {
        masternodes: 101,
        period: 2,
        chain_id: 5051,
        base_port: 14100,
        switch_block: None,
        upgrades: Upgrades::PrivateLatest,
        pq: false,
        pq_mldsa87: false,
        keys: None,
        faucet: None,
        supply: xone_node::dev::Supply::treasury(alloy_primitives::Address::repeat_byte(0x7e)),
        pq_backup: None,
        pq_v05: false,
    };
    assert_eq!(
        init(&out, &plan).err().as_deref(),
        Some("--masternodes: 1 to 100")
    );
}

/// `--pq --pq-backup`: `pqBackupSwitchBlock` 7200 in the genesis `config`, an SLH-DSA-SHA2-128s
/// keystore per masternode beside its role keys, and a backup commitment per masternode in the legacy
/// role-key registry 0x...5051. The generated private-latest chain also schedules the v0.5
/// `PQRegistry` 0x...009b, so the BFT key reader reads 0x...009b only and never falls back to the
/// legacy backup commitments: in the backup epoch every validator maps to an empty key. A quorum of
/// backup votes made with the generated keys verifies against the `BACKUP_ALG || C` entries built
/// from the legacy commitments and is refused against the keys the reader returns; a bad switch block
/// and `--pq-backup` without `--pq` are refused, and `--pq` alone writes no backup.
#[cfg(feature = "pq-devnet")]
#[test]
fn pq_backup_writes_the_keys_the_commitments_and_the_switch_row() {
    use alloy_primitives::{keccak256, Bytes, B256, U256};
    use xone_chainspec::ForkBlock;
    use xone_consensus::v2::cert;
    use xone_consensus::v2::hybrid::{registry_keys, verify_qc, BackupKey, Family, BACKUP_ENTRY};
    use xone_consensus::v2::pq_registry_a1::v05_registry_scheduled;
    use xone_primitives::pq_registry::{self as reg, Role, BACKUP_ALG, PQ_ROLE_REGISTRY_ADDRESS};
    use xone_primitives::{BlockInfo, Domain, QuorumCert};
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("netgen");
    let _ = std::fs::remove_dir_all(&out);
    for bad in [2700, 5000] {
        let mut p = pq_plan(4);
        p.pq_backup = Some(bad);
        assert!(init(&out, &p).is_err(), "--pq-backup {bad}");
        let _ = std::fs::remove_dir_all(&out);
    }
    let mut no_pq = pq_plan(4);
    (no_pq.pq, no_pq.upgrades, no_pq.pq_backup) = (false, Upgrades::PrivateLatest, Some(7200));
    assert!(init(&out, &no_pq).is_err(), "--pq-backup needs --pq");
    let _ = std::fs::remove_dir_all(&out);
    // `--pq` alone: no backup file, no row
    init(&out, &pq_plan(4)).unwrap();
    assert!(!std::fs::read_to_string(out.join("genesis.json"))
        .unwrap()
        .contains("pqBackupSwitchBlock"));
    assert!(std::fs::read_dir(out.join("pq")).unwrap().all(|f| !f
        .unwrap()
        .file_name()
        .to_string_lossy()
        .ends_with("-backup.json")));
    std::fs::remove_dir_all(&out).unwrap();

    let mut plan = pq_plan(4);
    plan.pq_backup = Some(7200);
    let made = init(&out, &plan).unwrap();
    let json = std::fs::read_to_string(out.join("genesis.json")).unwrap();
    let table = std::fs::read_to_string(out.join("forks.json")).unwrap();
    let mut spec = xone_chainspec::load_custom(&table).unwrap();
    spec.read_pq_rows_from_genesis(&json, &xone_chainspec::Genesis::from_json(&json).unwrap())
        .unwrap();
    assert_eq!(spec.pq_backup_switch_block, ForkBlock::At(7200));
    let g: serde_json::Value = serde_json::from_str(&json).unwrap();
    let storage = g["alloc"][alloy_primitives::hex::encode(PQ_ROLE_REGISTRY_ADDRESS)]["storage"]
        .as_object()
        .unwrap();
    let st = xone_state::testkit::MemState::slots(storage.iter().map(|(k, v)| {
        let k: B256 = k.parse().unwrap();
        let v: U256 = v.as_str().unwrap().parse().unwrap();
        ((PQ_ROLE_REGISTRY_ADDRESS, k), v)
    }));
    let pw = xone_signer::Password::new(std::fs::read(out.join("pq/password")).unwrap());
    let list = &made.masternodes;
    assert!(
        v05_registry_scheduled(&spec),
        "the canonical ladder schedules pqV05Stage1Block"
    );
    assert!(
        !g["alloc"][alloy_primitives::hex::encode(PQ_ROLE_REGISTRY_ADDRESS)].is_null(),
        "`--pq --pq-backup` installs the legacy registry 0x...5051"
    );
    let sload = |slot: B256| {
        st.slots
            .get(&(PQ_ROLE_REGISTRY_ADDRESS, slot))
            .copied()
            .unwrap_or(U256::ZERO)
    };
    let (pre, post) = (reg::epoch_index(6300, 900), reg::epoch_index(7200, 900));
    let pre_keys = registry_keys(&spec, &st, list, Role::Vote, pre).unwrap();
    let post_keys = registry_keys(&spec, &st, list, Role::Vote, post).unwrap();
    // the key map the legacy reader would build from the backup commitments in 0x...5051
    let mut legacy_backup = std::collections::BTreeMap::new();
    let info = BlockInfo {
        hash: B256::repeat_byte(7),
        round: 9,
        number: 7201,
    };
    let payload = cert::vote_payload(&info, 6750);
    let m = xone_evm::fees::hybrid_message_for(&spec, Domain::VoteV2, BACKUP_ALG, &payload);
    let mut votes = vec![];
    for (k, a) in list.iter().enumerate() {
        let stem = alloy_primitives::hex::encode(a.as_slice());
        let path = out.join(format!("pq/{stem}-backup.json"));
        let key = BackupKey::open(&path, &pw).unwrap();
        let c = reg::backup_commitment(BACKUP_ALG, &key.public_key());
        assert_eq!(
            reg::read_backup(*a, post, sload),
            Some(c),
            "the backup commitment of {a} in 0x...5051"
        );
        assert_eq!(
            reg::read_backup(*a, pre, sload),
            Some(c),
            "the backup commitment is written from epoch 0"
        );
        let entry = Bytes::from([&BACKUP_ALG.to_be_bytes()[..], c.as_slice()].concat());
        assert_eq!(entry.len(), BACKUP_ENTRY);
        legacy_backup.insert(*a, entry);
        // the legacy role key is in 0x...5051 before the switch
        match reg::read(*a, Role::Vote, pre, sload) {
            reg::KeyState::Active(rk) => {
                assert_eq!(rk.public_key.len(), 1_952, "ML-DSA-65 before the switch");
            }
            other => panic!("{a}: legacy vote key before the switch: {other:?}"),
        }
        // the v0.5 reader never falls back to 0x...5051: nothing counts in the backup epoch,
        // and no candidate key is registered on 0x...009b before it
        assert_eq!(
            post_keys.get(a),
            Some(&Bytes::new()),
            "no legacy backup fallback on a v0.5 chain"
        );
        assert_eq!(pre_keys.get(a), None, "no candidate key on 0x...009b");
        let hex = std::fs::read_to_string(node_dir(&out, k + 1).join("validator.key")).unwrap();
        let ec = k256::ecdsa::SigningKey::from_slice(
            &alloy_primitives::hex::decode(hex.trim()).unwrap(),
        )
        .unwrap();
        let (s, id) = ec
            .sign_prehash_recoverable(keccak256(&m).as_slice())
            .unwrap();
        let mut sig = s.to_bytes().to_vec();
        sig.push(id.to_byte());
        votes.push(Bytes::from(
            [sig, key.public_key().to_vec(), key.sign(&m).unwrap()].concat(),
        ));
    }
    let qc = QuorumCert {
        proposed_block_info: info,
        signatures: votes[..3].to_vec(),
        gap_number: 6750,
    };
    // the generated backup keys open their commitments
    assert_eq!(
        verify_qc(&spec, Family::Backup, &legacy_backup, &qc, list, 0.667),
        Ok(())
    );
    // on the generated chain the reader returns empty backup entries, so the quorum does not count
    assert!(verify_qc(&spec, Family::Backup, &post_keys, &qc, list, 0.667).is_err());
    assert!(verify_qc(&spec, Family::MlDsa, &pre_keys, &qc, list, 0.667).is_err());
    std::fs::remove_dir_all(&out).unwrap();
}

/// `--pq --pq-v05`: the genesis schedules `pqVerifyBlock` and `pqV05Stage1Block`, installs the
/// v0.5 `PQRegistry` 0x...009b with each masternode's seal key as its candidate key, and does not
/// install the legacy role-key registry 0x...5051. The BFT key reader of the generated chain reads
/// those candidate keys from 0x...009b. `--pq` alone still installs 0x...5051 only.
#[cfg(feature = "pq-devnet")]
#[test]
fn pq_v05_installs_009b_and_not_the_legacy_registry() {
    use alloy_primitives::{B256, U256};
    use xone_chainspec::ForkBlock;
    use xone_consensus::v2::hybrid::{registry_keys, ML_DSA_65};
    use xone_consensus::v2::pq_registry_a1::{v05_registry_scheduled, PQ_REGISTRY_A1_ADDRESS};
    use xone_primitives::pq_registry::{Role, PQ_ROLE_REGISTRY_ADDRESS};
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("netgen-v05");
    let mut plan = pq_plan(4);
    plan.pq_v05 = true;
    let made = init(&out, &plan).unwrap();
    let json = std::fs::read_to_string(out.join("genesis.json")).unwrap();
    let table = std::fs::read_to_string(out.join("forks.json")).unwrap();
    let mut spec = xone_chainspec::load_custom(&table).unwrap();
    spec.read_pq_rows_from_genesis(&json, &xone_chainspec::Genesis::from_json(&json).unwrap())
        .unwrap();
    assert_eq!(spec.pq_v05_stage1_block, ForkBlock::At(5400));
    assert_eq!(spec.pq_verify_block, ForkBlock::At(5400));
    assert!(v05_registry_scheduled(&spec));
    let g: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert!(g["alloc"][alloy_primitives::hex::encode(PQ_ROLE_REGISTRY_ADDRESS)].is_null());
    let storage = g["alloc"][alloy_primitives::hex::encode(PQ_REGISTRY_A1_ADDRESS)]["storage"]
        .as_object()
        .unwrap();
    let st = xone_state::testkit::MemState::slots(storage.iter().map(|(k, v)| {
        let k: B256 = k.parse().unwrap();
        let v: U256 = v.as_str().unwrap().parse().unwrap();
        ((PQ_REGISTRY_A1_ADDRESS, k), v)
    }));
    let pw = xone_signer::Password::new(std::fs::read(out.join("pq/password")).unwrap());
    let list = &made.masternodes;
    for role in [Role::Seal, Role::Vote, Role::Timeout] {
        let keys = registry_keys(&spec, &st, list, role, 3).unwrap();
        assert_eq!(keys.len(), 4, "{role:?}");
        for a in list {
            let path = out.join(format!("pq/{}-seal.json", alloy_primitives::hex::encode(a)));
            let seal = xone_consensus::v2::hybrid::PqKey::open(&path, &pw).unwrap();
            assert_eq!(seal.id(), ML_DSA_65);
            assert_eq!(keys.get(a), Some(&seal.public_key()), "{role:?} {a}");
        }
    }
    // `--pq` alone: the legacy registry 0x...5051 with the role keys, and, on the canonical ladder,
    // the v0.5 PQRegistry 0x...009b as well
    let out2 = tmp.path().join("netgen-pq");
    init(&out2, &pq_plan(4)).unwrap();
    let g: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(out2.join("genesis.json")).unwrap()).unwrap();
    assert!(!g["alloc"][alloy_primitives::hex::encode(PQ_ROLE_REGISTRY_ADDRESS)].is_null());
    assert!(!g["alloc"][alloy_primitives::hex::encode(PQ_REGISTRY_A1_ADDRESS)].is_null());
}

/// `--pq-v05` with `--pq-backup` writes each masternode's SLH-DSA backup key into slot 15
/// of 0x...009b, active from the switch epoch, with the switch row, and the keystore opens.
#[cfg(feature = "pq-devnet")]
#[test]
fn pq_v05_with_backup_writes_slot_15_and_the_switch_row() {
    use alloy_primitives::{B256, U256};
    use xone_chainspec::ForkBlock;
    use xone_consensus::v2::hybrid::BackupKey;
    use xone_consensus::v2::pq_registry_a1::{read_candidate_backup_key, PQ_REGISTRY_A1_ADDRESS};
    use xone_primitives::pq_registry::BACKUP_ALG;
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("netgen-v05-backup");
    let mut plan = pq_plan(4);
    plan.pq_v05 = true;
    plan.pq_backup = Some(7200);
    let made = init(&out, &plan).unwrap();
    let json = std::fs::read_to_string(out.join("genesis.json")).unwrap();
    let table = std::fs::read_to_string(out.join("forks.json")).unwrap();
    let mut spec = xone_chainspec::load_custom(&table).unwrap();
    spec.read_pq_rows_from_genesis(&json, &xone_chainspec::Genesis::from_json(&json).unwrap())
        .unwrap();
    assert_eq!(spec.pq_backup_switch_block, ForkBlock::At(7200));
    let g: serde_json::Value = serde_json::from_str(&json).unwrap();
    let storage = g["alloc"][alloy_primitives::hex::encode(PQ_REGISTRY_A1_ADDRESS)]["storage"]
        .as_object()
        .unwrap();
    let slots: std::collections::BTreeMap<B256, U256> = storage
        .iter()
        .map(|(k, v)| (k.parse().unwrap(), v.as_str().unwrap().parse().unwrap()))
        .collect();
    let sload = |s: B256| slots.get(&s).copied().unwrap_or(U256::ZERO);
    let pw = xone_signer::Password::new(std::fs::read(out.join("pq/password")).unwrap());
    for a in &made.masternodes {
        let stem = alloy_primitives::hex::encode(a.as_slice());
        let key = BackupKey::open(&out.join(format!("pq/{stem}-backup.json")), &pw).unwrap();
        let rec = read_candidate_backup_key(*a, sload).expect("slot 15 backup key");
        assert_eq!(rec.scheme_id, BACKUP_ALG);
        assert_eq!(rec.activation_epoch, 8);
        assert_eq!(rec.public_key.as_ref(), key.public_key().as_ref());
    }
}

/// The generator with v0.5 writes the seal key into the vote and timeout files of every
/// masternode, because PQRegistry 0x...009b checks all three roles against that one key.
/// Without v0.5 it still writes one key per role.
#[cfg(feature = "pq-devnet")]
#[test]
fn pq_v05_writes_the_seal_key_for_every_role() {
    use std::path::Path;
    use xone_consensus::v2::hybrid::PqKey;
    let tmp = tempfile::tempdir().unwrap();
    let open_all = |out: &Path| {
        let pw = xone_signer::Password::new(std::fs::read(out.join("pq/password")).unwrap());
        let mut rows = Vec::new();
        for entry in std::fs::read_dir(out.join("pq")).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_str().unwrap().to_string();
            if let Some(addr) = name.strip_suffix("-seal.json") {
                let k = |role: &str| {
                    PqKey::open(&out.join(format!("pq/{addr}-{role}.json")), &pw)
                        .unwrap()
                        .public_key()
                };
                rows.push((k("seal"), k("vote"), k("timeout")));
            }
        }
        rows
    };
    let out = tmp.path().join("netgen-v05-roles");
    let mut plan = pq_plan(4);
    plan.pq_v05 = true;
    init(&out, &plan).unwrap();
    let rows = open_all(&out);
    assert_eq!(rows.len(), 4);
    for (seal, vote, timeout) in &rows {
        assert_eq!(vote, seal, "v0.5 vote file holds the seal key");
        assert_eq!(timeout, seal, "v0.5 timeout file holds the seal key");
    }
    let out2 = tmp.path().join("netgen-pq-roles");
    init(&out2, &pq_plan(4)).unwrap();
    let rows = open_all(&out2);
    assert_eq!(rows.len(), 4);
    assert!(
        rows.iter()
            .all(|(seal, vote, timeout)| vote != seal && timeout != seal),
        "legacy pq networks keep one key per role"
    );
}

/// `network init --pq-v06-native --devnet` (chain 5151): one network of 3 masternodes, 2^17
/// leaves and light kdf, shared by the tests below (the leanSig keys take the time).
#[cfg(feature = "pq-devnet")]
mod v06_native {
    use std::{collections::BTreeMap, path::PathBuf, sync::OnceLock};

    use alloy_primitives::{Address, B256, U256};
    use serde_json::Value;
    use xone_chainspec::{ChainSpec, ForkBlock};
    use xone_consensus::v2::pq_registry_a1 as a1;
    use xone_node::netgen::{init_v06_native, Made, NativeV06, Plan};

    struct Net {
        _tmp: tempfile::TempDir,
        out: PathBuf,
        made: Made,
    }

    fn net() -> &'static Net {
        static NET: OnceLock<Net> = OnceLock::new();
        NET.get_or_init(|| build(false))
    }

    /// The same network with `--first-v2`.
    fn net_first() -> &'static Net {
        static NET: OnceLock<Net> = OnceLock::new();
        NET.get_or_init(|| build(true))
    }

    fn build(first_v2: bool) -> Net {
        {
            let tmp = tempfile::tempdir().unwrap();
            let out = tmp.path().join("net5151");
            let plan = Plan {
                masternodes: 3,
                period: 2,
                chain_id: 5151,
                base_port: 31600,
                switch_block: None,
                upgrades: xone_node::dev::Upgrades::PrivateLatest,
                pq: false,
                pq_mldsa87: false,
                keys: None,
                faucet: None,
                supply: xone_node::dev::Supply::treasury(Address::repeat_byte(0x7e)),
                pq_backup: None,
                pq_v05: false,
            };
            let native = NativeV06 {
                devnet: true,
                leaves_log2: 17,
                genesis_time: Some(1_800_000_000),
                stage4: None,
                light_kdf: true,
                first_v2,
                leansig_p2_switch: None,
            };
            let made = init_v06_native(&out, &plan, &native).unwrap();
            Net {
                _tmp: tmp,
                out,
                made,
            }
        }
    }

    fn read(name: &str) -> String {
        std::fs::read_to_string(net().out.join(name)).unwrap()
    }

    fn json(name: &str) -> Value {
        serde_json::from_str(&read(name)).unwrap()
    }

    fn word(v: &Value) -> U256 {
        let s = v.as_str().unwrap().trim_start_matches("0x");
        U256::from_str_radix(s, 16).unwrap()
    }

    /// The storage of the genesis account `a`.
    fn storage(g: &Value, a: Address) -> BTreeMap<B256, U256> {
        let k = alloy_primitives::hex::encode(a.as_slice());
        g["alloc"][&k]["storage"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(s, v)| (s.parse::<B256>().unwrap(), word(v)))
            .collect()
    }

    /// Test 1: the genesis loads as a ChainSpec (alone and beside forks.json) with the rows of
    /// the devnet profile; no absent key is in it; forks.json carries its hash.
    #[test]
    fn genesis_loads_with_the_devnet_rows() {
        let n = net();
        let text = read("genesis.json");
        let g: Value = serde_json::from_str(&text).unwrap();
        let c = &g["config"];
        let rows: &[(&str, u64)] = &[
            ("homesteadBlock", 1),
            ("tip2019Block", 1),
            ("dynamicGasLimitBlock", 1),
            ("eip150Block", 2),
            ("eip155Block", 3),
            ("eip158Block", 3),
            ("byzantiumBlock", 4),
            ("tipSigningBlock", 10),
            ("tipRandomizeBlock", 20),
            ("tipIncreaseMasternodesBlock", 30),
            ("denylistBlock", 40),
            ("tipNoHalvingMNRewardBlock", 40),
            ("tipTRC21FeeBlock", 40),
            ("tipXDCXBlock", 40),
            ("tipXDCXCancellationFeeBlock", 40),
            ("tipXDCXLendingBlock", 40),
            ("berlinBlock", 60),
            ("constantinopleBlock", 60),
            ("istanbulBlock", 60),
            ("londonBlock", 60),
            ("mergeBlock", 60),
            ("petersburgBlock", 60),
            ("shanghaiBlock", 60),
            ("gas50xBlock", 90),
            ("tipXDCXMinerDisableBlock", 90),
            ("tipXDCXReceiverDisableBlock", 91),
            ("eip1559Block", 91),
            ("cancunBlock", 91),
            ("pragueBlock", 91),
            ("gas2500xBlock", 91),
            ("tipFixedRewardBlock", 91),
            ("tipUpgradePenaltyBlock", 91),
            ("tipProportionalRewardBlock", 91),
            ("osakaBlock", 91),
            ("amsterdamBlock", 91),
            ("pqBlock", 91),
            ("pqVerifyBlock", 91),
            ("pqFixedVerifyBlock", 91),
            ("pqVerifyExtendedBlock", 91),
            ("pqLeanSigV06Block", 91),
            ("pqV06SidecarBlock", 91),
            ("pqV06SealProofBlock", 91),
            ("pqEcdsaFreezeBlock", 91),
            ("pqFrameEcdsaFreezeBlock", 91),
            ("restrictedEcrecoverBlock", 91),
            ("pqV05Stage1Block", 91),
            ("pqV05Stage2Block", 91),
            ("pqV05Stage3Block", 91),
            ("pqConsensusBlock", 180),
            ("pqLeanSigConsensusBlock", 180),
        ];
        for (k, v) in rows {
            assert_eq!(c[*k].as_u64(), Some(*v), "{k}");
        }
        for k in [
            "pqV05Stage4Block",
            "pqMeasuredGasBlock",
            "pqExtendedMeasuredGasBlock",
            "pqPostFreezeOnboardingBlock",
            "pqRegistryUpgradeBlock",
            "pqRegistryV2UpgradeBlock",
            "pqGapCommitSpecEpochBlock",
            "pqBackupSwitchBlock",
            "pqV05EquivocationPolicy",
            "tipFoundationWalletBlock",
        ] {
            assert!(c.get(k).is_none(), "{k} must be absent");
        }
        let cfg = c.as_object().unwrap();
        assert!(
            !cfg.keys().any(|k| k.starts_with("pqDevnetTreasuryFund")),
            "no treasury funding row"
        );
        let ts = word(&g["timestamp"]).to::<u64>();
        assert_eq!(ts, 1_800_000_000);
        assert_eq!(c["bogotaTime"].as_u64(), Some(ts + 600));
        assert_eq!(c["xdcFrameFeeRule"], "burn");
        assert_eq!(g["gasLimit"], "0x1908b100");
        let x = &c["XDPoS"];
        assert_eq!(x["period"].as_u64(), Some(2));
        assert_eq!(x["epoch"].as_u64(), Some(90));
        assert_eq!(x["gap"].as_u64(), Some(45));
        assert_eq!(x["rewardCheckpoint"].as_u64(), Some(90));
        assert_eq!(x["reward"].as_u64(), Some(5000));
        assert_eq!(x["v2"]["switchBlock"].as_u64(), Some(90));
        let all = x["v2"]["allConfigs"].as_object().unwrap();
        assert_eq!(all.keys().collect::<Vec<_>>(), ["0", "180"]);
        assert_eq!(all["180"]["switchRound"].as_u64(), Some(180));
        assert_eq!(all["180"]["minimumSigningTx"].as_u64(), Some(3));

        // the genesis alone
        let spec = ChainSpec::from_genesis_json(&text).unwrap();
        assert_eq!(spec.chain_id, 5151);
        assert_eq!(spec.xdpos.epoch, 90);
        assert_eq!(spec.pq_block, ForkBlock::At(91));
        assert_eq!(spec.pq_consensus_block, ForkBlock::At(180));
        assert_eq!(spec.pq_leansig_v06_block, ForkBlock::At(91));
        assert_eq!(spec.pq_leansig_consensus_block, ForkBlock::At(180));
        assert_eq!(spec.pq_v05_stage4_block, ForkBlock::Never);
        assert_eq!(spec.eip1559, ForkBlock::At(91));
        // forks.json and the genesis rows, as a node started with --chainspec reads them
        let table = read("forks.json");
        let mut t = xone_chainspec::load_custom(&table).unwrap();
        t.read_pq_rows_from_genesis(&text, &xone_chainspec::Genesis::from_json(&text).unwrap())
            .unwrap();
        assert_eq!(t.fork_rows(), spec.fork_rows());
        assert_eq!(t.xdpos.epoch, 90);
        assert_eq!(t.pq_leansig_consensus_block, ForkBlock::At(180));
        assert_eq!(t.genesis_hash, spec.genesis_hash);
        assert_eq!(t.genesis_state_root, spec.genesis_state_root);
        assert_eq!(n.made.genesis_hash, format!("{:#x}", spec.genesis_hash));
        // schedule.json names every row above
        let s = json("schedule.json");
        for (k, v) in rows {
            assert_eq!(s[*k].as_u64(), Some(*v), "schedule.json {k}");
        }
    }

    /// `--first-v2`: one native row at the V2 switch block, no stage rows and no consensus rows in
    /// the genesis; the loaded spec derives them; the first V2 epoch has its gap block (45) in the
    /// V1 segment; its leanSig keys are in the genesis registry from epoch 0.
    #[test]
    fn first_v2_genesis_has_the_native_row_and_no_stage_rows() {
        let n = net_first();
        let text = std::fs::read_to_string(n.out.join("genesis.json")).unwrap();
        let g: Value = serde_json::from_str(&text).unwrap();
        let c = &g["config"];
        assert_eq!(c["pqV06NativeBlock"].as_u64(), Some(90));
        // the sidecar and the seal proof start with the first V2 block, whose seal is leanSig
        assert_eq!(c["pqV06SidecarBlock"].as_u64(), Some(91));
        assert_eq!(c["pqV06SealProofBlock"].as_u64(), Some(91));
        for k in [
            "pqV05Stage1Block",
            "pqV05Stage2Block",
            "pqV05Stage3Block",
            "pqV05Stage4Block",
            "pqConsensusBlock",
            "pqLeanSigConsensusBlock",
        ] {
            assert!(c.get(k).is_none(), "{k} must be absent");
        }
        let spec = ChainSpec::from_genesis_json(&text).unwrap();
        assert_eq!(spec.pq_v06_native_block, ForkBlock::At(90));
        assert_eq!(spec.pq_leansig_consensus_block, ForkBlock::At(90));
        assert_eq!(spec.pq_v05_stage1_block, ForkBlock::At(1));
        assert_eq!(spec.pq_v05_stage3_block, ForkBlock::At(91));
        assert_eq!(spec.pq_v06_native_first_gap(), Some(45));
        // beside forks.json, as a node started with --chainspec reads it
        let mut t = xone_chainspec::load_custom(
            &std::fs::read_to_string(n.out.join("forks.json")).unwrap(),
        )
        .unwrap();
        t.read_pq_rows_from_genesis(&text, &xone_chainspec::Genesis::from_json(&text).unwrap())
            .unwrap();
        assert_eq!(t.fork_rows(), spec.fork_rows());
        assert_eq!(t.pq_v06_native_first_gap(), Some(45));
        // the registry key of every masternode counts from epoch 1, the first V2 epoch
        let reg = storage(&g, a1::PQ_REGISTRY_A1_ADDRESS);
        let sload = |s: B256| reg.get(&s).copied().unwrap_or_default();
        for a in &n.made.masternodes {
            let rec = a1::read_candidate_record(*a, sload);
            assert_eq!(rec.effective_at(1).unwrap().scheme_id, 0x0017);
        }
    }

    /// Test 2: the registry alloc: slot 0, one leanSig key per masternode effective at registry
    /// epochs 1 and 2, the registered owner as in 0x88; the leanSig runtime; the frame helper
    /// contracts; the four funded accounts and an unchanged supply.
    #[test]
    fn registry_holds_a_leansig_key_per_masternode() {
        let n = net();
        let g = json("genesis.json");
        let reg = storage(&g, a1::PQ_REGISTRY_A1_ADDRESS);
        let sload = |s: B256| reg.get(&s).copied().unwrap_or_default();
        let cfg = a1::read_config(sload);
        assert_eq!(
            (
                cfg.epoch_len,
                cfg.gap_len,
                cfg.freeze_block,
                cfg.deadline1_block
            ),
            (90, 45, 91, 0)
        );
        let v88 = storage(
            &g,
            alloy_primitives::address!("0000000000000000000000000000000000000088"),
        );
        assert_eq!(n.made.masternodes.len(), 3);
        for a in &n.made.masternodes {
            let rec = a1::read_candidate_record(*a, sload);
            for epoch in [1, 2] {
                let k = rec.effective_at(epoch).unwrap();
                assert_eq!(k.scheme_id, 0x0017);
                assert_eq!(k.public_key.len(), 52);
                assert_eq!(k.key_hash, a1::key_hash(0x0017, &k.public_key));
            }
            // validatorsState[a].owner, slot 1 mapping of 0x88
            let mut key = [0u8; 64];
            key[12..32].copy_from_slice(a.as_slice());
            key[63] = 1;
            let owner = v88[&alloy_primitives::keccak256(key)];
            assert_eq!(
                rec.registered_owner
                    .map(|o| U256::from_be_slice(o.as_slice())),
                Some(owner)
            );
        }
        let code = |a: Address| {
            g["alloc"][alloy_primitives::hex::encode(a.as_slice())]["code"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        let lean = xone_executor::pq_registry_leansig_code().unwrap();
        assert_eq!(
            code(a1::PQ_REGISTRY_A1_ADDRESS),
            format!("0x{}", alloy_primitives::hex::encode(&lean))
        );
        use xone_evm::pq_frame_account as fa;
        assert_eq!(
            code(fa::CREATE2_DEPLOYER_ADDRESS),
            format!(
                "0x{}",
                alloy_primitives::hex::encode(fa::CREATE2_DEPLOYER_CODE)
            )
        );
        assert_eq!(
            code(fa::PQ_FRAME_VERIFIER_ADDRESS),
            format!(
                "0x{}",
                alloy_primitives::hex::encode(fa::pq_frame_verifier_code())
            )
        );
        // the four test accounts at their frame addresses
        let accounts = json("accounts.json");
        let xdc = |n: u128| U256::from(n) * U256::from(10u128.pow(18));
        let want = [
            ("relayer", xdc(10_000_000)),
            ("faucet", xdc(10_000_000)),
            ("test-1", xdc(1_000_000)),
            ("test-2", xdc(1_000_000)),
        ];
        assert_eq!(accounts.as_array().unwrap().len(), 4);
        for ((name, bal), a) in want.iter().zip(accounts.as_array().unwrap()) {
            assert_eq!(a["name"], *name);
            let addr: Address = a["frameAddress"].as_str().unwrap().parse().unwrap();
            let k = alloy_primitives::hex::encode(addr.as_slice());
            assert_eq!(word(&g["alloc"][&k]["balance"]), *bal, "{name}");
            let file = net().out.join(format!("accounts/{name}.json"));
            let pk =
                xone_signer::pq_keystore::stored_public_key(&std::fs::read(file).unwrap()).unwrap();
            let id = u16::try_from(a["scheme"].as_u64().unwrap()).unwrap();
            assert_eq!(
                fa::derive_pq_frame_account_address(fa::pq_key_hash(id, &pk), B256::ZERO),
                addr
            );
        }
        // the supply is mainnet's: the treasury paid the test accounts
        let total: U256 = g["alloc"]
            .as_object()
            .unwrap()
            .values()
            .map(|e| e.get("balance").map_or(U256::ZERO, word))
            .sum();
        let tk = xone_chainspec::tokenomics::Tokenomics::mainnet().unwrap();
        assert_eq!(total, tk.supply);
    }

    /// Test 3: each proof of possession in pop.json verifies over its digest, at leaf 0.
    #[test]
    fn pop_json_verifies_at_leaf_0() {
        let n = net();
        let pop = json("pop.json");
        let rows = pop.as_array().unwrap();
        assert_eq!(rows.len(), n.made.masternodes.len());
        for (r, a) in rows.iter().zip(&n.made.masternodes) {
            let hex = |k: &str| alloy_primitives::hex::decode(r[k].as_str().unwrap()).unwrap();
            assert_eq!(
                r["candidate"].as_str().unwrap().parse::<Address>().unwrap(),
                *a
            );
            let (pk, sig) = (hex("publicKey"), hex("signature"));
            let kh = a1::key_hash(0x0017, &pk);
            assert_eq!(r["keyHash"].as_str().unwrap().parse::<B256>().unwrap(), kh);
            let mut payload = U256::from(0x0017u16).to_be_bytes::<32>().to_vec();
            payload.extend_from_slice(kh.as_slice());
            let digest = a1::framed_digest(
                "XDC-PQ-V05-POP-CAND",
                5151,
                a1::PQ_REGISTRY_A1_ADDRESS,
                *a,
                0,
                &payload,
            )
            .unwrap();
            assert_eq!(
                r["popDigest"].as_str().unwrap().parse::<B256>().unwrap(),
                digest
            );
            assert!(xone_evm::pq_leansig::verify(&pk, digest.as_slice(), &sig));
            assert_eq!(xone_evm::pq_leansig::signature_leaf(&sig), Some(0));
        }
    }

    /// Test 4: key files 0600 in 0700 directories; no secret in the printed lines or in a public
    /// file (keystore ciphertext, PQ secret, ECDSA validator or node key).
    #[test]
    fn key_files_are_private_and_nothing_secret_is_printed() {
        use std::os::unix::fs::PermissionsExt as _;
        let n = net();
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let mut secrets = Vec::new();
        let pw = xone_signer::Password::new(std::fs::read(n.out.join("pq/password")).unwrap());
        struct Echo(Vec<u8>);
        impl xone_signer::pq_keystore::PairCheck for Echo {
            fn public_key(&self, _: u16, _: &[u8]) -> Option<Vec<u8>> {
                Some(self.0.clone())
            }
        }
        let mut leansig = 0;
        for dir in ["pq", "accounts"] {
            assert_eq!(mode(&n.out.join(dir)), 0o700, "{dir}");
            for e in std::fs::read_dir(n.out.join(dir)).unwrap() {
                let p = e.unwrap().path();
                assert_eq!(mode(&p), 0o600, "{}", p.display());
                if p.extension().is_some_and(|x| x == "json") {
                    let raw = std::fs::read(&p).unwrap();
                    let v: Value = serde_json::from_slice(&raw).unwrap();
                    secrets.push(v["crypto"]["ciphertext"].as_str().unwrap().to_owned());
                    let pk = xone_signer::pq_keystore::stored_public_key(&raw).unwrap();
                    let s =
                        xone_signer::pq_keystore::decrypt_checked(&raw, &pw, &Echo(pk)).unwrap();
                    secrets.push(alloy_primitives::hex::encode(&s.secret[..32]));
                    leansig += usize::from(p.to_str().unwrap().ends_with("-leansig.json"));
                }
            }
        }
        assert_eq!(leansig, 3);
        for k in 1..=3 {
            let d = xone_node::netgen::node_dir(&n.out, k);
            assert_eq!((mode(&d), mode(&d.join("data"))), (0o700, 0o700));
            for f in [d.join("validator.key"), d.join("data/nodekey")] {
                assert_eq!(mode(&f), 0o600);
                secrets.push(std::fs::read_to_string(f).unwrap().trim().to_owned());
            }
        }
        let mut public = n.made.notes.join("\n");
        for f in [
            "genesis.json",
            "forks.json",
            "schedule.json",
            "pop.json",
            "accounts.json",
            "static-nodes.json",
        ] {
            public.push_str(&read(f));
        }
        assert!(!n.made.notes.is_empty());
        for s in &secrets {
            assert!(
                s.len() >= 32 && !public.contains(s.as_str()),
                "a secret is in the output"
            );
        }
        // no ML-DSA key anywhere
        assert!(!std::fs::read_dir(n.out.join("pq")).unwrap().any(|e| {
            let p = e.unwrap().path();
            p.to_str().unwrap().ends_with("-seal.json")
        }));
    }

    /// Test 5: the genesis denylistBlock 40 wins over the chain-id default of 5151 (block 0).
    #[test]
    fn denylist_row_wins_over_the_5151_default() {
        assert_eq!(xone_chainspec::default_denylist_block(5151), 0);
        let text = read("genesis.json");
        let spec = ChainSpec::from_genesis_json(&text).unwrap();
        assert_eq!(spec.denylist_block(), Some(40));
        let mut t = xone_chainspec::load_custom(&read("forks.json")).unwrap();
        t.read_pq_rows_from_genesis(&text, &xone_chainspec::Genesis::from_json(&text).unwrap())
            .unwrap();
        assert_eq!(t.denylist_block(), Some(40));
        assert!(!t.is_denylist(39) && t.is_denylist(40));
    }
    /// The genesis config is explicit: every scheduled row of forks.json is in it with the same
    /// value, every base row above 90 is 91, pqBlock <= pqConsensusBlock, and the full XDPoS
    /// section with both V2 configs (every field of the fork table's) is written.
    #[test]
    fn genesis_config_is_explicit_and_linear() {
        let g = json("genesis.json");
        let c = &g["config"];
        let t = json("forks.json");
        let (_, net) = t["networks"].as_object().unwrap().iter().next().unwrap();
        for (k, v) in net["blocks"].as_object().unwrap() {
            let Some(b) = v.as_str() else { continue };
            let b: u64 = b.parse().unwrap();
            assert_eq!(
                c[k].as_u64(),
                Some(b),
                "{k} of forks.json missing or different in genesis"
            );
            if b > 90 {
                assert_eq!(b, 91, "{k} above 90 must be 91");
            }
        }
        assert!(c["pqBlock"].as_u64().unwrap() <= c["pqConsensusBlock"].as_u64().unwrap());
        let x = &c["XDPoS"];
        for k in [
            "period",
            "epoch",
            "gap",
            "reward",
            "rewardCheckpoint",
            "foudationWalletAddr",
        ] {
            assert!(!x[k].is_null(), "XDPoS.{k}");
        }
        let (ga, ta) = (&x["v2"]["allConfigs"], &net["xdpos"]["v2"]["allConfigs"]);
        for r in ["0", "180"] {
            let fields = ta[r].as_object().unwrap();
            assert!(fields.len() > 5, "{r}");
            for (k, v) in fields {
                assert_eq!(&ga[r][k], v, "allConfigs.{r}.{k}");
            }
        }
    }
}
