#![allow(
    clippy::unwrap_used,
    reason = "test code: a panic is the failure signal"
)]

use alloy_primitives::{address, Address, B256};
use serde_json::{json, Value};
use xone_chainspec::{load_custom, ChainSpec, Error, ForkBlock, ForkSchedule, Network};

const OLD: Address = address!("1111111111111111111111111111111111111111");
const NEW: Address = address!("2222222222222222222222222222222222222222");
const ZERO: Address = Address::ZERO;

fn genesis(edit: impl FnOnce(&mut Value)) -> Value {
    let mut g: Value = serde_json::from_str(Network::Net2040.genesis_json()).unwrap();
    let c = &mut g["config"];
    c["tipTRC21FeeBlock"] = 50.into();
    c["gas50xBlock"] = 60.into();
    c["eip1559Block"] = 70.into();
    c["XDPoS"]["foudationWalletAddr"] = json!(OLD);
    edit(c);
    g
}

fn load(g: &Value) -> Result<ChainSpec, Error> {
    ChainSpec::from_genesis_json(&g.to_string())
}

fn both_rows(c: &mut Value) {
    c["tipFoundationWalletBlock"] = 100.into();
    c["tipBaseFeeBurnBlock"] = 100.into();
    c["XDPoS"]["newFoundationWalletAddr"] = json!(NEW);
}

fn refused(edit: impl FnOnce(&mut Value), field: &str, text: &str) {
    let r = load(&genesis(edit));
    match &r {
        Err(e @ Error::InvalidValue { field: f, .. }) => {
            assert_eq!(*f, field, "{e}");
            assert!(e.to_string().contains(text), "{e}");
        }
        _ => panic!("{field} {text}: {r:?}"),
    }
}

fn table(edit: impl FnOnce(&mut Value)) -> Value {
    let all: Value = serde_json::from_str(xone_chainspec::FORKS_JSON).unwrap();
    let mut n = all["networks"]["net2040"].clone();
    n["chainId"] = "7777".into();
    n["xdpos"]["foudationWalletAddr"] = json!(OLD);
    edit(&mut n);
    json!({"pin": "test", "networks": {"custom": n}})
}

#[test]
fn a_genesis_with_both_rows_switches_the_wallet_at_the_block() {
    let s = load(&genesis(both_rows)).unwrap();
    assert_eq!(s.tip_foundation_wallet, ForkBlock::At(100));
    assert_eq!(s.tip_base_fee_burn, ForkBlock::At(100));
    assert_eq!(
        [0, 99, 100, 101, u64::MAX].map(|n| s.foundation_wallet_at(n)),
        [OLD, OLD, NEW, NEW, NEW]
    );
    let folded = load(&genesis(|c| {
        c["TIPFOUNDATIONWALLETBLOCK"] = 100.into();
        c["TipBaseFeeBurnBlock"] = 100.into();
        c["XDPoS"]["NewFoundationWalletAddr"] = json!(NEW);
    }))
    .unwrap();
    assert_eq!(folded, s);
}

#[test]
fn a_missing_or_null_row_is_never_and_changes_nothing() {
    let plain = load(&genesis(|_| {})).unwrap();
    let null = load(&genesis(|c| {
        c["tipFoundationWalletBlock"] = Value::Null;
        c["tipBaseFeeBurnBlock"] = Value::Null;
        c["XDPoS"]["newFoundationWalletAddr"] = Value::Null;
    }))
    .unwrap();
    assert_eq!(plain, null);
    assert_eq!(plain.tip_foundation_wallet, ForkBlock::Never);
    assert_eq!(plain.tip_base_fee_burn, ForkBlock::Never);
    assert_eq!(plain.fork_schedule, ForkSchedule::default());
    assert_eq!(plain.foundation_wallet_at(u64::MAX), OLD);
    let unscheduled = load(&genesis(|c| {
        c["XDPoS"]["newFoundationWalletAddr"] = json!(NEW);
    }))
    .unwrap();
    assert_eq!(unscheduled.foundation_wallet_at(u64::MAX), OLD);
}

#[test]
fn no_built_in_network_schedules_a_row() {
    for net in Network::ALL {
        let s = net.spec();
        assert_eq!(s.tip_foundation_wallet, ForkBlock::Never, "{}", net.name());
        let public = matches!(net, Network::Mainnet | Network::Apothem);
        assert_eq!(
            s.new_foundation_wallet,
            public.then_some(xone_chainspec::NEW_FOUNDATION_WALLET),
            "{}",
            net.name()
        );
        assert_eq!(s.foundation_wallet_at(u64::MAX), s.xdpos.foundation_wallet);
        if net == Network::Apothem {
            assert_eq!(
                s.tip_base_fee_burn,
                xone_chainspec::APOTHEM_TIP_BASE_FEE_BURN
            );
            assert_eq!(s.fork_schedule.block_forks, s.fork_blocks());
            assert!(s.fork_blocks().contains(&87_065_000));
        } else {
            assert_eq!(s.tip_base_fee_burn, ForkBlock::Never, "{}", net.name());
            assert_eq!(s.fork_schedule, ForkSchedule::default());
        }
    }
}

#[test]
fn mainnet_and_apothem_name_the_new_foundation_wallet_and_pay_the_old_one() {
    let new = address!("e6b314e76bd22bd6917690504fe5b15ab8356662");
    let all: Value = serde_json::from_str(xone_chainspec::FORKS_JSON).unwrap();
    for (name, net, old) in [
        (
            "mainnet",
            Network::Mainnet,
            address!("92a289fe95a85c53b8d0d113cbaef0c1ec98ac65"),
        ),
        (
            "apothem",
            Network::Apothem,
            address!("746249c61f5832c5eed53172776b460491bdcd5c"),
        ),
    ] {
        let mut s = net.spec();
        assert_eq!(s.new_foundation_wallet, Some(new), "{name}");
        assert_eq!(s.foundation_wallet_at(u64::MAX), old, "{name}");
        s.tip_foundation_wallet = ForkBlock::At(100);
        assert_eq!([99, 100].map(|n| s.foundation_wallet_at(n)), [old, new]);

        let custom = |edit: &dyn Fn(&mut Value)| {
            let mut n = all["networks"][name].clone();
            edit(&mut n);
            let table = json!({"pin": "test", "networks": {"custom": n}});
            load_custom(&table.to_string())
                .unwrap()
                .new_foundation_wallet
        };
        assert_eq!(custom(&|_| {}), Some(new));
        let named = |n: &mut Value| n["xdpos"]["newFoundationWalletAddr"] = json!(NEW);
        assert_eq!(custom(&named), Some(NEW));
        let other = |n: &mut Value| n["genesis"]["hash"] = json!(B256::repeat_byte(1));
        assert_eq!(custom(&other), None);
        let swapped = if name == "mainnet" { "51" } else { "50" };
        assert_eq!(custom(&|n| n["chainId"] = swapped.into()), None);
    }
}

/// Apothem schedules the burn at 87,065,000. The fork id is unchanged through the block before
/// it, then takes the new checksum; `next` is that height until the head reaches it.
#[test]
fn apothem_fork_id_changes_at_the_base_fee_burn_block() {
    let s = Network::Apothem.spec();
    assert_eq!(s.tip_base_fee_burn, ForkBlock::At(87_065_000));
    assert!(!s.tip_base_fee_burn.is_active(87_064_999));
    assert!(s.tip_base_fee_burn.is_active(87_065_000));
    assert!(s.tip_base_fee_burn.is_active(87_065_001));
    let id = |n: u64| s.fork_schedule.id(s.genesis_hash, n, 0);
    let before = id(87_064_999);
    let at = id(87_065_000);
    let after = id(87_065_001);
    assert_eq!(before.hash, id(84_733_000).hash);
    assert_eq!(before.next, 87_065_000);
    assert_ne!(at.hash, before.hash);
    assert_eq!(at.next, 0);
    assert_eq!(after, at);
    assert_eq!(u32::from_be_bytes(before.hash), 0x74a3_2537);
    assert_eq!(u32::from_be_bytes(at.hash), 0x0d55_210b);
}

/// A table that reuses chain id 51 with another genesis keeps the burn unscheduled. The t8n
/// fixtures do that with the mainnet row.
#[test]
fn a_chain_51_table_that_is_not_the_apothem_genesis_does_not_take_the_burn_row() {
    let all: Value = serde_json::from_str(xone_chainspec::FORKS_JSON).unwrap();
    let mut other = all["networks"]["mainnet"].clone();
    other["chainId"] = "51".into();
    let other =
        load_custom(&json!({"pin": "test", "networks": {"custom": other}}).to_string()).unwrap();
    assert_eq!(other.chain_id, 51);
    assert_ne!(other.genesis_hash, xone_chainspec::APOTHEM_GENESIS_HASH);
    assert_eq!(other.tip_base_fee_burn, ForkBlock::Never);

    let apo = all["networks"]["apothem"].clone();
    let apo =
        load_custom(&json!({"pin": "test", "networks": {"apothem": apo}}).to_string()).unwrap();
    assert_eq!(apo.genesis_hash, xone_chainspec::APOTHEM_GENESIS_HASH);
    assert_eq!(apo.tip_base_fee_burn, ForkBlock::At(87_065_000));
}

#[test]
fn a_fork_table_carries_the_rows_through_json() {
    let t = table(|n| {
        n["blocks"]["tipFoundationWalletBlock"] = "20000".into();
        n["blocks"]["tipBaseFeeBurnBlock"] = "20001".into();
        n["xdpos"]["newFoundationWalletAddr"] = json!(NEW);
    });
    let s = load_custom(&t.to_string()).unwrap();
    assert_eq!(s.tip_foundation_wallet, ForkBlock::At(20_000));
    assert_eq!(s.tip_base_fee_burn, ForkBlock::At(20_001));
    assert_eq!(s.foundation_wallet_at(19_999), OLD);
    assert_eq!(s.foundation_wallet_at(20_000), NEW);
    let again: Value = serde_json::from_str(&t.to_string()).unwrap();
    assert_eq!(load_custom(&again.to_string()).unwrap(), s);
    let nulls = table(|n| {
        n["blocks"]["tipFoundationWalletBlock"] = Value::Null;
        n["blocks"]["tipBaseFeeBurnBlock"] = Value::Null;
    });
    assert_eq!(
        load_custom(&nulls.to_string()).unwrap(),
        load_custom(&table(|_| {}).to_string()).unwrap()
    );
    let bad = table(|n| n["blocks"]["tipFoundationWalletBlock"] = "20000".into());
    assert!(matches!(
        load_custom(&bad.to_string()),
        Err(Error::InvalidValue { field, .. }) if field == "XDPoS.newFoundationWalletAddr"
    ));
}

#[test]
fn the_old_wallet_prefers_the_new_spelling_when_it_is_not_zero() {
    let other = address!("3333333333333333333333333333333333333333");
    let wallet = |edit: fn(&mut Value, Address)| {
        load(&genesis(|c| edit(&mut c["XDPoS"], other)))
            .unwrap()
            .xdpos
            .foundation_wallet
    };
    assert_eq!(wallet(|x, a| x["foundationWalletAddr"] = json!(a)), other);
    assert_eq!(wallet(|x, _| x["foundationWalletAddr"] = json!(ZERO)), OLD);
    let only_new = |x: &mut Value, a: Address| {
        x.as_object_mut().unwrap().remove("foudationWalletAddr");
        x["foundationWalletAddr"] = json!(a);
    };
    assert_eq!(wallet(only_new), other);
    let mut g = genesis(|_| {});
    let x = g["config"]["XDPoS"].as_object_mut().unwrap();
    x.remove("foudationWalletAddr");
    assert!(load(&g).is_err());
}

#[test]
fn a_rotation_needs_a_distinct_wallet_and_follows_the_proportional_reward() {
    let new = "XDPoS.newFoundationWalletAddr";
    let edit = |a: Value| {
        move |c: &mut Value| {
            c["tipFoundationWalletBlock"] = 100.into();
            c["XDPoS"]["newFoundationWalletAddr"] = a;
        }
    };
    refused(edit(Value::Null), new, "non-zero");
    refused(edit(json!(ZERO)), new, "non-zero");
    refused(edit(json!(OLD)), new, "other than");
    let at = |p: u64| {
        move |c: &mut Value| {
            both_rows(c);
            c["tipProportionalRewardBlock"] = p.into();
        }
    };
    assert!(load(&genesis(at(99))).is_ok());
    assert!(load(&genesis(at(100))).is_ok());
    refused(
        at(101),
        "tipFoundationWalletBlock",
        "tipProportionalRewardBlock 101",
    );
}

#[test]
fn the_burn_needs_eip1559_trc21_and_gas50x_at_or_before_it() {
    for key in ["eip1559Block", "tipTRC21FeeBlock", "gas50xBlock"] {
        let at = |n: u64| {
            move |c: &mut Value| {
                both_rows(c);
                c[key] = n.into();
            }
        };
        assert!(load(&genesis(at(100))).is_ok(), "{key}");
        refused(at(101), "tipBaseFeeBurnBlock", key);
    }
    refused(
        |c| {
            both_rows(c);
            c["eip1559Block"] = Value::Null;
        },
        "tipBaseFeeBurnBlock",
        "eip1559Block",
    );
}

#[test]
fn the_burn_needs_declared_system_contracts_outside_localnet() {
    for key in [
        "trc21IssuerSMC",
        "xdcxListingSMC",
        "relayerRegistrationSMC",
        "lendingRegistrationSMC",
    ] {
        let without = |chain: u64, burn: Value| {
            load(&genesis(|c| {
                both_rows(c);
                c["chainId"] = chain.into();
                c["tipBaseFeeBurnBlock"] = burn;
                c.as_object_mut().unwrap().remove(key);
            }))
        };
        let r = without(7777, 100.into());
        assert!(
            matches!(&r, Err(Error::InvalidValue { field, value })
                if *field == "tipBaseFeeBurnBlock" && value.contains(key)),
            "{key}: {r:?}"
        );
        assert!(without(7777, Value::Null).is_ok(), "{key}: no burn");
        assert!(without(5151, 100.into()).is_ok(), "{key}: Localnet");
    }
}

#[test]
fn the_fork_id_gathers_both_rows_sorted_unique_and_without_zero() {
    let plain = load(&genesis(|_| {})).unwrap();
    let base = plain.fork_blocks();
    assert!(!base.contains(&100) && base.contains(&50));
    let rows = |wallet: u64, burn: u64| {
        load(&genesis(|c| {
            both_rows(c);
            c["tipFoundationWalletBlock"] = wallet.into();
            c["tipBaseFeeBurnBlock"] = burn.into();
        }))
        .unwrap()
    };
    let with = |extra: &[u64]| {
        let mut v = base.clone();
        v.extend(extra);
        v.sort_unstable();
        v.dedup();
        v
    };
    assert_eq!(rows(120, 110).fork_schedule.block_forks, with(&[110, 120]));
    assert_eq!(rows(100, 100).fork_schedule.block_forks, with(&[100]));
    assert_eq!(rows(70, 70).fork_schedule.block_forks, base);
    assert_eq!(rows(0, 70).fork_schedule.block_forks, base);
    let (a, b) = (rows(100, 110).fork_schedule, rows(100, 100).fork_schedule);
    assert_eq!(a.id(B256::ZERO, 99, 0), b.id(B256::ZERO, 99, 0));
    assert_eq!(a.id(B256::ZERO, 99, 0).next, 100);
    assert_eq!(a.id(B256::ZERO, 100, 0).hash, b.id(B256::ZERO, 100, 0).hash);
    assert_ne!(a.id(B256::ZERO, 110, 0).hash, b.id(B256::ZERO, 110, 0).hash);
}

#[test]
fn ethereum_rules_ignore_both_rows() {
    let eth = |edit: fn(&mut Value)| {
        load(&genesis(|c| {
            c["xoneRules"] = "ethereum".into();
            edit(c);
        }))
        .unwrap()
    };
    assert_eq!(eth(both_rows).fork_schedule, eth(|_| {}).fork_schedule);
}
