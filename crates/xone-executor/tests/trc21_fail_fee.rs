#![allow(clippy::unwrap_used, clippy::expect_used, clippy::as_conversions)]

use alloy_primitives::{address, hex, keccak256, Address, Bytes, B256, U256};
use k256::ecdsa::SigningKey;
use std::sync::Mutex;
use xone_chainspec::{ChainSpec, Network};
use xone_consensus::verify::Body;
use xone_evm::api::Engine;
use xone_executor::{
    execute_unsealed, set_exec_backend,
    trace::{TraceKind, TxTrace},
    trace_unsealed, BlockOutcome, ExecError,
};
use xone_primitives::{BlockInfo, ExtraFieldsV2, Header, QuorumCert, WideBalance};
use xone_state::{
    system_contracts::{dyn_array_slot, trc21_issuer},
    trie::root_after,
    Account, MemFlat, StateDiff,
};

mod support;
use support::World;

const REFERENCE: &str = include_str!("data/trc21_fail_fee/reference.txt");
const CODE: &[u8] = &hex!(
    "60005b80360380604011601c57508060200135813555604001600256"
    "5b80602014602b57361517603057005b50355400"
    "5b60006000fd"
);
const SENDER: Address = address!("71562b71999873DB5b286dF957af199Ec94617F7");
const TOKEN: Address = Address::repeat_byte(0xaa);
const OWNER: Address = Address::repeat_byte(0xbb);
const PLAIN: Address = Address::repeat_byte(0xdd);
const AUTHOR: Address = Address::repeat_byte(0xcb);
const SIGN: Address = address!("0000000000000000000000000000000000000089");
const XDCX: Address = address!("0000000000000000000000000000000000000092");
const MULTICALL3: Address = address!("cA11bde05977b3631167028862bE2a173976CA11");
const HISTORY: Address = address!("0000F90827F1C53a10cb7A02335B175320002935");
const UNDETECTED: [&str; 2] = ["drained_refund_last", "drained_recreate_revert"];

static BACKEND: Mutex<()> = Mutex::new(());

type Call = (Address, Vec<u8>);

struct Scenario {
    code: &'static [u8],
    name: &'static str,
    balance: U256,
    fee: U256,
    owner_balance: U256,
    issuer: Address,
    calls: Vec<Call>,
}

fn slot(a: Address) -> B256 {
    trc21_issuer::balance_slot(a)
}

fn write(pairs: &[(Address, u64)], tail: &[u8]) -> Call {
    let mut data = Vec::new();
    for (a, v) in pairs {
        data.extend(slot(*a).0);
        data.extend(B256::from(U256::from(*v)).0);
    }
    data.extend(tail);
    (TOKEN, data)
}

fn scenarios() -> Vec<Scenario> {
    let fail = || (TOKEN, vec![]);
    let plain = || (PLAIN, vec![]);
    let empty = || (XDCX, vec![1]);
    let sign = || {
        let mut data = hex!("e341eaa4").to_vec();
        data.extend([0; 64]);
        (SIGN, data)
    };
    let to = |v| write(&[(SENDER, v)], &[]);
    let holds = |name, balance, fee, owner_balance, issuer, calls| Scenario {
        code: CODE,
        name,
        balance,
        fee,
        owner_balance,
        issuer,
        calls,
    };
    let n = |v: u64| U256::from(v);
    let of = |name, balance, fee, issuer, calls| {
        holds(name, n(balance), n(fee), U256::ZERO, issuer, calls)
    };
    let low = |name, balance, calls| holds(name, n(balance), n(10), n(50), OWNER, calls);
    let owner_to = |v| write(&[(OWNER, v)], &[]);
    let max = U256::MAX;
    let paid = |name, calls| of(name, 1000, 10, OWNER, calls);
    let drained = |name, calls| of(name, 10, 10, OWNER, calls);
    vec![
        of("no_fee", 1000, 0, OWNER, vec![fail(), to(777)]),
        paid("after_fee", vec![fail(), to(777)]),
        paid("plain_between", vec![fail(), plain(), to(777)]),
        paid("sign_between", vec![fail(), sign(), to(777)]),
        paid("empty_between", vec![fail(), empty(), to(777)]),
        paid("two_fails", vec![fail(), fail(), to(777)]),
        paid("two_fails_reset_second", vec![fail(), fail(), to(990)]),
        paid("two_fails_reset_first", vec![fail(), fail(), to(1000)]),
        paid("reset_to_pre_fee", vec![fail(), to(1000)]),
        paid("clear", vec![fail(), to(0)]),
        paid(
            "clear_recreate",
            vec![fail(), write(&[(SENDER, 0), (SENDER, 5)], &[])],
        ),
        paid(
            "write_then_revert",
            vec![fail(), write(&[(SENDER, 777)], &[1]), to(778)],
        ),
        paid("issuer_slot", vec![fail(), write(&[(OWNER, 5)], &[])]),
        paid("issuer_slot_reset", vec![fail(), write(&[(OWNER, 0)], &[])]),
        paid("sload", vec![fail(), write(&[], slot(SENDER).as_slice())]),
        paid("second_write_clean", vec![fail(), to(777), to(778)]),
        of("issuer_is_sender", 1000, 10, SENDER, vec![fail(), to(777)]),
        of("no_balance", 0, 10, OWNER, vec![fail(), to(7)]),
        of("low_balance", 4, 10, OWNER, vec![fail()]),
        of(
            "low_balance_next_owner",
            4,
            10,
            OWNER,
            vec![fail(), owner_to(5)],
        ),
        low(
            "low_balance_next_owner_held",
            4,
            vec![fail(), owner_to(777)],
        ),
        low("low_balance_next_holder", 4, vec![fail(), to(0)]),
        low("low_balance_refill", 4, vec![fail(), to(4)]),
        low(
            "low_balance_refill_funded",
            4,
            vec![fail(), write(&[(OWNER, 0), (SENDER, 4)], &[])],
        ),
        low(
            "low_balance_two_fails",
            4,
            vec![fail(), fail(), owner_to(777)],
        ),
        low(
            "low_balance_second",
            14,
            vec![fail(), fail(), owner_to(777)],
        ),
        low(
            "low_balance_second_funded",
            14,
            vec![fail(), fail(), write(&[(OWNER, 0), (SENDER, 7)], &[])],
        ),
        low(
            "low_balance_after_write",
            4,
            vec![owner_to(60), fail(), owner_to(50)],
        ),
        of("low_balance_owner_is_holder", 4, 10, SENDER, vec![fail()]),
        of(
            "low_balance_owner_is_holder_noop",
            4,
            10,
            SENDER,
            vec![fail(), to(0)],
        ),
        of(
            "low_balance_owner_is_holder_refill",
            4,
            10,
            SENDER,
            vec![fail(), to(4)],
        ),
        of(
            "low_balance_no_owner",
            4,
            10,
            Address::ZERO,
            vec![fail(), write(&[(Address::ZERO, 5)], &[])],
        ),
        of(
            "no_owner",
            1000,
            10,
            Address::ZERO,
            vec![fail(), write(&[(Address::ZERO, 5)], &[])],
        ),
        holds(
            "low_balance_no_fee",
            n(4),
            n(0),
            n(50),
            OWNER,
            vec![fail(), owner_to(777)],
        ),
        low("one_below_the_fee", 9, vec![fail(), owner_to(777)]),
        low("at_the_fee", 10, vec![fail(), owner_to(777)]),
        holds(
            "largest_fee",
            n(1000),
            max,
            n(50),
            OWNER,
            vec![fail(), owner_to(777)],
        ),
        holds(
            "largest_fee_and_balance",
            max,
            max,
            n(50),
            OWNER,
            vec![fail(), owner_to(777)],
        ),
        holds(
            "owner_overflow",
            n(1000),
            n(10),
            max,
            OWNER,
            vec![fail(), owner_to(777)],
        ),
        holds(
            "owner_overflow_only",
            n(1000),
            n(10),
            max,
            OWNER,
            vec![fail()],
        ),
        drained("drained_noop", vec![fail(), to(0)]),
        drained("drained_recreate", vec![fail(), to(5)]),
        drained("drained_recreate_reset", vec![fail(), to(10)]),
        drained(
            "drained_refund_first",
            vec![fail(), write(&[(OWNER, 0), (SENDER, 5)], &[])],
        ),
        drained(
            "drained_refund_last",
            vec![fail(), write(&[(SENDER, 5), (OWNER, 0)], &[])],
        ),
        drained(
            "drained_recreate_revert",
            vec![fail(), write(&[(SENDER, 5)], &[1])],
        ),
        drained("drained_sign_recreate", vec![fail(), sign(), to(5)]),
    ]
}

fn signed(nonce: u64, price: U256, (to, data): &Call, chain_id: u64) -> Bytes {
    #[derive(alloy_rlp::RlpEncodable)]
    struct Legacy {
        nonce: u64,
        price: U256,
        gas: u64,
        to: Address,
        value: U256,
        data: Bytes,
        v: U256,
        r: U256,
        s: U256,
    }
    let mut tx = Legacy {
        nonce,
        price,
        gas: 200_000,
        to: *to,
        value: U256::ZERO,
        data: data.clone().into(),
        v: U256::from(chain_id),
        r: U256::ZERO,
        s: U256::ZERO,
    };
    let key = SigningKey::from_slice(&hex!(
        "b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291"
    ))
    .unwrap();
    let hash = keccak256(alloy_rlp::encode(&tx));
    let (sig, rec) = key.sign_prehash_recoverable(hash.as_slice()).unwrap();
    let b = sig.to_bytes();
    tx.v = U256::from(u64::from(rec.to_byte()) + 35 + chain_id * 2);
    tx.r = U256::from_be_slice(&b[..32]);
    tx.s = U256::from_be_slice(&b[32..]);
    alloy_rlp::encode(&tx).into()
}

fn world(spec: &ChainSpec, s: &Scenario) -> World {
    let capacity = U256::from(10u128.pow(21));
    let rich = Account {
        balance: WideBalance::from(capacity),
        ..Account::default()
    };
    let mut w = World::default();
    let issuer = trc21_issuer::issuer(spec);
    let code_hash = keccak256(s.code);
    w.codes.insert(code_hash, Bytes::from_static(s.code));
    w.accounts.insert(SENDER, rich.clone());
    w.accounts.insert(issuer, rich);
    w.accounts.insert(
        TOKEN,
        Account {
            nonce: 1,
            code_hash,
            ..Account::default()
        },
    );
    let one = U256::from(1);
    let word = |a: Address| U256::from_be_bytes(a.into_word().0);
    for (a, k, v) in [
        (issuer, B256::from(one), one),
        (issuer, B256::from(dyn_array_slot(one, 0, 1)), word(TOKEN)),
        (issuer, trc21_issuer::capacity_slot(TOKEN), capacity),
        (TOKEN, slot(OWNER), s.owner_balance),
        (TOKEN, slot(SENDER), s.balance),
        (TOKEN, trc21_issuer::min_fee_slot(), s.fee),
        (TOKEN, trc21_issuer::token_issuer_slot(), word(s.issuer)),
    ] {
        w.slots.insert((a, k), v);
    }
    w
}

fn block(spec: &ChainSpec, number: u64, calls: &[Call]) -> (Header, Header, Body) {
    let parent = Header {
        number: number - 1,
        gas_limit: 50_000_000,
        timestamp: 1_900_000_000,
        ..Header::default()
    };
    let extra = ExtraFieldsV2 {
        round: 5,
        quorum_cert: QuorumCert {
            proposed_block_info: BlockInfo {
                hash: parent.hash(),
                round: 4,
                number: number - 1,
            },
            signatures: vec![],
            gap_number: number.saturating_sub(1_000),
        },
    };
    let base_fee = xone_evm::basefee::base_fee_for_block(spec, number).map(U256::from);
    let header = Header {
        number,
        gas_limit: 50_000_000,
        timestamp: 1_900_000_002,
        base_fee,
        parent_hash: parent.hash(),
        extra_data: extra.encode_extra().into(),
        ..Header::default()
    };
    let price = base_fee.unwrap_or(U256::from(12_500_000_000u64));
    let mut nonce = 0;
    let transactions = calls
        .iter()
        .map(|c| {
            let tx = signed(nonce, price, c, spec.chain_id);
            nonce += u64::from(c.0 != XDCX || !spec.is_tip_xdcx_receiver(number));
            tx
        })
        .collect();
    let body = Body {
        transactions,
        uncles: vec![],
        withdrawals: None,
        epoch_proof: None,
    };
    (parent, header, body)
}

fn run(spec: &ChainSpec, number: u64, s: &Scenario, e: Engine) -> Result<BlockOutcome, ExecError> {
    let w = world(spec, s);
    let (parent, header, body) = block(spec, number, &s.calls);
    let _guard = BACKEND.lock().unwrap_or_else(|p| p.into_inner());
    set_exec_backend(e).unwrap();
    let out = execute_unsealed(spec, &w, &header, AUTHOR, &body, &parent, &w);
    set_exec_backend(Engine::Revm).unwrap();
    out
}

fn root(w: World, out: &BlockOutcome) -> B256 {
    let mut all = StateDiff {
        accounts: w
            .accounts
            .into_iter()
            .map(|(a, acc)| (a, Some(acc)))
            .collect(),
        storage: w.slots,
        ..StateDiff::default()
    };
    assert!(out.diff.wiped.is_empty());
    all.accounts.extend(out.diff.accounts.clone());
    all.storage.extend(out.diff.storage.clone());
    let block_level = [MULTICALL3, HISTORY];
    all.accounts.retain(|a, _| !block_level.contains(a));
    all.storage.retain(|(a, _), _| !block_level.contains(a));
    root_after(&MemFlat::default(), &all)
}

fn line(spec: &ChainSpec, number: u64, s: &Scenario, e: Engine) -> String {
    let name = s.name;
    let at = format!("{} {number} {name}", spec.chain_id);
    let out = match run(spec, number, s, e) {
        Ok(out) => out,
        Err(ExecError::Execution { index: 1, reason }) if reason.contains("refund counter") => {
            return format!("{at} refused")
        }
        Err(other) => return format!("{at} {other:?}"),
    };
    let gas: Vec<_> = out
        .receipts
        .iter()
        .map(|r| r.gas_used.to_string())
        .collect();
    let end = |a: Address, before: U256| {
        out.diff
            .storage
            .get(&(TOKEN, slot(a)))
            .copied()
            .unwrap_or(before)
    };
    format!(
        "{at} {} {} {} {:x}",
        gas.join(","),
        end(SENDER, s.balance),
        end(OWNER, s.owner_balance),
        root(world(spec, s), &out)
    )
}

fn canonical(l: &str) -> String {
    let mut f = l.split(' ');
    let at: Vec<_> = f.by_ref().take(3).collect();
    if l.contains("panic") {
        format!("{} refused", at.join(" "))
    } else {
        l.to_owned()
    }
}

fn differences(e: Engine) -> Vec<String> {
    let all = scenarios();
    let mut wrong = Vec::new();
    let mut checked = 0;
    for l in REFERENCE.lines() {
        let f: Vec<_> = l.split(' ').collect();
        let s = all.iter().find(|s| s.name == f[2]).unwrap();
        if l.contains("panic") && UNDETECTED.contains(&s.name) {
            continue;
        }
        let net = match f[0] {
            "50" => Network::Mainnet,
            "51" => Network::Apothem,
            _ => Network::Devnet551,
        };
        let got = line(&net.spec(), f[1].parse().unwrap(), s, e);
        checked += 1;
        if got != canonical(l) {
            wrong.push(format!("{got}, canonical {l}"));
        }
    }
    assert_eq!(checked, 9 * 47 - 2 * 8);
    wrong
}

#[test]
fn the_blocks_cost_the_canonical_gas_on_revm() {
    let wrong = differences(Engine::Revm);
    assert!(wrong.is_empty(), "{}: {wrong:#?}", wrong.len());
}

#[cfg(feature = "evm2-backend")]
#[test]
fn the_blocks_cost_the_canonical_gas_on_evm2() {
    let before = xone_executor::evm2_counts();
    let wrong = differences(Engine::Evm2);
    let after = xone_executor::evm2_counts();
    assert!(wrong.is_empty(), "{}: {wrong:#?}", wrong.len());
    assert!(after.evm2 > before.evm2, "{after}");
    let why = "a transaction after a TRC21 failure fee";
    assert!(after.revm.contains_key(why), "{after}");
}

fn named(name: &str) -> Scenario {
    scenarios().into_iter().find(|s| s.name == name).unwrap()
}

fn issue_6733(e: Engine) {
    for (net, number, clean, after_fee) in [
        (Network::Mainnet, 110_000_000, 26_349, 23_549),
        (Network::Apothem, 85_000_000, 26_245, 23_445),
    ] {
        for (fee, want) in [(0, clean), (10, after_fee)] {
            let s = Scenario {
                code: &hex!("3660095760006000fd5b60003533600052600060205260406000205500"),
                name: "issue_6733",
                balance: U256::from(1000),
                fee: U256::from(fee),
                owner_balance: U256::ZERO,
                issuer: OWNER,
                calls: vec![
                    (TOKEN, vec![]),
                    (TOKEN, B256::from(U256::from(777)).to_vec()),
                ],
            };
            let out = run(&net.spec(), number, &s, e).unwrap();
            assert!(!out.receipts[0].success && out.receipts[1].success);
            assert_eq!(out.receipts[1].gas_used, want, "{number} minFee {fee}");
        }
    }
}

#[test]
fn the_issue_block_costs_the_canonical_gas_on_revm() {
    issue_6733(Engine::Revm);
}

#[cfg(feature = "evm2-backend")]
#[test]
fn the_issue_block_costs_the_canonical_gas_on_evm2() {
    issue_6733(Engine::Evm2);
}

#[test]
fn a_trace_reports_the_gas_of_the_block() {
    for (net, number) in [
        (Network::Mainnet, 110_000_000),
        (Network::Apothem, 85_000_000),
    ] {
        let spec = net.spec();
        let s = named("after_fee");
        let w = world(&spec, &s);
        let (parent, header, body) = block(&spec, number, &s.calls);
        let kind = TraceKind::Call {
            only_top_call: false,
            with_log: false,
        };
        let traces = trace_unsealed(&spec, &w, &header, AUTHOR, &body, &parent, &w, kind).unwrap();
        let want = run(&spec, number, &s, Engine::Revm).unwrap().receipts[1].gas_used;
        let TxTrace::Call(frame) = &traces[1] else {
            panic!("{traces:?}")
        };
        assert_eq!(frame.gas_used, want);
    }
}

#[test]
fn the_next_block_starts_clean() {
    let spec = Network::Mainnet.spec();
    let number = 110_000_000;
    let mut s = named("after_fee");
    let write = s.calls.pop().unwrap();
    let first = run(&spec, number, &s, Engine::Revm).unwrap();
    let mut w = world(&spec, &s);
    w.slots
        .extend(first.diff.storage.iter().map(|(k, v)| (*k, *v)));
    for (a, acc) in &first.diff.accounts {
        w.accounts.insert(*a, acc.clone().unwrap());
    }
    w.accounts.get_mut(&SENDER).unwrap().nonce = 0;
    let (parent, header, body) = block(&spec, number + 1, &[write]);
    let out = execute_unsealed(&spec, &w, &header, AUTHOR, &body, &parent, &w).unwrap();
    assert_eq!(out.receipts[0].gas_used, 28_578);
}

#[test]
fn only_the_gas_changes_in_the_state() {
    let spec = Network::Mainnet.spec();
    let at = |name| run(&spec, 110_000_000, &named(name), Engine::Revm).unwrap();
    let (next, later) = (at("after_fee"), at("plain_between"));
    assert_eq!(next.diff.storage[&(TOKEN, slot(SENDER))], U256::from(777));
    for who in [SENDER, OWNER] {
        let k = (TOKEN, slot(who));
        assert_eq!(next.diff.storage[&k], later.diff.storage[&k]);
    }
}

#[test]
fn an_unchanged_owner_balance_is_not_in_the_diff() {
    let spec = Network::Mainnet.spec();
    let out = run(&spec, 110_000_000, &named("low_balance"), Engine::Revm).unwrap();
    assert_eq!(out.diff.storage[&(TOKEN, slot(SENDER))], U256::ZERO);
    assert!(!out.diff.storage.contains_key(&(TOKEN, slot(OWNER))));
}

#[test]
fn qnet_prices_the_slots_as_dirty() {
    let spec = Network::Qnet.spec();
    for number in [1_000, 10_000] {
        let gas = |name| {
            let out = run(&spec, number, &named(name), Engine::Revm).unwrap();
            out.receipts.last().unwrap().gas_used
        };
        assert_eq!(gas("no_fee"), gas("plain_between"));
        assert_eq!(gas("no_fee"), gas("sign_between"));
        assert!(gas("after_fee") < gas("no_fee"), "{number}");
        if number == 1_000 {
            assert_eq!((gas("no_fee"), gas("after_fee")), (28_578, 24_378));
        }
    }
}
