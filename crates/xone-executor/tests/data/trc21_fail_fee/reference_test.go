package core

import (
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus/ethash"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/state"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/core/vm"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/params"
)

type refTx struct {
	to   common.Address
	data []byte
}

func TestReferenceTRC21FailFee(t *testing.T) {
	key, _ := crypto.HexToECDSA(replayTestKey)
	sender := crypto.PubkeyToAddress(key.PublicKey)
	token := common.HexToAddress("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	owner := common.HexToAddress("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
	plain := common.HexToAddress("0xdddddddddddddddddddddddddddddddddddddddd")
	code := common.FromHex("60005b80360380604011601c57508060200135813555604001600256" + "5b80602014602b57361517603057005b50355400" + "5b60006000fd")
	slot := func(a common.Address) common.Hash {
		return common.BigToHash(state.GetLocMappingAtKey(a.Hash(), state.SlotTRC21Token["balances"]))
	}
	S, O, Z := slot(sender), slot(owner), slot(common.Address{})
	w := func(kv ...any) refTx {
		var d []byte
		for _, x := range kv {
			switch v := x.(type) {
			case common.Hash:
				d = append(d, v[:]...)
			case int:
				h := common.BigToHash(big.NewInt(int64(v)))
				d = append(d, h[:]...)
			case string:
				d = append(d, 1)
			}
		}
		return refTx{token, d}
	}
	fail := refTx{token, nil}
	signTx := refTx{common.BlockSignersBinary, append(common.FromHex(common.SignMethod), make([]byte, 64)...)}
	empty := refTx{common.TradingStateAddrBinary, []byte{1}}
	type sc struct {
		name          string
		bal, fee, own int64
		issuer        common.Address
		txs           []refTx
	}
	scs := []sc{
		{"no_fee", 1000, 0, 0, owner, []refTx{fail, w(S, 777)}},
		{"after_fee", 1000, 10, 0, owner, []refTx{fail, w(S, 777)}},
		{"plain_between", 1000, 10, 0, owner, []refTx{fail, {plain, nil}, w(S, 777)}},
		{"sign_between", 1000, 10, 0, owner, []refTx{fail, signTx, w(S, 777)}},
		{"empty_between", 1000, 10, 0, owner, []refTx{fail, empty, w(S, 777)}},
		{"two_fails", 1000, 10, 0, owner, []refTx{fail, fail, w(S, 777)}},
		{"two_fails_reset_second", 1000, 10, 0, owner, []refTx{fail, fail, w(S, 990)}},
		{"two_fails_reset_first", 1000, 10, 0, owner, []refTx{fail, fail, w(S, 1000)}},
		{"reset_to_pre_fee", 1000, 10, 0, owner, []refTx{fail, w(S, 1000)}},
		{"clear", 1000, 10, 0, owner, []refTx{fail, w(S, 0)}},
		{"clear_recreate", 1000, 10, 0, owner, []refTx{fail, w(S, 0, S, 5)}},
		{"write_then_revert", 1000, 10, 0, owner, []refTx{fail, w(S, 777, "r"), w(S, 778)}},
		{"issuer_slot", 1000, 10, 0, owner, []refTx{fail, w(O, 5)}},
		{"issuer_slot_reset", 1000, 10, 0, owner, []refTx{fail, w(O, 0)}},
		{"sload", 1000, 10, 0, owner, []refTx{fail, w(S)}},
		{"second_write_clean", 1000, 10, 0, owner, []refTx{fail, w(S, 777), w(S, 778)}},
		{"issuer_is_sender", 1000, 10, 0, sender, []refTx{fail, w(S, 777)}},
		{"no_balance", 0, 10, 0, owner, []refTx{fail, w(S, 7)}},
		{"low_balance", 4, 10, 0, owner, []refTx{fail}},
		{"low_balance_next_owner", 4, 10, 0, owner, []refTx{fail, w(O, 5)}},
		{"low_balance_next_owner_held", 4, 10, 50, owner, []refTx{fail, w(O, 777)}},
		{"low_balance_next_holder", 4, 10, 50, owner, []refTx{fail, w(S, 0)}},
		{"low_balance_refill", 4, 10, 50, owner, []refTx{fail, w(S, 4)}},
		{"low_balance_refill_funded", 4, 10, 50, owner, []refTx{fail, w(O, 0, S, 4)}},
		{"low_balance_two_fails", 4, 10, 50, owner, []refTx{fail, fail, w(O, 777)}},
		{"low_balance_second", 14, 10, 50, owner, []refTx{fail, fail, w(O, 777)}},
		{"low_balance_second_funded", 14, 10, 50, owner, []refTx{fail, fail, w(O, 0, S, 7)}},
		{"low_balance_after_write", 4, 10, 50, owner, []refTx{w(O, 60), fail, w(O, 50)}},
		{"low_balance_owner_is_holder", 4, 10, 0, sender, []refTx{fail}},
		{"low_balance_owner_is_holder_noop", 4, 10, 0, sender, []refTx{fail, w(S, 0)}},
		{"low_balance_owner_is_holder_refill", 4, 10, 0, sender, []refTx{fail, w(S, 4)}},
		{"low_balance_no_owner", 4, 10, 0, common.Address{}, []refTx{fail, w(Z, 5)}},
		{"no_owner", 1000, 10, 0, common.Address{}, []refTx{fail, w(Z, 5)}},
		{"low_balance_no_fee", 4, 0, 50, owner, []refTx{fail, w(O, 777)}},
		{"one_below_the_fee", 9, 10, 50, owner, []refTx{fail, w(O, 777)}},
		{"at_the_fee", 10, 10, 50, owner, []refTx{fail, w(O, 777)}},
		{"largest_fee", 1000, -1, 50, owner, []refTx{fail, w(O, 777)}},
		{"largest_fee_and_balance", -1, -1, 50, owner, []refTx{fail, w(O, 777)}},
		{"owner_overflow", 1000, 10, -1, owner, []refTx{fail, w(O, 777)}},
		{"owner_overflow_only", 1000, 10, -1, owner, []refTx{fail}},
		{"drained_noop", 10, 10, 0, owner, []refTx{fail, w(S, 0)}},
		{"drained_recreate", 10, 10, 0, owner, []refTx{fail, w(S, 5)}},
		{"drained_recreate_reset", 10, 10, 0, owner, []refTx{fail, w(S, 10)}},
		{"drained_refund_first", 10, 10, 0, owner, []refTx{fail, w(O, 0, S, 5)}},
		{"drained_refund_last", 10, 10, 0, owner, []refTx{fail, w(S, 5, O, 0)}},
		{"drained_recreate_revert", 10, 10, 0, owner, []refTx{fail, w(S, 5, "r")}},
		{"drained_sign_recreate", 10, 10, 0, owner, []refTx{fail, signTx, w(S, 5)}},
	}
	nets := []struct {
		name string
		cfg  *params.ChainConfig
		num  int64
	}{
		{"50", params.XDCMainnetChainConfig, 30_000_000},
		{"50", params.XDCMainnetChainConfig, 40_000_000},
		{"50", params.XDCMainnetChainConfig, 80_000_000},
		{"50", params.XDCMainnetChainConfig, 110_000_000},
		{"51", params.TestnetChainConfig, 40_000_000},
		{"51", params.TestnetChainConfig, 85_000_000},
		{"551", params.DevnetChainConfig, 10_000},
		{"551", params.DevnetChainConfig, 2_000_000}, {"51", params.TestnetChainConfig, 70_000_000},
	}
	for _, n := range nets {
		for _, c := range scs {
			gas, end := runReference(t, n.cfg, n.num, c.bal, c.fee, c.own, sender, token, c.issuer, code, S, O, func(sdb *state.StateDB, apply func(i int, to common.Address, data []byte) uint64) []string {
				var out []string
				for i, x := range c.txs {
					out = append(out, func() (s string) {
						defer func() {
							if e := recover(); e != nil {
								s = "panic"
							}
						}()
						return fmt.Sprint(apply(i, x.to, x.data))
					}())
				}
				return out
			})
			fmt.Printf("REF %s %d %s %s %s\n", n.name, n.num, c.name, strings.Join(gas, ","), end)
		}
	}
}

func runReference(t *testing.T, cfg *params.ChainConfig, num, bal, fee, own int64, sender, token, issuer common.Address, code []byte, S, O common.Hash, f func(*state.StateDB, func(int, common.Address, []byte) uint64) []string) ([]string, string) {
	key, _ := crypto.HexToECDSA(replayTestKey)
	db := rawdb.NewMemoryDatabase()
	gspec := &Genesis{Config: replayTestConfig(), Alloc: types.GenesisAlloc{}}
	chain, err := NewBlockChain(db, nil, gspec, ethash.NewFaker(), vm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer chain.Stop()
	sdb, err := chain.State()
	if err != nil {
		t.Fatal(err)
	}
	capacity, _ := new(big.Int).SetString("1000000000000000000000", 10)
	sdb.CreateAccount(token)
	sdb.SetNonce(token, 1, 0)
	sdb.SetCode(token, code)
	sdb.AddBalance(sender, capacity, 0)
	sdb.AddBalance(cfg.TRC21IssuerSMC, capacity, 0)
	sdb.SetState(token, S, word(bal))
	sdb.SetState(token, O, word(own))
	sdb.SetState(token, state.GetLocSimpleVariable(state.SlotTRC21Token["minFee"]), word(fee))
	sdb.SetState(token, state.GetLocSimpleVariable(state.SlotTRC21Token["issuer"]), common.BytesToHash(issuer.Bytes()))
	issuerSMC := cfg.TRC21IssuerSMC
	list := common.BigToHash(big.NewInt(1))
	sdb.SetState(issuerSMC, list, word(1))
	sdb.SetState(issuerSMC, state.GetLocDynamicArrAtElement(list, 0, 1), token.Hash())
	sdb.SetState(issuerSMC, common.BigToHash(state.GetLocMappingAtKey(token.Hash(), state.SlotTRC21Issuer["tokensState"])), common.BigToHash(capacity))
	root, err := sdb.Commit(0, true)
	if err != nil {
		t.Fatal(err)
	}
	sdb, err = state.NewWithChainConfig(root, sdb.Database(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	number := big.NewInt(num)
	header := &types.Header{Number: number, Difficulty: big.NewInt(1), GasLimit: 50_000_000, Time: 1_900_000_002}
	price := big.NewInt(12_500_000_000)
	if cfg.IsEIP1559(number) {
		price = params.BaseFeeForBlock(cfg, number)
		header.BaseFee = new(big.Int).Set(price)
	}
	author := common.HexToAddress("0xcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcb")
	evm := vm.NewEVM(NewEVMBlockContext(header, chain, &author), sdb, nil, cfg, vm.Config{})
	signer := types.MakeSigner(cfg, number)
	gp := new(GasPool).AddGas(50_000_000)
	var used uint64
	tokensFee := sdb.GetTRC21FeeCapacityFromState()
	updated, total := map[common.Address]*big.Int{}, new(big.Int)
	out := f(sdb, func(i int, to common.Address, data []byte) uint64 {
		tx, err := types.SignTx(types.NewTx(&types.LegacyTx{Nonce: sdb.GetNonce(sender), To: &to, Value: new(big.Int), Gas: 200_000, GasPrice: price, Data: data}), signer, key)
		if err != nil {
			t.Fatal(err)
		}
		balanceFee := tokensFee[to]
		msg, err := TransactionToMessage(tx, signer, balanceFee, number, header.BaseFee, cfg)
		if err != nil {
			t.Fatal(err)
		}
		sdb.SetTxContext(tx.Hash(), i)
		_, gas, feeUsed, err := ApplyTransactionWithEVM(msg, gp, sdb, number, common.Hash{}, tx, &used, evm, balanceFee)
		if err != nil {
			t.Fatalf("%d: %v", num, err)
		}
		if feeUsed {
			paid := params.GetGasFee(uint64(num), gas, cfg)
			tokensFee[to] = new(big.Int).Sub(tokensFee[to], paid)
			updated[to] = tokensFee[to]
			total.Add(total, paid)
		}
		return gas
	})
	S1, O1 := sdb.GetState(token, S).Big(), sdb.GetState(token, O).Big()
	if out[len(out)-1] == "panic" {
		return out, fmt.Sprintf("%v %v -", S1, O1)
	}
	sdb.UpdateTRC21Fee(updated, total)
	return out, fmt.Sprintf("%v %v %x", S1, O1, sdb.IntermediateRoot(true))
}

func word(v int64) common.Hash {
	if v < 0 {
		return common.MaxHash
	}
	return common.BigToHash(big.NewInt(v))
}
