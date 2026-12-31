// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.
//
// The go-ethereum library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The go-ethereum library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the go-ethereum library. If not, see <http://www.gnu.org/licenses/>.
package core

import (
	"crypto/ecdsa"
	"errors"
	"math/big"
	"math/rand"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/accountsecurity"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/core/vm/program"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

const (
	limDay   = 24 * 60 * 60
	limStart = 1_800_000_000
)

var (
	limSystem  = accountsecurity.Address
	limNoCode  = common.HexToAddress("0xe0a1")   // without code
	limCreator = common.HexToAddress("0xc0de01") // CREATEs with its call value argument
	limCaller  = common.HexToAddress("0xc0de02") // CALLs with value from calldata
	limBoom    = common.HexToAddress("0xc0de03") // SELFDESTRUCTs to calldata
	limProxy   = common.HexToAddress("0xc0de04") // DELEGATECALLs the system contract
	limReverts = common.HexToAddress("0xc0de05") // like limCaller, then reverts

	limProxyCall = common.HexToAddress("0xc0de06") // CALLs the system contract with its calldata

	victimKey, _   = crypto.HexToECDSA("8a1f9a8f95be41cd7ccb6168179afb4504aefe388d1e14474d32c45c72ce7b7a")
	saviorKey, _   = crypto.HexToECDSA("49a7b37aa6f6645917e7b807e9d1c00d4fa71f18343b0d4122a4d2df64dd6fee")
	thiefKey, _    = crypto.HexToECDSA("45a915e4d060149eb4365960e6a7a45f334393093061116b197e3240065ff2d8")
	guardianKey, _ = crypto.HexToECDSA("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291")
	guardian       = crypto.PubkeyToAddress(guardianKey.PublicKey)
	victim         = crypto.PubkeyToAddress(victimKey.PublicKey)
	savior         = crypto.PubkeyToAddress(saviorKey.PublicKey)
	thief          = crypto.PubkeyToAddress(thiefKey.PublicKey)
	safe           = common.HexToAddress("0x5afe")
)

func limConfig() *params.ChainConfig {
	cfg := balChainConfig()
	cfg.BogotaTime = new(uint64)
	cfg.AccountLimitsTime = new(uint64)
	return cfg
}

func ether(milli int64) *big.Int {
	return new(big.Int).Mul(big.NewInt(milli), big.NewInt(1e15))
}

func pack(sig string, args ...any) []byte {
	out := crypto.Keccak256([]byte(sig))[:4]
	for _, arg := range args {
		switch v := arg.(type) {
		case common.Address:
			out = append(out, common.LeftPadBytes(v[:], 32)...)
		case *big.Int:
			out = append(out, common.BigToHash(v).Bytes()...)
		case int:
			out = append(out, common.BigToHash(big.NewInt(int64(v))).Bytes()...)
		case common.Hash:
			out = append(out, v[:]...)
		default:
			panic("unsupported argument")
		}
	}
	return out
}

// limAlloc returns funded accounts, the victim having a savior and a guardian, and helper contracts. limCaller expects (address to, uint256
// value) without a selector, limCreator (uint256 value), limBoom (address to).
func limAlloc() types.GenesisAlloc {
	transfer := func() *program.Program {
		p := program.New().Push(0).Push(0).Push(0).Push(0)
		p.Push(32).Op(vm.CALLDATALOAD).Push(0).Op(vm.CALLDATALOAD)
		return p.Op(vm.GAS, vm.CALL)
	}
	ok := transfer() // revert unless the transfer succeeded
	ok.Op(vm.ISZERO)
	dest := ok.Size() + 4 // PUSH1 dest JUMPI STOP
	ok.Push(dest).Op(vm.JUMPI, vm.STOP, vm.JUMPDEST).Push(0).Push(0).Op(vm.REVERT)

	proxy := program.New().Op(vm.CALLDATASIZE).Push(0).Push(0).Op(vm.CALLDATACOPY)
	proxy.Push(0).Push(0).Op(vm.CALLDATASIZE).Push(0).Push(limSystem).Op(vm.GAS, vm.DELEGATECALL).Push(0).Op(vm.SSTORE)

	forward := program.New().Op(vm.CALLDATASIZE).Push(0).Push(0).Op(vm.CALLDATACOPY)
	forward.Push(0).Push(0).Op(vm.CALLDATASIZE).Push(0).Push(0).Push(limSystem).Op(vm.GAS, vm.CALL).Push(0).Op(vm.SSTORE)

	return types.GenesisAlloc{
		limProxyCall: {Nonce: 1, Code: forward.Bytes()},
		limSystem: {Nonce: 1, Code: accountsecurity.Code, Storage: map[common.Hash]common.Hash{
			accountsecurity.SaviorSlot(victim):   common.BytesToHash(savior[:]),
			accountsecurity.GuardianSlot(victim): common.BytesToHash(guardian[:]),
		}},
		limCaller:  {Nonce: 1, Code: ok.Bytes()},
		limReverts: {Nonce: 1, Code: transfer().Push(0).Push(0).Op(vm.REVERT).Bytes()},
		limCreator: {Nonce: 1, Code: program.New().Push(0).Push(0).Push(0).Op(vm.CALLDATALOAD, vm.CREATE).Push(0).Op(vm.SSTORE).Bytes()},
		limBoom:    {Nonce: 1, Code: program.New().Push(0).Op(vm.CALLDATALOAD, vm.SELFDESTRUCT).Bytes()},
		limProxy:   {Nonce: 1, Code: proxy.Bytes()},
		victim:     {Balance: ether(100_000)},
		savior:     {Balance: ether(10_000)},
		guardian:   {Balance: ether(10_000)},
		thief:      {Balance: ether(10_000)},
	}
}

type limEnv struct {
	t   *testing.T
	cfg *params.ChainConfig
	db  *state.StateDB
	now uint64
}

func newLimEnv(t *testing.T) *limEnv {
	return &limEnv{t: t, cfg: limConfig(), db: mkCommittedState(t, limAlloc()), now: limStart}
}

// newBareLimEnv is newLimEnv without a savior.
func newBareLimEnv(t *testing.T) *limEnv {
	e := newLimEnv(t)
	e.db.SetState(limSystem, accountsecurity.SaviorSlot(victim), common.Hash{})
	e.db.Finalise(e.cfg.Rules(common.Big1, true, e.now))
	return e
}

type limTx struct {
	to    *common.Address
	value *big.Int
	data  []byte
	gas   uint64
	tip   int64 // gwei
	auths []types.SetCodeAuthorization
}

// try applies a transaction at a base fee of one gwei. The error is only set if
// the transaction is invalid, in which case the state is unchanged.
func (e *limEnv) try(key *ecdsa.PrivateKey, tx limTx) (*ExecutionResult, error) {
	e.t.Helper()
	if tx.gas == 0 {
		tx.gas = 1_500_000
	}
	if tx.value == nil {
		tx.value = new(big.Int)
	}
	var (
		from  = crypto.PubkeyToAddress(key.PublicKey)
		price = big.NewInt((1 + tx.tip) * params.GWei)
		tip   = big.NewInt(tx.tip * params.GWei)
		data  types.TxData
	)
	if tx.auths != nil {
		data = &types.SetCodeTx{
			ChainID: uint256.MustFromBig(e.cfg.ChainID), Nonce: e.db.GetNonce(from), To: *tx.to, Value: uint256.MustFromBig(tx.value),
			Gas: tx.gas, GasFeeCap: uint256.MustFromBig(price), GasTipCap: uint256.MustFromBig(tip), Data: tx.data, AuthList: tx.auths,
		}
	} else {
		data = &types.DynamicFeeTx{
			ChainID: e.cfg.ChainID, Nonce: e.db.GetNonce(from), To: tx.to, Value: tx.value,
			Gas: tx.gas, GasFeeCap: price, GasTipCap: tip, Data: tx.data,
		}
	}
	signer := types.LatestSigner(e.cfg)
	ctx := vm.BlockContext{
		CanTransfer: CanTransfer, Transfer: Transfer,
		GetHash:     func(uint64) common.Hash { return common.Hash{} },
		Coinbase:    common.HexToAddress("0xc01bba5e"),
		BlockNumber: big.NewInt(1), Time: e.now, Difficulty: new(big.Int), Random: new(common.Hash),
		BaseFee: big.NewInt(params.GWei), BlobBaseFee: big.NewInt(1), GasLimit: 60_000_000,
		CostPerStateByte: params.CostPerStateByte,
	}
	evm := vm.NewEVM(ctx, e.db, e.cfg, vm.Config{})
	msg, err := TransactionToMessage(types.MustSignNewTx(key, signer, data), signer, ctx.BaseFee)
	if err != nil {
		e.t.Fatal(err)
	}
	snapshot := e.db.Snapshot()
	res, err := ApplyMessage(evm, msg, NewGasPool(ctx.GasLimit))
	if err != nil {
		e.db.RevertToSnapshot(snapshot)
		return nil, err
	}
	e.db.Finalise(evm.GetRules())
	return res, nil
}

func (e *limEnv) ok(key *ecdsa.PrivateKey, tx limTx) *ExecutionResult {
	e.t.Helper()
	res, err := e.try(key, tx)
	if err != nil {
		e.t.Fatalf("transaction invalid: %v", err)
	}
	if res.Err != nil {
		e.t.Fatalf("transaction failed: %v %q", res.Err, res.Revert())
	}
	return res
}

func (e *limEnv) fails(key *ecdsa.PrivateKey, tx limTx, want error) {
	e.t.Helper()
	res, err := e.try(key, tx)
	if err != nil {
		e.t.Fatalf("transaction invalid: %v", err)
	}
	if !errors.Is(res.Err, want) {
		e.t.Fatalf("execution error %v, want %v", res.Err, want)
	}
}

func (e *limEnv) invalid(key *ecdsa.PrivateKey, tx limTx) {
	e.t.Helper()
	if _, err := e.try(key, tx); !errors.Is(err, ErrSpendingLimit) {
		e.t.Fatalf("validity error %v, want %v", err, ErrSpendingLimit)
	}
}

func (e *limEnv) system(sig string, args ...any) limTx {
	return limTx{to: &limSystem, data: pack(sig, args...), gas: 600_000}
}

func (e *limEnv) setLimit(milliEther int64, period int) {
	e.t.Helper()
	e.ok(victimKey, e.system("setSpendingLimit(uint256,uint64)", ether(milliEther), period))
}

func (e *limEnv) header() *accountsecurity.Header {
	h := accountsecurity.Load(e.db, victim, e.now)
	return &h
}

func (e *limEnv) balance(addr common.Address) *big.Int { return e.db.GetBalance(addr).ToBig() }

// delegate points the victim to code, in a transaction paid by the thief.
func (e *limEnv) delegate(code common.Address) {
	e.t.Helper()
	auth, err := types.SignSetCode(victimKey, types.SetCodeAuthorization{
		ChainID: *uint256.MustFromBig(e.cfg.ChainID), Address: code, Nonce: e.db.GetNonce(victim),
	})
	if err != nil {
		e.t.Fatal(err)
	}
	e.ok(thiefKey, limTx{to: &safe, auths: []types.SetCodeAuthorization{auth}})
	if got, ok := types.ParseDelegation(e.db.GetCode(victim)); !ok || got != code {
		e.t.Fatal("delegation not installed")
	}
}

func arg(vals ...any) []byte { return pack("", vals...)[4:] }

// TestLimitBindsEveryOutflow checks each way for ether to leave an account. All
// but the first are started by somebody else, who pays the fee.
func TestLimitBindsEveryOutflow(t *testing.T) {
	t.Run("transaction value", func(t *testing.T) {
		e := newLimEnv(t)
		e.setLimit(1000, limDay)
		e.fails(victimKey, limTx{to: &thief, value: ether(1001)}, vm.ErrSpendingLimitExceeded)
		e.ok(victimKey, limTx{to: &thief, value: ether(900)})
		e.fails(victimKey, limTx{to: &thief, value: ether(100)}, vm.ErrSpendingLimitExceeded)
		e.now += limDay / 2
		e.ok(victimKey, limTx{to: &thief, value: ether(490)})
	})
	t.Run("creation transaction", func(t *testing.T) {
		e := newLimEnv(t)
		e.setLimit(1000, limDay)
		nonce := e.db.GetNonce(victim)
		e.fails(victimKey, limTx{value: ether(1001)}, vm.ErrSpendingLimitExceeded)
		if e.db.GetNonce(victim) != nonce+1 {
			t.Fatal("failed creation did not use up the nonce")
		}
		e.ok(victimKey, limTx{value: ether(900)})
	})
	t.Run("CALL", func(t *testing.T) {
		e := newLimEnv(t)
		e.setLimit(1000, limDay)
		e.delegate(limCaller)
		e.fails(thiefKey, limTx{to: &victim, data: arg(thief, ether(1001))}, vm.ErrExecutionReverted)
		e.ok(thiefKey, limTx{to: &victim, data: arg(thief, ether(900))})
		e.fails(thiefKey, limTx{to: &victim, data: arg(thief, ether(101))}, vm.ErrExecutionReverted)
	})
	t.Run("CREATE", func(t *testing.T) {
		e := newLimEnv(t)
		e.setLimit(1000, limDay)
		e.delegate(limCreator)
		before, nonce := e.balance(victim), e.db.GetNonce(victim)
		e.ok(thiefKey, limTx{to: &victim, data: arg(ether(1001))})
		if e.db.GetNonce(victim) != nonce {
			t.Fatal("refused creation used up a nonce, unlike one with insufficient balance")
		}
		if e.db.GetState(victim, common.Hash{}) != (common.Hash{}) || e.balance(victim).Cmp(before) != 0 {
			t.Fatal("creation above the limit succeeded")
		}
		e.ok(thiefKey, limTx{to: &victim, data: arg(ether(900))})
		if e.db.GetState(victim, common.Hash{}) == (common.Hash{}) || e.balance(victim).Cmp(before) == 0 {
			t.Fatal("creation within the limit failed")
		}
	})
	t.Run("SELFDESTRUCT", func(t *testing.T) {
		e := newLimEnv(t)
		e.setLimit(1000, limDay)
		e.delegate(limBoom)
		before := e.balance(victim)
		e.fails(thiefKey, limTx{to: &victim, data: arg(thief)}, vm.ErrSpendingLimitExceeded)
		if e.balance(victim).Cmp(before) != 0 {
			t.Fatal("balance moved")
		}
	})
	t.Run("self transfer is exempt", func(t *testing.T) {
		e := newLimEnv(t)
		e.setLimit(1000, limDay)
		e.ok(victimKey, limTx{to: &victim, value: ether(50_000)})
	})
	t.Run("revert restores the allowance", func(t *testing.T) {
		e := newLimEnv(t)
		e.setLimit(1000, limDay)
		e.delegate(limReverts)
		e.now += 2 * limDay // forget the fees
		e.fails(thiefKey, limTx{to: &victim, data: arg(thief, ether(900))}, vm.ErrExecutionReverted)
		if h := e.header(); !h.Spent.IsZero() {
			t.Fatalf("reverted transfer counted: %v", &h.Spent)
		}
	})
}

// TestLimitCoversFees checks that a thief can't burn the balance as fees, and
// that the record matches the actual loss once unused gas was returned.
func TestLimitCoversFees(t *testing.T) {
	e := newLimEnv(t)
	e.setLimit(1000, limDay)
	e.now += 2 * limDay

	// 1.5m gas at 1001 gwei is 1.5 ether.
	e.invalid(victimKey, limTx{to: &thief, tip: 1000})

	before := e.balance(victim)
	e.ok(victimKey, limTx{to: &thief, value: ether(10), tip: 400})
	lost := new(big.Int).Sub(before, e.balance(victim))
	if h := e.header(); h.Spent.ToBig().Cmp(lost) != 0 {
		t.Fatalf("recorded %v, lost %v", &h.Spent, lost)
	}
}

// TestLimitSurvivesRedelegation is the EIP-7702 gap: an account-level policy is
// gone after redelegation, the protocol limit is not.
func TestLimitSurvivesRedelegation(t *testing.T) {
	drain := func(e *limEnv) *big.Int {
		before := e.balance(victim)
		e.delegate(limCaller)
		for _, amount := range []int64{99_000, 900, 90, 9} {
			e.try(thiefKey, limTx{to: &victim, data: arg(thief, ether(amount))})
		}
		return new(big.Int).Sub(before, e.balance(victim))
	}
	unprotected := drain(newLimEnv(t))
	e := newLimEnv(t)
	e.setLimit(1000, limDay)
	protected := drain(e)

	if unprotected.Cmp(ether(99_000)) < 0 {
		t.Fatalf("attack broken, only drained %v", unprotected)
	}
	if protected.Cmp(ether(1000)) > 0 {
		t.Fatalf("drained %v despite the limit", protected)
	}
}

func TestLimitChanges(t *testing.T) {
	e := newLimEnv(t)
	e.fails(victimKey, e.system("removeSpendingLimit()"), vm.ErrExecutionReverted)
	e.fails(victimKey, e.system("setSpendingLimit(uint256,uint64)", ether(1), 0), vm.ErrExecutionReverted)
	e.fails(victimKey, e.system("setSpendingLimit(uint256,uint64)", new(big.Int).Lsh(common.Big1, 88), 1), vm.ErrExecutionReverted)
	e.setLimit(1000, limDay)

	check := func(milli int64, period uint32, pending bool) {
		t.Helper()
		h := e.header()
		if h.Limit.Amount.ToBig().Cmp(ether(milli)) != 0 || h.Limit.Period != period || h.Pending != pending {
			t.Fatalf("limit %v per %d (pending %v), want %d per %d (%v)", &h.Limit.Amount, h.Limit.Period, h.Pending, milli, period, pending)
		}
	}
	// Weakening waits, for the exact delay.
	e.setLimit(5000, limDay)
	check(1000, limDay, true)
	e.now += accountsecurity.Delay - 1
	check(1000, limDay, true)
	e.now++
	check(5000, limDay, false)

	// Strengthening is immediate and cancels a scheduled weakening.
	e.setLimit(9000, limDay)
	check(5000, limDay, true)
	e.setLimit(2000, limDay)
	check(2000, limDay, false)
	e.now += 2 * accountsecurity.Delay
	check(2000, limDay, false)

	// The same amount over a shorter period is a weakening.
	e.setLimit(2000, limDay/2)
	check(2000, limDay, true)

	// Scheduling again restarts the delay.
	e.now += accountsecurity.Delay - 1
	e.ok(victimKey, e.system("removeSpendingLimit()"))
	e.now++
	check(2000, limDay, true)
	e.now += accountsecurity.Delay
	if h := e.header(); h.Limited {
		t.Fatal("limit not removed")
	}
	e.ok(victimKey, limTx{to: &safe, value: ether(50_000)})
}

// TestLimitNeedsSavior checks that no sequence of calls yields a limited account
// without a savior, whose funds a thief could lock up with a tiny limit.
func TestLimitNeedsSavior(t *testing.T) {
	var (
		e      = newBareLimEnv(t)
		limit  = e.system("setSpendingLimit(uint256,uint64)", ether(1000), limDay)
		remove = e.system("setCompromisedSavior(address)", common.Address{})
	)
	e.fails(victimKey, limit, vm.ErrExecutionReverted)
	e.ok(victimKey, e.system("setCompromisedSavior(address)", savior))
	e.fails(victimKey, limit, vm.ErrExecutionReverted)

	// The zero address cancels the first savior, and can't remove an active one,
	// with or without a limit.
	e.ok(victimKey, remove)
	if e.db.GetState(limSystem, accountsecurity.NextSaviorSlot(victim)) != (common.Hash{}) {
		t.Fatal("first savior not cancelled")
	}
	e.ok(victimKey, e.system("setCompromisedSavior(address)", savior))
	e.now += accountsecurity.Delay
	e.fails(victimKey, remove, vm.ErrExecutionReverted)

	// Not while a replacement is scheduled, only once it was cancelled.
	e.ok(victimKey, e.system("setCompromisedSavior(address)", thief))
	e.fails(victimKey, limit, vm.ErrExecutionReverted)
	e.ok(victimKey, e.system("setCompromisedSavior(address)", savior))
	e.ok(victimKey, limit)
	e.fails(victimKey, remove, vm.ErrExecutionReverted)

	// The hostage situation: the thief takes away the ability to pay fees.
	e.ok(victimKey, e.system("setSpendingLimit(uint256,uint64)", 1, 1))
	e.invalid(victimKey, limTx{to: &safe, gas: 40_000})
	e.ok(guardianKey, e.system("declareCompromisedFor(address)", victim))
	e.ok(saviorKey, e.system("saviorSweep(address,address,uint256)", victim, safe, ether(90_000)))
}

func TestCompromiseAndSweep(t *testing.T) {
	e := newBareLimEnv(t)

	// Without a savior a declaration would only destroy the funds.
	e.fails(victimKey, e.system("declareCompromised()"), vm.ErrExecutionReverted)
	e.ok(victimKey, e.system("setCompromisedSavior(address)", savior))
	e.fails(victimKey, e.system("declareCompromised()"), vm.ErrExecutionReverted)
	e.now += accountsecurity.Delay
	e.setLimit(1000, limDay)

	// The savior is powerless until then.
	sweep := e.system("saviorSweep(address,address,uint256)", victim, safe, ether(1))
	e.fails(saviorKey, sweep, vm.ErrExecutionReverted)

	// The thief schedules its own savior and an unlimited account. The victim
	// notices a second before both would become active.
	e.ok(victimKey, e.system("setCompromisedSavior(address)", thief))
	e.ok(victimKey, e.system("removeSpendingLimit()"))
	e.now += accountsecurity.Delay - 1
	e.ok(victimKey, e.system("declareCompromised()"))
	e.now += 10 * accountsecurity.Delay

	// Nothing leaves anymore, not even fees, and the state is final.
	e.invalid(victimKey, limTx{to: &safe, gas: 21_000})
	e.invalid(victimKey, e.system("declareCompromised()"))
	e.delegate(limCaller)
	e.fails(thiefKey, limTx{to: &victim, data: arg(thief, 1)}, vm.ErrExecutionReverted)
	e.delegate(limBoom)
	e.fails(thiefKey, limTx{to: &victim, data: arg(thief)}, vm.ErrSpendingLimitExceeded)

	e.delegate(limCreator)
	e.ok(thiefKey, limTx{to: &victim, data: arg(1)})
	if e.db.GetState(victim, common.Hash{}) != (common.Hash{}) {
		t.Fatal("compromised account funded a contract")
	}

	// Only the original savior sweeps, without any limit.
	e.fails(thiefKey, e.system("saviorSweep(address,address,uint256)", victim, thief, 1), vm.ErrExecutionReverted)
	balance := e.balance(victim)
	e.ok(saviorKey, sweep)
	e.ok(saviorKey, e.system("saviorSweep(address,address,uint256)", victim, safe, new(big.Int).Sub(new(big.Int).Lsh(common.Big1, 256), common.Big1)))
	if e.balance(victim).Sign() != 0 || e.balance(safe).Cmp(balance) != 0 {
		t.Fatalf("swept %v of %v", e.balance(safe), balance)
	}
}

// TestDeclareWithoutFees covers a thief who keeps the allowance at zero, so that
// the victim can't pay for a declaration. The guardian pays for its own, and the
// code of a delegated account can declare in a transaction paid by somebody else.
func TestDeclareWithoutFees(t *testing.T) {
	for _, sponsored := range []bool{false, true} {
		e := newLimEnv(t)
		e.setLimit(1000, limDay)
		if sponsored {
			e.delegate(limProxyCall)
		}
		// Leave less than the fee of a declaration, at one gwei per gas.
		rest := new(big.Int).SetUint64((params.LimitedSenderGas + params.TxGas + 50_000) * params.GWei)
		e.ok(victimKey, limTx{to: &thief, value: rest.Sub(e.header().Available().ToBig(), rest), gas: 40_000})
		e.invalid(victimKey, e.system("declareCompromised()"))

		if sponsored {
			e.ok(saviorKey, limTx{to: &victim, data: pack("declareCompromised()")})
		} else {
			e.fails(thiefKey, e.system("declareCompromisedFor(address)", victim), vm.ErrExecutionReverted)
			e.ok(guardianKey, e.system("declareCompromisedFor(address)", victim))
		}
		if !e.header().Compromised {
			t.Fatal("not compromised")
		}
	}
}

// TestSystemContractContexts checks that the contract only acts for its direct
// caller, and that code can't act on it from a read-only context.
func TestSystemContractContexts(t *testing.T) {
	e := newLimEnv(t)
	e.ok(thiefKey, limTx{to: &limProxy, data: pack("setSpendingLimit(uint256,uint64)", 1, 1)})
	if e.db.GetState(limProxy, common.Hash{}) != (common.Hash{}) {
		t.Fatal("delegatecall succeeded")
	}
	e.fails(thiefKey, limTx{to: &limSystem, value: common.Big1, data: pack("isCompromised(address)", victim)}, vm.ErrExecutionReverted)
	e.fails(thiefKey, limTx{to: &limSystem, data: []byte{1, 2, 3, 4}}, vm.ErrExecutionReverted)

	res := e.ok(thiefKey, limTx{to: &limSystem, data: pack("spendingLimitOf(address)", victim)})
	if len(res.ReturnData) != 128 {
		t.Fatalf("returned %d bytes", len(res.ReturnData))
	}
	evm := vm.NewEVM(vm.BlockContext{BlockNumber: big.NewInt(1), Time: e.now, Random: new(common.Hash), Difficulty: new(big.Int), CostPerStateByte: params.CostPerStateByte}, e.db, e.cfg, vm.Config{})
	if _, _, err := evm.StaticCall(victim, limSystem, pack("setSpendingLimit(uint256,uint64)", 1, 1), vm.NewGasBudget(1e6, 1e6)); err != vm.ErrWriteProtection {
		t.Fatalf("static mutation: %v", err)
	}
}

// TestLimitGas pins what users pay, relative to the same chain without the fork.
func TestLimitGas(t *testing.T) {
	measure := func(fork bool, limited bool, tx func(e *limEnv) (*ecdsa.PrivateKey, limTx)) uint64 {
		e := newLimEnv(t)
		if limited {
			e.setLimit(1000, limDay)
		}
		if !fork {
			e.cfg.AccountLimitsTime = nil
		}
		key, msg := tx(e)
		return e.ok(key, msg).UsedGas
	}
	plain := func(e *limEnv) (*ecdsa.PrivateKey, limTx) {
		return victimKey, limTx{to: &thief, value: ether(1)}
	}
	nested := func(e *limEnv) (*ecdsa.PrivateKey, limTx) {
		e.delegate(limCaller)
		return thiefKey, limTx{to: &victim, data: arg(savior, ether(1))}
	}
	for _, tc := range []struct {
		name             string
		tx               func(e *limEnv) (*ecdsa.PrivateKey, limTx)
		unlimited, limit uint64
	}{
		{"plain transfer", plain, 0, params.LimitedSenderGas},
		{"nested transfer", nested, 0, params.ColdStorageAccessAmsterdam + params.StorageWriteAmsterdam},
	} {
		base, unlimited, limited := measure(false, false, tc.tx), measure(true, false, tc.tx), measure(true, true, tc.tx)
		t.Logf("%s: before fork %d, not opted in %d, limited %d", tc.name, base, unlimited, limited)
		if unlimited-base != tc.unlimited || limited-base != tc.limit {
			t.Errorf("%s: extra gas %d and %d, want %d and %d", tc.name, unlimited-base, limited-base, tc.unlimited, tc.limit)
		}
	}
	// Since EIP-2780, the cost of a transfer depends on its value and recipient.
	fresh, delegated := common.HexToAddress("0xf4e5"), common.HexToAddress("0xde1e")
	for _, tc := range []struct {
		name  string
		to    common.Address
		value *big.Int
	}{
		{"existing account", thief, common.Big1},
		{"no value", thief, common.Big0},
		{"to itself", victim, common.Big1},
		{"new account", fresh, common.Big1},
		{"delegated account", delegated, common.Big1},
	} {
		tx := func(e *limEnv) (*ecdsa.PrivateKey, limTx) {
			e.db.SetCode(delegated, types.AddressToEIP7702Delegation(limNoCode), 0)
			e.db.Finalise(e.cfg.Rules(common.Big1, true, e.now))
			return victimKey, limTx{to: &tc.to, value: tc.value}
		}
		base, unlimited, limited := measure(false, false, tx), measure(true, false, tx), measure(true, true, tx)
		t.Logf("%s: without %d, not opted in %d, limited %d", tc.name, base, unlimited, limited)
		if unlimited != base || limited-base != params.LimitedSenderGas {
			t.Errorf("%s: extra gas %d and %d", tc.name, unlimited-base, limited-base)
		}
	}
	e := newBareLimEnv(t)
	t.Logf("setCompromisedSavior: %d", e.ok(victimKey, e.system("setCompromisedSavior(address)", savior)).UsedGas)
	e.db.SetState(limSystem, accountsecurity.GuardianSlot(victim), common.Hash{})
	e.db.Finalise(e.cfg.Rules(common.Big1, true, e.now))
	t.Logf("setGuardian: %d", e.ok(victimKey, e.system("setGuardian(address)", guardian)).UsedGas)
	e.now += accountsecurity.Delay
	t.Logf("setSpendingLimit: %d", e.ok(victimKey, e.system("setSpendingLimit(uint256,uint64)", ether(1000), limDay)).UsedGas)
	t.Logf("declareCompromised: %d", e.ok(victimKey, e.system("declareCompromised()")).UsedGas)
	t.Logf("saviorSweep: %d", e.ok(saviorKey, e.system("saviorSweep(address,address,uint256)", victim, thief, 1)).UsedGas)
}

// TestLimitsInactiveBeforeFork checks that the address is an ordinary contract,
// and records are ignored, until the fork.
func TestLimitsInactiveBeforeFork(t *testing.T) {
	e := newLimEnv(t)
	e.setLimit(1000, limDay)
	at := e.now + 100
	e.cfg.AccountLimitsTime = &at
	e.ok(victimKey, limTx{to: &thief, value: ether(2000)})
	if res, err := e.try(victimKey, e.system("isCompromised(address)", victim)); err != nil || res.Err == nil {
		t.Fatalf("system contract active: %v %v", res, err)
	}
	e.now = at
	e.fails(victimKey, limTx{to: &thief, value: ether(2000)}, vm.ErrSpendingLimitExceeded)
}

// TestThiefFuzz gives the primary key to a random attacker for less than the
// weakening delay. Whatever it does, the loss has to stay within the bound.
func TestThiefFuzz(t *testing.T) {
	const runs, steps = 60, 80
	var worst float64
	for seed := int64(0); seed < runs; seed++ {
		e := newLimEnv(t)
		e.setLimit(1000, limDay)
		var (
			rng   = rand.New(rand.NewSource(seed))
			start = e.now
			begin = e.balance(victim)
			codes = []common.Address{limCaller, limCreator, limBoom, limReverts, limProxy}
			full  = e.header().Available().ToBig()
		)
		e.delegate(limCaller)
		for i := 0; i < steps; i++ {
			e.now += uint64(rng.Intn(limDay / 4))
			if e.now >= start+accountsecurity.Delay {
				break
			}
			amount := new(big.Int).Rand(rng, ether(1300))
			if rng.Intn(2) == 0 { // aim for exactly what is left
				amount = e.header().Available().ToBig()
			}
			switch rng.Intn(10) {
			case 0, 1:
				e.try(victimKey, limTx{to: &thief, value: amount, gas: 40_000 + uint64(rng.Intn(1_000_000)), tip: rng.Int63n(2000)})
			case 2:
				e.try(victimKey, limTx{value: amount, gas: 400_000})
			case 3:
				e.try(victimKey, e.system("setSpendingLimit(uint256,uint64)", ether(rng.Int63n(3000)+500), rng.Intn(2*limDay)+limDay/2))
			case 4:
				e.try(victimKey, e.system([]string{"removeSpendingLimit()", "declareCompromised()"}[rng.Intn(20)/19]))
			case 5:
				e.try(victimKey, e.system([]string{"setCompromisedSavior(address)", "setGuardian(address)"}[rng.Intn(2)], []common.Address{thief, {}}[rng.Intn(2)]))
			case 6:
				e.delegate(codes[rng.Intn(len(codes))])
			default:
				data := arg(thief, amount)
				if code, _ := types.ParseDelegation(e.db.GetCode(victim)); code == limCreator {
					data = arg(amount)
				}
				e.try(thiefKey, limTx{to: &victim, data: data})
			}
			elapsed := new(big.Int).SetUint64(e.now - start)
			bound := elapsed.Mul(elapsed, ether(1000))
			bound.Div(bound, big.NewInt(limDay)).Add(bound, full)
			lost := new(big.Int).Sub(begin, e.balance(victim))
			if lost.Cmp(bound) > 0 {
				t.Fatalf("seed %d step %d: lost %v, bound %v", seed, i, lost, bound)
			}
			ratio, _ := new(big.Rat).SetFrac(lost, bound).Float64()
			worst = max(worst, ratio)
		}
		// Whatever the thief did, the guardian can still end it, and the savior is
		// the original one.
		if !e.header().Compromised {
			e.now = min(e.now, start+accountsecurity.Delay-1)
			e.ok(guardianKey, e.system("declareCompromisedFor(address)", victim))
		}
		e.ok(saviorKey, e.system("saviorSweep(address,address,uint256)", victim, safe, 1))
	}
	t.Logf("highest share of the bound reached: %.4f", worst)
	if worst < 0.5 {
		t.Error("attacker too weak to test the bound")
	}
}

// TestLimitsParallelExecution builds a block mixing restricted and unrestricted
// accounts, which has to give the same result when executed from its access list.
func TestLimitsParallelExecution(t *testing.T) {
	alloc := limAlloc()
	h := accountsecurity.Header{}
	h.SetLimit(&accountsecurity.Limit{Amount: *uint256.MustFromBig(ether(1000)), Period: limDay}, 0)
	alloc[limSystem] = types.Account{Nonce: 1, Code: accountsecurity.Code, Balance: new(big.Int), Storage: map[common.Hash]common.Hash{
		accountsecurity.HeaderSlot(victim): h.Encode(),
		accountsecurity.SaviorSlot(victim): common.BytesToHash(savior[:]),
	}}
	for addr, account := range alloc {
		if account.Balance == nil {
			account.Balance = new(big.Int)
			alloc[addr] = account
		}
	}
	env := newBALTestEnv(alloc)
	env.cfg.BogotaTime, env.cfg.AccountLimitsTime = new(uint64), new(uint64)
	env.signer = types.LatestSigner(env.cfg)

	accessList, receipts := env.run(t, func(g *BlockGen) {
		send := func(key *ecdsa.PrivateKey, to common.Address, value *big.Int, gas uint64, data []byte) {
			from := crypto.PubkeyToAddress(key.PublicKey)
			g.AddTx(types.MustSignNewTx(key, env.signer, &types.DynamicFeeTx{
				ChainID: env.cfg.ChainID, Nonce: g.TxNonce(from), To: &to, Value: value, Gas: gas, Data: data,
				GasFeeCap: big.NewInt(10 * params.GWei), GasTipCap: big.NewInt(params.GWei),
			}))
		}
		send(victimKey, thief, ether(600), 60_000, nil)
		send(thiefKey, savior, ether(5000), 60_000, nil)
		send(victimKey, thief, ether(600), 60_000, nil) // over the limit
		send(victimKey, limSystem, new(big.Int), 600_000, pack("declareCompromised()"))
		send(saviorKey, limSystem, new(big.Int), 600_000, pack("saviorSweep(address,address,uint256)", victim, safe, ether(7)))
	})
	for i, want := range []uint64{1, 1, 0, 1, 1} {
		if receipts[i].Status != want {
			t.Errorf("transaction %d: status %d, want %d", i, receipts[i].Status, want)
		}
	}
	for _, account := range *accessList {
		if common.Address(account.Address) == limSystem {
			t.Logf("system contract in the access list: %d slots read, %d written", len(account.StorageReads), len(account.StorageChanges))
		}
	}
}

// TestLimitUnpaidReadNeedsGas checks that the free lookup for accounts without a limit
// can't be had with a call that runs out of gas before paying for the transfer.
func TestLimitUnpaidReadNeedsGas(t *testing.T) {
	for _, tc := range []struct {
		gas  uint64
		read bool
	}{{params.CallValueTransferAmsterdam, false}, {60_000, true}} {
		alloc := limAlloc()
		for addr, account := range alloc {
			if account.Balance == nil {
				account.Balance = new(big.Int)
				alloc[addr] = account
			}
		}
		inner, outer := common.HexToAddress("0xaa01"), common.HexToAddress("0xaa02")
		alloc[inner] = types.Account{Balance: big.NewInt(10), Code: program.New().Call(uint256.NewInt(0), thief, 1, 0, 0, 0, 0).Bytes()}
		alloc[outer] = types.Account{Balance: new(big.Int), Code: program.New().Call(uint256.NewInt(tc.gas), inner, 0, 0, 0, 0, 0).Bytes()}
		env := newBALTestEnv(alloc)
		env.cfg.BogotaTime, env.cfg.AccountLimitsTime = new(uint64), new(uint64)
		env.signer = types.LatestSigner(env.cfg)
		accessList, _ := env.run(t, func(g *BlockGen) {
			g.AddTx(types.MustSignNewTx(env.key, env.signer, &types.DynamicFeeTx{
				ChainID: env.cfg.ChainID, To: &outer, Gas: 200_000, GasFeeCap: big.NewInt(10 * params.GWei), GasTipCap: big.NewInt(1),
			}))
		})
		want := 1 // the transaction sender
		if tc.read {
			want++
		}
		got := 0
		for _, account := range *accessList {
			if common.Address(account.Address) == limSystem {
				got = len(account.StorageReads)
			}
		}
		if got != want {
			t.Errorf("gas %d: %d slots read, want %d", tc.gas, got, want)
		}
	}
}

// TestLimitAccessListPending checks that both slots read to resolve a matured
// change are listed, though the change itself removes the reference to one.
func TestLimitAccessListPending(t *testing.T) {
	h := accountsecurity.Header{Pending: true}
	h.SetLimit(&accountsecurity.Limit{Amount: *uint256.MustFromBig(ether(1000)), Period: limDay}, 0)
	p := accountsecurity.PendingLimit{Limit: &accountsecurity.Limit{Amount: *uint256.MustFromBig(ether(2000)), Period: limDay}}
	env := newBALTestEnv(types.GenesisAlloc{
		limSystem: {Nonce: 1, Code: accountsecurity.Code, Balance: new(big.Int), Storage: map[common.Hash]common.Hash{
			accountsecurity.HeaderSlot(senderAddr):  h.Encode(),
			accountsecurity.PendingSlot(senderAddr): p.Encode(),
		}},
	})
	env.cfg.BogotaTime, env.cfg.AccountLimitsTime = new(uint64), new(uint64)
	env.signer = types.LatestSigner(env.cfg)
	accessList, _ := env.run(t, func(g *BlockGen) {
		g.AddTx(types.MustSignNewTx(env.key, env.signer, &types.DynamicFeeTx{
			ChainID: env.cfg.ChainID, To: &safe, Gas: 60_000, GasFeeCap: big.NewInt(10 * params.GWei), GasTipCap: big.NewInt(1),
		}))
	})
	for _, account := range *accessList {
		if common.Address(account.Address) == limSystem {
			if len(account.StorageReads) != 1 || len(account.StorageChanges) != 1 {
				t.Fatalf("%d reads and %d changes listed", len(account.StorageReads), len(account.StorageChanges))
			}
			return
		}
	}
	t.Fatal("system contract not listed")
}

// TestLimitSmartAccount runs the whole lifecycle for a contract account, which
// has no key: it configures itself through its own calls, and others pay the fees.
func TestLimitSmartAccount(t *testing.T) {
	// The wallet executes (address to, uint256 value, bytes data) for anyone,
	// like one whose authorization was broken, and reverts if the call fails.
	p := program.New().Push(64).Op(vm.CALLDATASIZE, vm.SUB).Push(64).Push(0).Op(vm.CALLDATACOPY)
	p.Push(0).Push(0).Push(64).Op(vm.CALLDATASIZE, vm.SUB).Push(0).Push(32).Op(vm.CALLDATALOAD).Push(0).Op(vm.CALLDATALOAD, vm.GAS, vm.CALL, vm.ISZERO)
	p.Push(p.Size()+4).Op(vm.JUMPI, vm.STOP, vm.JUMPDEST).Push(0).Push(0).Op(vm.REVERT)

	var (
		e      = newLimEnv(t)
		wallet = common.HexToAddress("0x3a11e7")
	)
	e.db.CreateAccount(wallet)
	e.db.SetNonce(wallet, 1, 0)
	e.db.SetCode(wallet, p.Bytes(), 0)
	e.db.AddBalance(wallet, uint256.MustFromBig(ether(100_000)), 0)
	e.db.Finalise(e.cfg.Rules(common.Big1, true, e.now))

	exec := func(to common.Address, value *big.Int, data []byte) limTx {
		return limTx{to: &wallet, data: append(arg(to, value), data...)}
	}
	system := func(sig string, args ...any) limTx { return exec(limSystem, new(big.Int), pack(sig, args...)) }

	// It opted in when it was created, see TestContractOptsInWhenCreated.
	e.db.SetState(limSystem, accountsecurity.SaviorSlot(wallet), common.BytesToHash(savior[:]))
	e.db.SetState(limSystem, accountsecurity.GuardianSlot(wallet), common.BytesToHash(guardian[:]))
	e.db.Finalise(e.cfg.Rules(common.Big1, true, e.now))
	e.ok(thiefKey, system("setSpendingLimit(uint256,uint64)", ether(1000), limDay))
	if e.header().Limited {
		t.Fatal("limit applied to another account")
	}
	e.ok(thiefKey, exec(thief, ether(900), nil))
	e.fails(thiefKey, exec(thief, ether(101), nil), vm.ErrExecutionReverted)
	e.ok(thiefKey, exec(thief, ether(100), nil)) // others paid the fees

	// With nothing left to spend, it can still pull the kill switch.
	e.ok(thiefKey, system("declareCompromised()"))
	e.now += limDay
	e.fails(thiefKey, exec(thief, common.Big1, nil), vm.ErrExecutionReverted)
	e.ok(saviorKey, e.system("saviorSweep(address,address,uint256)", wallet, safe, ether(99_000)))
	if e.balance(wallet).Sign() != 0 {
		t.Fatal("funds left")
	}
}
