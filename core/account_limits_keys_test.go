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
	"bytes"
	"crypto/ecdsa"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/accountsecurity"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/core/vm/program"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

// TestThiefDisablesKey covers a thief who turns off the stolen key with EIP-7851.
// The owner can no longer declare the account compromised, so without a guardian
// the timelock would run out with nobody able to react.
func TestThiefDisablesKey(t *testing.T) {
	e := newLimEnv(t)
	e.setLimit(1000, limDay)

	// Without calldata, the wallet of the thief delegates the account to itself with
	// SETSELFDELEGATE. Otherwise it calls (address to, uint256 value, bytes data).
	wallet := common.HexToAddress("0xc0de10")
	p := program.New().Op(vm.CALLDATASIZE)
	call := p.Size() + 3 + 4 + 1 // PUSH1 call JUMPI, PUSH3 wallet, SETSELFDELEGATE
	p.Push(call).Op(vm.JUMPI).Push(wallet).Op(vm.SETSELFDELEGATE)
	if p.Size() != call {
		t.Fatalf("jump target %d, want %d", p.Size(), call)
	}
	p.Op(vm.JUMPDEST).Push(64).Op(vm.CALLDATASIZE, vm.SUB).Push(64).Push(0).Op(vm.CALLDATACOPY)
	p.Push(0).Push(0).Push(64).Op(vm.CALLDATASIZE, vm.SUB).Push(0)
	p.Push(32).Op(vm.CALLDATALOAD).Push(0).Op(vm.CALLDATALOAD, vm.GAS, vm.CALL, vm.ISZERO)
	fail := p.Size() + 4
	p.Push(fail).Op(vm.JUMPI, vm.STOP, vm.JUMPDEST).Push(0).Push(0).Op(vm.REVERT)
	e.db.SetCode(wallet, p.Bytes(), 0)
	e.db.Finalise(e.cfg.Rules(common.Big1, true, e.now))

	// The thief pays for everything with an account of its own, so that the limit of
	// the victim is not in the way.
	auth, err := types.SignSetCode(victimKey, types.SetCodeAuthorization{
		ChainID: *uint256.MustFromBig(e.cfg.ChainID), Address: wallet, Nonce: e.db.GetNonce(victim),
	})
	if err != nil {
		t.Fatal(err)
	}
	e.ok(thiefKey, limTx{to: &victim, auths: []types.SetCodeAuthorization{auth}})
	if code := e.db.GetCode(victim); common.Bytes2Hex(code) != common.Bytes2Hex(types.AddressToEIP7851Delegation(wallet)) {
		t.Fatalf("key still enabled: %x", code)
	}
	e.ok(thiefKey, limTx{to: &victim, data: append(arg(limSystem, 0), pack("removeSpendingLimit()")...)})

	// The owner notices at once, but the key has no say anymore. The savior can't
	// act before a declaration.
	if _, err := e.try(victimKey, e.system("declareCompromised()")); err == nil {
		t.Fatal("transaction of a disabled key is valid")
	}
	e.fails(saviorKey, e.system("saviorSweep(address,address,uint256)", victim, safe, 1), vm.ErrExecutionReverted)

	// The limit holds until the timelock ends.
	balance := e.balance(victim)
	everything := limTx{to: &victim, data: arg(thief, balance)}
	e.fails(thiefKey, everything, vm.ErrExecutionReverted)

	t.Run("no reaction", func(t *testing.T) {
		snapshot, now := e.db.Copy(), e.now
		defer func() { e.db, e.now = snapshot, now }()
		e.now += accountsecurity.Delay
		e.ok(thiefKey, everything)
		if e.balance(victim).Sign() != 0 {
			t.Fatalf("%v left", e.balance(victim))
		}
	})
	t.Run("guardian", func(t *testing.T) {
		// The guardian has until the last second. This wallet can't even try to
		// replace it, as it stores no approval, and it would take as long anyway.
		e.fails(thiefKey, limTx{to: &victim, data: append(arg(limSystem, 0), pack("setGuardian(address)", thief)...)}, vm.ErrExecutionReverted)
		e.now += accountsecurity.Delay - 1
		e.ok(guardianKey, e.system("declareCompromisedFor(address)", victim))
		e.now += 10 * accountsecurity.Delay
		e.fails(thiefKey, everything, vm.ErrExecutionReverted)
		e.ok(saviorKey, e.system("saviorSweep(address,address,uint256)", victim, safe, balance))
		if e.balance(victim).Sign() != 0 || e.balance(safe).Cmp(balance) != 0 {
			t.Fatalf("rescued %v of %v", e.balance(safe), balance)
		}
	})
}

func TestGuardian(t *testing.T) {
	var (
		e       = newLimEnv(t)
		limit   = e.system("setSpendingLimit(uint256,uint64)", ether(1000), limDay)
		remove  = e.system("setGuardian(address)", common.Address{})
		declare = e.system("declareCompromisedFor(address)", victim)
	)
	// A first limit is refused while a change of the guardian is scheduled.
	e.withoutGuardian()
	e.fails(guardianKey, declare, vm.ErrExecutionReverted)
	e.fails(victimKey, e.system("setGuardian(address)", victim), vm.ErrExecutionReverted)
	e.ok(victimKey, e.system("setGuardian(address)", guardian))
	e.now += accountsecurity.Delay - 1
	e.fails(victimKey, limit, vm.ErrExecutionReverted)
	e.fails(guardianKey, declare, vm.ErrExecutionReverted)
	e.now++
	e.ok(victimKey, remove)
	e.fails(victimKey, limit, vm.ErrExecutionReverted)
	e.ok(victimKey, e.system("setGuardian(address)", guardian))
	e.ok(victimKey, limit)
	e.ok(victimKey, remove) // it is optional, also with a limit

	view := func(sig string) []byte { return e.ok(thiefKey, e.system(sig, victim)).ReturnData }
	if got := view("guardianOf(address)"); common.BytesToAddress(got) != guardian {
		t.Fatalf("guardian %x", got)
	}
	e.ok(victimKey, e.system("setGuardian(address)", safe))
	want := arg(1, safe, int(e.now+accountsecurity.Delay))
	if got := view("pendingGuardianOf(address)"); !bytes.Equal(got, want) {
		t.Fatalf("scheduled guardian %x, want %x", got, want)
	}

	// The guardian can declare, and nothing else.
	e.fails(guardianKey, e.system("saviorSweep(address,address,uint256)", victim, guardian, 1), vm.ErrExecutionReverted)
	for _, key := range []*ecdsa.PrivateKey{thiefKey, saviorKey, victimKey} {
		e.fails(key, declare, vm.ErrExecutionReverted)
	}
	e.ok(guardianKey, declare)
	e.fails(guardianKey, declare, vm.ErrExecutionReverted)
	e.fails(guardianKey, e.system("saviorSweep(address,address,uint256)", victim, guardian, 1), vm.ErrExecutionReverted)
	e.ok(saviorKey, e.system("saviorSweep(address,address,uint256)", victim, safe, 1))

	// There is nobody to recover the funds without a savior.
	e = newBareLimEnv(t)
	e.fails(guardianKey, declare, vm.ErrExecutionReverted)
}

// TestContractsCannotBeOptedIn covers contracts which make calls chosen by their
// users while holding ether, such as the bridges of rollups. A stranger must not be
// able to register a savior for them: the bridge makes the call, but never stores
// an approval. One left in its storage long ago doesn't count.
func TestContractsCannotBeOptedIn(t *testing.T) {
	// The bridge calls (address to, uint256 value, bytes data) for anyone.
	p := program.New().Push(64).Op(vm.CALLDATASIZE, vm.SUB).Push(64).Push(0).Op(vm.CALLDATACOPY)
	p.Push(0).Push(0).Push(64).Op(vm.CALLDATASIZE, vm.SUB).Push(0).Push(32).Op(vm.CALLDATALOAD).Push(0).Op(vm.CALLDATALOAD, vm.GAS, vm.CALL, vm.ISZERO)
	p.Push(p.Size()+4).Op(vm.JUMPI, vm.STOP, vm.JUMPDEST).Push(0).Push(0).Op(vm.REVERT)

	e, bridge := newLimEnv(t), common.HexToAddress("0xb41d9e")
	e.db.SetCode(bridge, p.Bytes(), 0)
	e.db.AddBalance(bridge, uint256.MustFromBig(ether(100_000)), 0)
	e.db.SetState(bridge, accountsecurity.SaviorApprovalSlot, accountsecurity.Approval(thief))
	e.db.SetState(bridge, accountsecurity.GuardianApprovalSlot, accountsecurity.Approval(thief))
	e.db.Finalise(e.cfg.Rules(common.Big1, true, e.now))

	call := func(sig string, args ...any) limTx {
		return limTx{to: &bridge, data: append(arg(limSystem, 0), pack(sig, args...)...)}
	}
	for _, sig := range []string{"setCompromisedSavior(address)", "setGuardian(address)"} {
		if res, err := e.try(thiefKey, call(sig, thief)); err != nil || res.Err == nil {
			t.Errorf("a stranger called %s for a contract", sig)
		}
	}
	e.now += accountsecurity.Delay
	if res, _ := e.try(thiefKey, call("declareCompromised()")); res.Err == nil {
		t.Error("a stranger declared a contract compromised")
	}
	if res, _ := e.try(thiefKey, e.system("saviorSweep(address,address,uint256)", bridge, thief, ether(100_000))); res.Err == nil {
		t.Error("a stranger took the ether of a contract")
	}
}

// TestContractOptsInWhenCreated checks that a contract can register its savior and
// guardian from its constructor, if it stores its approval of them for the
// duration of the transaction.
func TestContractOptsInWhenCreated(t *testing.T) {
	e := newLimEnv(t)
	init := program.New()
	init.Tstore(accountsecurity.SaviorApprovalSlot.Big(), accountsecurity.Approval(savior).Big())
	init.Tstore(accountsecurity.GuardianApprovalSlot.Big(), accountsecurity.Approval(guardian).Big())
	for _, data := range [][]byte{pack("setCompromisedSavior(address)", savior), pack("setGuardian(address)", guardian)} {
		init.Mstore(data, 0).Push(0).Push(0).Push(len(data)).Push(0).Push(0).Push(limSystem).Op(vm.GAS, vm.CALL, vm.POP)
	}
	// The deployed code calls the system contract with its calldata.
	code := program.New().Op(vm.CALLDATASIZE).Push(0).Push(0).Op(vm.CALLDATACOPY)
	code.Push(0).Push(0).Op(vm.CALLDATASIZE).Push(0).Push(0).Push(limSystem).Op(vm.GAS, vm.CALL)
	code.Push(code.Size()+6).Op(vm.JUMPI).Push0().Op(vm.DUP1, vm.REVERT, vm.JUMPDEST)
	if n := bytes.LastIndexByte(code.Bytes(), byte(vm.JUMPDEST)); int(code.Bytes()[n-5]) != n {
		t.Fatalf("jump target %d, want %d", code.Bytes()[n-5], n)
	}
	init.ReturnViaCodeCopy(code.Bytes())
	wallet := crypto.CreateAddress(thief, e.db.GetNonce(thief))
	e.ok(thiefKey, limTx{data: init.Bytes()})

	via := func(sig string, args ...any) limTx { return limTx{to: &wallet, data: pack(sig, args...)} }
	limit := via("setSpendingLimit(uint256,uint64)", ether(1), limDay)
	e.fails(thiefKey, limit, vm.ErrExecutionReverted)
	e.now += accountsecurity.Delay
	e.ok(thiefKey, limit)
	e.fails(thiefKey, via("setGuardian(address)", safe), vm.ErrExecutionReverted) // not the approved address
	e.ok(guardianKey, e.system("declareCompromisedFor(address)", wallet))

	// A constructor which only makes the calls registers nothing.
	init = program.New()
	for _, data := range [][]byte{pack("setCompromisedSavior(address)", savior), pack("setGuardian(address)", guardian)} {
		init.Mstore(data, 0).Push(0).Push(0).Push(len(data)).Push(0).Push(0).Push(limSystem).Op(vm.GAS, vm.CALL, vm.POP)
	}
	init.ReturnViaCodeCopy(code.Bytes())
	wallet = crypto.CreateAddress(thief, e.db.GetNonce(thief))
	e.ok(thiefKey, limTx{data: init.Bytes()})
	for _, slot := range []common.Hash{accountsecurity.NextSaviorSlot(wallet), accountsecurity.NextGuardianSlot(wallet)} {
		if e.db.GetState(limSystem, slot) != (common.Hash{}) {
			t.Error("registered without an approval")
		}
	}
}

// TestExistingContractOptsIn covers a contract wallet deployed long ago. Anybody
// can make it call any target, as with a session key, but only its owner can make
// it write its storage, here by a delegate call to a library as a Safe allows.
func TestExistingContractOptsIn(t *testing.T) {
	var (
		e       = newLimEnv(t)
		wallet  = common.HexToAddress("0xc0de12")
		library = common.HexToAddress("0xc0de13")
		owner   = saviorKey
	)
	forward := func(p *program.Program) { // calls (address to, uint256 value, bytes data)
		p.Push(64).Op(vm.CALLDATASIZE, vm.SUB).Push(64).Push(0).Op(vm.CALLDATACOPY)
		p.Push(0).Push(0).Push(64).Op(vm.CALLDATASIZE, vm.SUB).Push(0).Push(32).Op(vm.CALLDATALOAD).Push(0).Op(vm.CALLDATALOAD, vm.GAS, vm.CALL, vm.ISZERO)
		p.Push(p.Size()+4).Op(vm.JUMPI, vm.STOP, vm.JUMPDEST).Push(0).Push(0).Op(vm.REVERT)
	}
	scratch := program.New()
	forward(scratch)
	p := program.New().Op(vm.CALLER).Push(savior).Op(vm.EQ)
	delegate := p.Size() + 3 + scratch.Size()
	p.Push(delegate).Op(vm.JUMPI)
	forward(p)
	if p.Size() != delegate {
		t.Fatalf("jump target %d, want %d", p.Size(), delegate)
	}
	// The owner delegate calls the address in the first word with the rest.
	p.Op(vm.JUMPDEST).Push(32).Op(vm.CALLDATASIZE, vm.SUB).Push(32).Push(0).Op(vm.CALLDATACOPY)
	p.Push(0).Push(0).Push(32).Op(vm.CALLDATASIZE, vm.SUB).Push(0).Push(0).Op(vm.CALLDATALOAD, vm.GAS, vm.DELEGATECALL, vm.ISZERO)
	p.Push(p.Size()+4).Op(vm.JUMPI, vm.STOP, vm.JUMPDEST).Push(0).Push(0).Op(vm.REVERT)

	// The library stores word 1 at the transient key in word 0, and calls the
	// system contract with the rest.
	lib := program.New().Push(32).Op(vm.CALLDATALOAD).Push(0).Op(vm.CALLDATALOAD, vm.TSTORE)
	lib.Push(64).Op(vm.CALLDATASIZE, vm.SUB).Push(64).Push(0).Op(vm.CALLDATACOPY)
	lib.Push(0).Push(0).Push(64).Op(vm.CALLDATASIZE, vm.SUB).Push(0).Push(0).Push(limSystem).Op(vm.GAS, vm.CALL, vm.ISZERO)
	lib.Push(lib.Size()+4).Op(vm.JUMPI, vm.STOP, vm.JUMPDEST).Push(0).Push(0).Op(vm.REVERT)

	e.db.SetCode(wallet, p.Bytes(), 0)
	e.db.SetCode(library, lib.Bytes(), 0)
	e.db.AddBalance(wallet, uint256.MustFromBig(ether(100)), 0)
	// Left in its storage by whoever controlled the wallet before. It must not count.
	e.db.SetState(wallet, accountsecurity.SaviorApprovalSlot, accountsecurity.Approval(thief))
	e.db.SetState(wallet, accountsecurity.GuardianApprovalSlot, accountsecurity.Approval(thief))
	e.db.Finalise(e.cfg.Rules(common.Big1, true, e.now))

	via := func(sig string, args ...any) limTx {
		return limTx{to: &wallet, data: append(arg(limSystem, 0), pack(sig, args...)...)}
	}
	approved := func(key, value common.Hash, sig string, args ...any) limTx {
		data := append(arg(library), append(key.Bytes(), value.Bytes()...)...)
		return limTx{to: &wallet, data: append(data, pack(sig, args...)...)}
	}
	roles := []struct {
		sig            string
		approval, next common.Hash
		holder         common.Address
	}{
		{"setCompromisedSavior(address)", accountsecurity.SaviorApprovalSlot, accountsecurity.NextSaviorSlot(wallet), savior},
		{"setGuardian(address)", accountsecurity.GuardianApprovalSlot, accountsecurity.NextGuardianSlot(wallet), guardian},
	}
	for _, r := range roles {
		// Nothing is approved in this transaction.
		e.fails(thiefKey, via(r.sig, thief), vm.ErrExecutionReverted)
		// Only the owner can make the wallet store an approval
		e.fails(thiefKey, approved(r.approval, accountsecurity.Approval(thief), r.sig, thief), vm.ErrExecutionReverted)
		e.fails(owner, approved(r.approval, common.BytesToHash(r.holder[:]), r.sig, r.holder), vm.ErrExecutionReverted) // lacks the mark
		e.fails(owner, approved(r.approval, accountsecurity.Approval(r.holder), r.sig, thief), vm.ErrExecutionReverted) // another address
		e.ok(owner, approved(r.approval, accountsecurity.Approval(r.holder), r.sig, r.holder))
		scheduled := e.db.GetState(limSystem, r.next)
		if scheduled == (common.Hash{}) {
			t.Fatalf("%s: nothing scheduled", r.sig)
		}
		// The approval is gone with the transaction, so nobody can repeat the call
		// to postpone the change, or use it for anything else.
		e.now += 1000
		e.fails(thiefKey, via(r.sig, r.holder), vm.ErrExecutionReverted)
		if e.db.GetState(limSystem, r.next) != scheduled {
			t.Fatalf("%s: schedule changed", r.sig)
		}
	}
	e.now += accountsecurity.Delay
	e.ok(thiefKey, via("setSpendingLimit(uint256,uint64)", ether(1), limDay))

	// A replacement needs an approval as well
	for _, r := range roles {
		e.fails(thiefKey, via(r.sig, thief), vm.ErrExecutionReverted)
	}
	// So does the removal of the guardian. The zero address must not match a key
	// that was never written. The savior can't be removed at all.
	e.fails(thiefKey, via("setGuardian(address)", common.Address{}), vm.ErrExecutionReverted)
	e.fails(owner, approved(accountsecurity.SaviorApprovalSlot, accountsecurity.Approval(common.Address{}), "setCompromisedSavior(address)", common.Address{}), vm.ErrExecutionReverted)
	db := e.db.Copy()
	e.ok(owner, approved(accountsecurity.GuardianApprovalSlot, accountsecurity.Approval(common.Address{}), "setGuardian(address)", common.Address{}))
	e.db = db
	e.ok(guardianKey, e.system("declareCompromisedFor(address)", wallet))
	e.fails(guardianKey, e.system("saviorSweep(address,address,uint256)", wallet, safe, ether(100)), vm.ErrExecutionReverted)
	e.ok(saviorKey, e.system("saviorSweep(address,address,uint256)", wallet, safe, ether(100)))
	if e.balance(wallet).Sign() != 0 {
		t.Fatalf("%v left", e.balance(wallet))
	}
}

// TestLimitNeedsSettledRoles checks that an owner setting a limit learns about a
// thief who has already scheduled a savior or guardian.
func TestLimitNeedsSettledRoles(t *testing.T) {
	limit := func(e *limEnv) limTx { return e.system("setSpendingLimit(uint256,uint64)", ether(1000), limDay) }
	for sig, current := range map[string]common.Address{"setCompromisedSavior(address)": savior, "setGuardian(address)": guardian} {
		e := newLimEnv(t)
		e.ok(victimKey, e.system(sig, thief))
		e.fails(victimKey, limit(e), vm.ErrExecutionReverted)
		e.ok(victimKey, e.system(sig, current))
		e.ok(victimKey, limit(e))
	}
}

// TestMaturedRemovalGas checks that outflows no longer pay for an update of the
// spending record once a removal of the limit is effective, only for the reads.
func TestMaturedRemovalGas(t *testing.T) {
	gas := func(removed bool) uint64 {
		e := newLimEnv(t)
		if removed {
			e.setLimit(1000, limDay)
			e.ok(victimKey, e.system("removeSpendingLimit()"))
			e.now += accountsecurity.Delay
		}
		e.delegate(limCaller)
		tx := limTx{to: &victim, data: arg(savior, ether(1))}
		e.ok(thiefKey, tx)
		return e.ok(thiefKey, tx).UsedGas
	}
	if have, want := gas(true)-gas(false), uint64(2*params.ColdStorageAccessAmsterdam); have != want {
		t.Errorf("have %d additional gas, want %d", have, want)
	}
}

// TestDelegatedAccountOptsInByTransaction covers wallet code that makes calls
// chosen by somebody else, such as the holder of a session key. Such a call must
// not register the first savior or guardian. Only a transaction of the account
// to the system contract can, which needs its key.
func TestDelegatedAccountOptsInByTransaction(t *testing.T) {
	// The wallet calls (address to, uint256 value, bytes data) for anyone.
	p := program.New().Push(64).Op(vm.CALLDATASIZE, vm.SUB).Push(64).Push(0).Op(vm.CALLDATACOPY)
	p.Push(0).Push(0).Push(64).Op(vm.CALLDATASIZE, vm.SUB).Push(0).Push(32).Op(vm.CALLDATALOAD).Push(0).Op(vm.CALLDATALOAD, vm.GAS, vm.CALL, vm.ISZERO)
	p.Push(p.Size()+4).Op(vm.JUMPI, vm.STOP, vm.JUMPDEST).Push(0).Push(0).Op(vm.REVERT)

	e, wallet := newLimEnv(t), common.HexToAddress("0xc0de11")
	e.db.SetCode(wallet, p.Bytes(), 0)
	for _, slot := range []common.Hash{accountsecurity.SaviorSlot(victim), accountsecurity.GuardianSlot(victim)} {
		e.db.SetState(limSystem, slot, common.Hash{})
	}
	e.db.Finalise(e.cfg.Rules(common.Big1, true, e.now))
	e.delegate(wallet)

	via := func(sig string, args ...any) limTx {
		return limTx{to: &victim, data: append(arg(limSystem, 0), pack(sig, args...)...)}
	}
	roles := []string{"setCompromisedSavior(address)", "setGuardian(address)"}
	holder := map[string]common.Address{roles[0]: savior, roles[1]: guardian}
	for _, sig := range roles {
		// Neither a stranger nor the account itself gets through the wallet code
		for _, key := range []*ecdsa.PrivateKey{thiefKey, victimKey} {
			e.fails(key, via(sig, thief), vm.ErrExecutionReverted)
		}
		e.ok(victimKey, e.system(sig, holder[sig]))
	}
	// Nor can the wallet code redirect what the account has scheduled, or replace
	// it later. The account has a key for that.
	for _, sig := range roles {
		e.fails(thiefKey, via(sig, thief), vm.ErrExecutionReverted)
	}
	e.now += accountsecurity.Delay
	for _, sig := range roles {
		e.fails(thiefKey, via(sig, thief), vm.ErrExecutionReverted)
		e.ok(victimKey, e.system(sig, safe))
		e.ok(victimKey, e.system(sig, holder[sig]))
	}
	// Everything else works through the code, also if somebody else pays
	e.ok(thiefKey, via("setSpendingLimit(uint256,uint64)", ether(1), limDay))
	e.ok(thiefKey, via("declareCompromised()"))
	if !e.header().Compromised {
		t.Fatal("not compromised")
	}
}

// TestMissingSystemContract checks that calls don't appear to succeed on a chain
// that activated the limits without deploying the system contract.
func TestMissingSystemContract(t *testing.T) {
	alloc := limAlloc()
	delete(alloc, limSystem)
	e := &limEnv{t: t, cfg: limConfig(), db: mkCommittedState(t, alloc), now: limStart}
	e.fails(victimKey, e.system("setCompromisedSavior(address)", savior), vm.ErrExecutionReverted)
	e.fails(victimKey, e.system("isCompromised(address)", victim), vm.ErrExecutionReverted)
}

// TestCancelByAnyCall checks that any call of an account cancels a scheduled
// change of its savior or guardian, while naming somebody new stays as strict as
// it is. A contract that never opted in is left without a trace.
func TestCancelByAnyCall(t *testing.T) {
	p := program.New().Push(64).Op(vm.CALLDATASIZE, vm.SUB).Push(64).Push(0).Op(vm.CALLDATACOPY)
	p.Push(0).Push(0).Push(64).Op(vm.CALLDATASIZE, vm.SUB).Push(0).Push(32).Op(vm.CALLDATALOAD).Push(0).Op(vm.CALLDATALOAD, vm.GAS, vm.CALL, vm.ISZERO)
	p.Push(p.Size()+4).Op(vm.JUMPI, vm.STOP, vm.JUMPDEST).Push(0).Push(0).Op(vm.REVERT)

	e, code := newLimEnv(t), common.HexToAddress("0xc0de14")
	e.db.SetCode(code, p.Bytes(), 0)
	e.db.Finalise(e.cfg.Rules(common.Big1, true, e.now))
	e.delegate(code)

	call := func(to common.Address, sig string, args ...any) limTx {
		return limTx{to: &to, data: append(arg(limSystem, 0), pack(sig, args...)...)}
	}
	for _, r := range []struct {
		sig          string
		active, new  common.Address
		slot, change common.Hash
	}{
		{"setCompromisedSavior(address)", savior, thief, accountsecurity.SaviorSlot(victim), accountsecurity.NextSaviorSlot(victim)},
		{"setGuardian(address)", guardian, safe, accountsecurity.GuardianSlot(victim), accountsecurity.NextGuardianSlot(victim)},
	} {
		// A thief with the key schedules a change, and somebody else pays for the
		// cancellation through the code of the account.
		e.ok(victimKey, e.system(r.sig, r.new))
		logs := len(e.db.Logs())
		e.ok(guardianKey, call(victim, r.sig, r.active))
		if e.db.GetState(limSystem, r.change) != (common.Hash{}) || len(e.db.Logs()) != logs+1 {
			t.Fatalf("%s: not cancelled", r.sig)
		}
		// Cancelling again does nothing, and naming anybody else is refused
		e.ok(guardianKey, call(victim, r.sig, r.active))
		if len(e.db.Logs()) != logs+1 {
			t.Errorf("%s: event without a change", r.sig)
		}
		e.fails(thiefKey, call(victim, r.sig, r.new), vm.ErrExecutionReverted)
		e.fails(thiefKey, call(victim, r.sig, common.Address{}), vm.ErrExecutionReverted)

		// The first registration can be cancelled too, where nobody is active
		e.db.SetState(limSystem, r.slot, common.Hash{})
		e.db.Finalise(e.cfg.Rules(common.Big1, true, e.now))
		e.ok(victimKey, e.system(r.sig, r.new))
		e.ok(guardianKey, call(victim, r.sig, common.Address{}))
		if e.db.GetState(limSystem, r.change) != (common.Hash{}) {
			t.Fatalf("%s: first registration not cancelled", r.sig)
		}
		// A change that took effect can't be cancelled, it is the active one
		e.ok(victimKey, e.system(r.sig, r.new))
		e.now += accountsecurity.Delay
		e.fails(guardianKey, call(victim, r.sig, common.Address{}), vm.ErrExecutionReverted)
		e.fails(guardianKey, call(victim, r.sig, r.active), vm.ErrExecutionReverted)

		// Strangers make a contract without any registration cancel nothing
		logs = len(e.db.Logs())
		e.ok(thiefKey, call(code, r.sig, common.Address{}))
		if len(e.db.Logs()) != logs {
			t.Errorf("%s: event for a contract that never opted in", r.sig)
		}
	}
}

// TestCancelAndDisableKey covers an owner who learns that the key leaked. The
// thief has scheduled everything and used up the allowance. One transaction, paid
// by somebody else, cancels all of it and disables the key with EIP-7851.
func TestCancelAndDisableKey(t *testing.T) {
	e := newLimEnv(t)
	e.setLimit(1000, limDay)
	e.ok(victimKey, e.system("setCompromisedSavior(address)", thief))
	e.ok(victimKey, e.system("setGuardian(address)", safe))
	e.ok(victimKey, e.system("removeSpendingLimit()"))
	rest := new(big.Int).SetUint64(60_000 * params.GWei)
	e.ok(victimKey, limTx{to: &thief, value: rest.Sub(e.header().Available().ToBig(), rest), gas: 40_000})
	e.invalid(victimKey, e.system("setGuardian(address)", guardian))

	// The code makes plain calls only, and stores no approval.
	code := common.HexToAddress("0xc0de15")
	p := program.New()
	for _, data := range [][]byte{
		pack("setCompromisedSavior(address)", savior), pack("setGuardian(address)", guardian),
		pack("setSpendingLimit(uint256,uint64)", ether(1000), limDay),
	} {
		p.Mstore(data, 0).Push(0).Push(0).Push(len(data)).Push(0).Push(0).Push(limSystem).Op(vm.GAS, vm.CALL, vm.POP)
	}
	p.Push(code).Op(vm.SETSELFDELEGATE)
	e.db.SetCode(code, p.Bytes(), 0)
	e.db.Finalise(e.cfg.Rules(common.Big1, true, e.now))
	auth, err := types.SignSetCode(victimKey, types.SetCodeAuthorization{
		ChainID: *uint256.MustFromBig(e.cfg.ChainID), Address: code, Nonce: e.db.GetNonce(victim),
	})
	if err != nil {
		t.Fatal(err)
	}
	e.ok(guardianKey, limTx{to: &victim, auths: []types.SetCodeAuthorization{auth}})

	if got := e.db.GetCode(victim); !bytes.Equal(got, types.AddressToEIP7851Delegation(code)) {
		t.Fatalf("key still enabled: %x", got)
	}
	for _, slot := range []common.Hash{accountsecurity.NextSaviorSlot(victim), accountsecurity.NextGuardianSlot(victim)} {
		if e.db.GetState(limSystem, slot) != (common.Hash{}) {
			t.Error("change of the thief still scheduled")
		}
	}
	// The thief can't schedule anything anymore, and nothing takes effect later
	for _, sig := range []string{"setCompromisedSavior(address)", "setGuardian(address)"} {
		if _, err := e.try(victimKey, e.system(sig, thief)); err == nil {
			t.Error("transaction of the disabled key is valid")
		}
	}
	e.now += 2 * accountsecurity.Delay
	if h := e.header(); !h.Limited || h.Pending {
		t.Error("limit removed")
	}
	e.fails(thiefKey, e.system("declareCompromisedFor(address)", victim), vm.ErrExecutionReverted)
	e.ok(guardianKey, e.system("declareCompromisedFor(address)", victim))
	e.fails(thiefKey, e.system("saviorSweep(address,address,uint256)", victim, thief, 1), vm.ErrExecutionReverted)
	e.ok(saviorKey, e.system("saviorSweep(address,address,uint256)", victim, safe, ether(90_000)))
}
