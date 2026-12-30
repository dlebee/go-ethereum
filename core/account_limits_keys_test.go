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

	// The owner notices at once, but the key has no say anymore, by transaction or
	// by signature. The savior can't act before a declaration.
	if _, err := e.try(victimKey, e.system("declareCompromised()")); err == nil {
		t.Fatal("transaction of a disabled key is valid")
	}
	e.fails(saviorKey, e.signedDeclaration(victimKey), vm.ErrExecutionReverted)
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
		// Replacing the guardian comes too late, even in the first second.
		e.ok(thiefKey, limTx{to: &victim, data: append(arg(limSystem, 0), pack("setGuardian(address)", thief)...)})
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
	// A limit needs an active guardian, whose removal isn't scheduled.
	e.db.SetState(limSystem, accountsecurity.GuardianSlot(victim), common.Hash{})
	e.db.Finalise(e.cfg.Rules(common.Big1, true, e.now))
	e.fails(victimKey, limit, vm.ErrExecutionReverted)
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
	e.fails(victimKey, remove, vm.ErrExecutionReverted)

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

// keystoreRecover stands in for the ECRECOVER of EIP-8585, which this client does
// not implement. The victim has replaced its key, and the proof of a claim under
// the new one is in the transaction if proven is set.
type keystoreRecover struct {
	vm.PrecompiledContract
	proven bool
}

func (k *keystoreRecover) Run(input []byte) ([]byte, error) {
	r, s := common.BytesToHash(input[64:96]), common.BytesToHash(input[96:128])
	if r == (common.Hash{}) && k.proven && s == common.BytesToHash(victim[:]) {
		return s[:], nil
	}
	out, err := k.PrecompiledContract.Run(input)
	if common.BytesToAddress(out) == victim {
		return nil, err
	}
	return out, err
}

// TestDeclareFollowsEcrecover checks that a signature counts if and only if the
// ECRECOVER precompile accepts it for the account.
func TestDeclareFollowsEcrecover(t *testing.T) {
	var (
		e     = newLimEnv(t)
		ecrec = common.BytesToAddress([]byte{1})
		rules = e.cfg.Rules(common.Big1, true, e.now)
		proof = e.system("declareCompromisedBySig(address,uint8,bytes32,bytes32)", victim, 27, common.Hash{}, common.BytesToHash(victim[:]))
	)
	e.setLimit(1000, limDay)
	e.fails(thiefKey, proof, vm.ErrExecutionReverted)

	keystore := &keystoreRecover{PrecompiledContract: vm.ActivePrecompiledContracts(rules)[ecrec]}
	e.precompiles = vm.ActivePrecompiledContracts(rules)
	e.precompiles[ecrec] = keystore
	e.fails(thiefKey, e.signedDeclaration(victimKey), vm.ErrExecutionReverted) // the old key
	e.fails(thiefKey, proof, vm.ErrExecutionReverted)
	keystore.proven = true
	e.ok(thiefKey, proof)
	if !e.header().Compromised {
		t.Fatal("not compromised")
	}

	// The other signature of the same message, with the high s value.
	e = newLimEnv(t)
	tx := e.signedDeclaration(victimKey)
	args := tx.data[4:]
	s := new(big.Int).Sub(crypto.S256().Params().N, new(big.Int).SetBytes(args[96:128]))
	copy(args[96:128], common.BigToHash(s).Bytes())
	args[63] = 27 + 28 - args[63]
	e.fails(thiefKey, tx, vm.ErrExecutionReverted)
	e.ok(thiefKey, e.signedDeclaration(victimKey))
}

// TestContractsCannotBeOptedIn covers contracts which make calls chosen by their
// users while holding ether, such as the bridges of rollups. A stranger must not be
// able to register a savior for them.
func TestContractsCannotBeOptedIn(t *testing.T) {
	// The bridge calls (address to, uint256 value, bytes data) for anyone.
	p := program.New().Push(64).Op(vm.CALLDATASIZE, vm.SUB).Push(64).Push(0).Op(vm.CALLDATACOPY)
	p.Push(0).Push(0).Push(64).Op(vm.CALLDATASIZE, vm.SUB).Push(0).Push(32).Op(vm.CALLDATALOAD).Push(0).Op(vm.CALLDATALOAD, vm.GAS, vm.CALL, vm.ISZERO)
	p.Push(p.Size()+4).Op(vm.JUMPI, vm.STOP, vm.JUMPDEST).Push(0).Push(0).Op(vm.REVERT)

	e, bridge := newLimEnv(t), common.HexToAddress("0xb41d9e")
	e.db.SetCode(bridge, p.Bytes(), 0)
	e.db.AddBalance(bridge, uint256.MustFromBig(ether(100_000)), 0)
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
// guardian from its constructor, and change them later.
func TestContractOptsInWhenCreated(t *testing.T) {
	e := newLimEnv(t)
	init := program.New()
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
	e.ok(thiefKey, via("setGuardian(address)", safe))
	e.ok(guardianKey, e.system("declareCompromisedFor(address)", wallet))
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
	for _, sig := range roles {
		// Neither a stranger nor the account itself gets through the wallet code
		for _, key := range []*ecdsa.PrivateKey{thiefKey, victimKey} {
			e.fails(key, via(sig, thief), vm.ErrExecutionReverted)
		}
		e.ok(victimKey, e.system(sig, savior))
	}
	// Once opted in, the account acts through its code as before
	e.now += accountsecurity.Delay
	e.ok(thiefKey, via("setSpendingLimit(uint256,uint64)", ether(1), limDay))
	for _, sig := range roles {
		e.ok(thiefKey, via(sig, thief))
	}
	e.ok(saviorKey, e.system("declareCompromisedFor(address)", victim))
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
