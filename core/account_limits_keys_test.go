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
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/accountsecurity"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/core/vm/program"
	"github.com/holiman/uint256"
)

// TestThiefDisablesKey documents a flaw of the current draft. The thief turns off
// the key it stole with EIP-7851, which takes away the owner's only way to declare
// the account compromised. The timelock then runs out with nobody able to react.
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

	// The limit holds until the timelock ends. Then the thief takes everything.
	e.fails(thiefKey, limTx{to: &victim, data: arg(thief, ether(90_000))}, vm.ErrExecutionReverted)
	e.now += accountsecurity.Delay
	balance := e.balance(victim)
	e.ok(thiefKey, limTx{to: &victim, data: arg(thief, balance)})
	if e.balance(victim).Sign() != 0 {
		t.Fatalf("%v left", e.balance(victim))
	}
	t.Logf("the thief took %v wei", balance)
}
