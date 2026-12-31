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
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/accountsecurity"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
)

const confirmLimit = "confirmSpendingLimit(address,uint256,uint64,uint256)"

// withoutGuardian removes the guardian of the victim.
func (e *limEnv) withoutGuardian() *limEnv {
	e.db.SetState(limSystem, accountsecurity.GuardianSlot(victim), common.Hash{})
	e.db.Finalise(e.cfg.Rules(common.Big1, true, e.now))
	return e
}

func (e *limEnv) slot(key common.Hash) common.Hash { return e.db.GetState(limSystem, key) }

// TestGuardianConfirmsAtOnce checks that the guardian skips the delay of a higher
// limit, and of nothing else.
func TestGuardianConfirmsAtOnce(t *testing.T) {
	e := newLimEnv(t)
	e.setLimit(1000, limDay)
	due := func() int { return int(e.now + accountsecurity.Delay) }

	// A higher limit, which keeps what was already spent
	e.ok(victimKey, limTx{to: &thief, value: ether(500), gas: 40_000})
	spent := e.header().Spent
	e.ok(victimKey, e.system("setSpendingLimit(uint256,uint64)", ether(50_000), limDay))
	e.fails(victimKey, limTx{to: &thief, value: ether(5000), gas: 40_000}, vm.ErrSpendingLimitExceeded)
	e.ok(guardianKey, e.system(confirmLimit, victim, ether(50_000), limDay, due()))
	if h := e.header(); h.Pending || h.Limit.Amount.ToBig().Cmp(ether(50_000)) != 0 || h.Spent.Lt(&spent) {
		t.Fatalf("limit not applied: %+v", h)
	}
	e.ok(victimKey, limTx{to: &thief, value: ether(5000), gas: 40_000})

	// A new savior or guardian always takes the delay
	e.ok(victimKey, e.system("setCompromisedSavior(address)", thief))
	e.ok(victimKey, e.system("setGuardian(address)", safe))
	for _, tx := range []limTx{
		e.system("confirmCompromisedSavior(address,address,uint256)", victim, thief, due()),
		e.system("confirmGuardian(address,address,uint256)", victim, safe, due()),
	} {
		e.fails(guardianKey, tx, vm.ErrExecutionReverted)
	}
	if e.slot(accountsecurity.SaviorSlot(victim)) != common.BytesToHash(savior[:]) || e.slot(accountsecurity.GuardianSlot(victim)) != common.BytesToHash(guardian[:]) {
		t.Fatal("savior or guardian changed")
	}

	// So does turning the limit off
	e.ok(victimKey, e.system("removeSpendingLimit()"))
	e.fails(guardianKey, e.system(confirmLimit, victim, 0, 0, due()), vm.ErrExecutionReverted)
	e.fails(guardianKey, e.system(confirmLimit, victim, 0, limDay, due()), vm.ErrExecutionReverted)
	e.now += accountsecurity.Delay - 1
	if h := e.header(); !h.Limited {
		t.Fatalf("limit removed early: %+v", h)
	}
	e.now++
	if h := e.header(); h.Limited || h.Pending {
		t.Fatalf("limit not removed: %+v", h)
	}
}

// TestGuardianAlone checks that a guardian can't raise anything on its own, and
// only agree to exactly what is scheduled.
func TestGuardianAlone(t *testing.T) {
	e := newLimEnv(t)
	e.setLimit(1000, limDay)
	due := int(e.now + accountsecurity.Delay)
	for _, key := range []*ecdsa.PrivateKey{guardianKey, victimKey, thiefKey, saviorKey} {
		for _, when := range []int{0, int(e.now), due} {
			for _, tx := range []limTx{
				e.system(confirmLimit, victim, ether(50_000), limDay, when), e.system(confirmLimit, victim, 0, 0, when),
				e.system(confirmLimit, victim, ether(1000), limDay, when), // the current one
			} {
				e.fails(key, tx, vm.ErrExecutionReverted)
			}
		}
	}
	for _, tx := range []limTx{
		e.system("saviorSweep(address,address,uint256)", victim, guardian, 1),
		e.system("setCompromisedSavior(address)", guardian), // its own savior, not that of the victim
	} {
		e.fails(guardianKey, tx, vm.ErrExecutionReverted)
	}
	if e.slot(accountsecurity.NextSaviorSlot(victim)) != (common.Hash{}) {
		t.Fatal("guardian changed the savior")
	}

	// Only the guardian of this account can confirm
	e.ok(victimKey, e.system("setSpendingLimit(uint256,uint64)", ether(2000), limDay))
	for _, key := range []*ecdsa.PrivateKey{victimKey, thiefKey, saviorKey} {
		e.fails(key, e.system(confirmLimit, victim, ether(2000), limDay, due), vm.ErrExecutionReverted)
	}
	e.fails(guardianKey, e.system(confirmLimit, thief, ether(2000), limDay, due), vm.ErrExecutionReverted)

	// A thief replaces what the guardian is about to confirm, in any part
	for _, tx := range []limTx{
		e.system("setSpendingLimit(uint256,uint64)", ether(90_000), limDay), // amount
		e.system("setSpendingLimit(uint256,uint64)", ether(2000), 1),        // period
		e.system("removeSpendingLimit()"),
	} {
		e.ok(victimKey, tx)
		e.fails(guardianKey, e.system(confirmLimit, victim, ether(2000), limDay, due), vm.ErrExecutionReverted)
	}

	// A change that is due can't be confirmed anymore, nor one of a compromised account
	e.ok(victimKey, e.system("setSpendingLimit(uint256,uint64)", ether(2000), limDay))
	e.now += accountsecurity.Delay
	e.fails(guardianKey, e.system(confirmLimit, victim, ether(2000), limDay, due), vm.ErrExecutionReverted)
	e = newLimEnv(t)
	e.setLimit(1000, limDay)
	e.ok(victimKey, e.system("setSpendingLimit(uint256,uint64)", ether(2000), limDay))
	e.ok(guardianKey, e.system("declareCompromisedFor(address)", victim))
	e.fails(guardianKey, e.system(confirmLimit, victim, ether(2000), limDay, due), vm.ErrExecutionReverted)
}

// TestConfirmationIsForOneChange covers a confirmation that was prepared but not
// used, for example collected in a smart account. After the owner cancelled, a
// thief who schedules the same change again must not be able to use it.
func TestConfirmationIsForOneChange(t *testing.T) {
	e := newLimEnv(t)
	e.setLimit(1000, limDay)
	old := e.system(confirmLimit, victim, ether(90_000), limDay, int(e.now+accountsecurity.Delay))
	raise := e.system("setSpendingLimit(uint256,uint64)", ether(90_000), limDay)
	e.ok(victimKey, raise)
	e.setLimit(1000, limDay) // cancels
	e.fails(guardianKey, old, vm.ErrExecutionReverted)
	e.now += 300 * limDay
	e.ok(victimKey, raise)
	e.fails(guardianKey, old, vm.ErrExecutionReverted)
	if h := e.header(); h.Limit.Amount.ToBig().Cmp(ether(1000)) != 0 {
		t.Fatalf("limit raised: %+v", h)
	}
}

// TestWithoutGuardian checks that everything works for an account that only has a
// savior, with the delay.
func TestWithoutGuardian(t *testing.T) {
	e := newLimEnv(t).withoutGuardian()
	e.setLimit(1000, limDay)
	due := int(e.now + accountsecurity.Delay)
	e.ok(victimKey, e.system("setSpendingLimit(uint256,uint64)", ether(5000), limDay))
	for _, key := range []*ecdsa.PrivateKey{victimKey, saviorKey, guardianKey} {
		e.fails(key, e.system(confirmLimit, victim, ether(5000), limDay, due), vm.ErrExecutionReverted)
	}
	e.now += accountsecurity.Delay - 1
	e.fails(victimKey, limTx{to: &thief, value: ether(3000), gas: 40_000}, vm.ErrSpendingLimitExceeded)
	e.now++
	e.ok(victimKey, limTx{to: &thief, value: ether(3000), gas: 40_000})
	e.ok(victimKey, e.system("declareCompromised()"))
	e.ok(saviorKey, e.system("saviorSweep(address,address,uint256)", victim, safe, 1))
}

// TestSaviorNeverDeclares checks that the savior, who would get the funds, can't
// declare an account compromised at any time, while the guardian always can.
func TestSaviorNeverDeclares(t *testing.T) {
	declare := (*limEnv)(nil).system("declareCompromisedFor(address)", victim)
	changes := []limTx{
		{}, // none
		(*limEnv)(nil).system("setSpendingLimit(uint256,uint64)", ether(5000), limDay),
		(*limEnv)(nil).system("removeSpendingLimit()"),
		(*limEnv)(nil).system("setCompromisedSavior(address)", thief),
		(*limEnv)(nil).system("setGuardian(address)", thief),
	}
	for i, change := range changes {
		for _, guarded := range []bool{false, true} {
			e := newLimEnv(t)
			if !guarded {
				e.withoutGuardian()
			}
			e.setLimit(1000, limDay)
			if change.to != nil {
				e.ok(victimKey, change)
			}
			for _, wait := range []uint64{0, accountsecurity.Delay - 1} {
				e.now += wait
				for _, key := range []*ecdsa.PrivateKey{saviorKey, thiefKey} {
					e.fails(key, declare, vm.ErrExecutionReverted)
				}
				e.fails(saviorKey, e.system("saviorSweep(address,address,uint256)", victim, safe, 1), vm.ErrExecutionReverted)
			}
			if !guarded {
				e.fails(guardianKey, declare, vm.ErrExecutionReverted)
				continue
			}
			e.ok(guardianKey, declare)
			if h := e.header(); !h.Compromised || h.Pending {
				t.Fatalf("change %d: not compromised: %+v", i, h)
			}
			// The declaration drops a scheduled savior, so the old one collects
			if e.slot(accountsecurity.NextSaviorSlot(victim)) != (common.Hash{}) {
				t.Fatalf("change %d: savior still scheduled", i)
			}
			e.now += 2 * accountsecurity.Delay
			e.fails(thiefKey, e.system("saviorSweep(address,address,uint256)", victim, thief, 1), vm.ErrExecutionReverted)
			e.ok(saviorKey, e.system("saviorSweep(address,address,uint256)", victim, safe, 1))
		}
	}
}

// TestThiefDisablesKeyAndWaits covers a thief who turns off the stolen key and schedules
// the removal of the limit. The owner can't do anything anymore. A guardian still
// declares, and without one the limit is gone after the delay.
func TestThiefDisablesKeyAndWaits(t *testing.T) {
	for _, guarded := range []bool{false, true} {
		e := newLimEnv(t)
		if !guarded {
			e.withoutGuardian()
		}
		e.setLimit(1000, limDay)
		e.db.SetCode(victim, types.AddressToEIP7851Delegation(limProxyCall), 0)
		e.db.Finalise(e.cfg.Rules(common.Big1, true, e.now))
		if _, err := e.try(victimKey, e.system("declareCompromised()")); err == nil {
			t.Fatal("transaction of a disabled key is valid")
		}
		declare := e.system("declareCompromisedFor(address)", victim)
		e.ok(thiefKey, limTx{to: &victim, data: pack("removeSpendingLimit()")})
		e.now += accountsecurity.Delay - 1
		e.fails(saviorKey, declare, vm.ErrExecutionReverted)
		if !guarded {
			e.fails(guardianKey, declare, vm.ErrExecutionReverted)
			e.now++
			if h := e.header(); h.Restricted() {
				t.Fatalf("still protected: %+v", h)
			}
			continue
		}
		balance := e.balance(victim)
		e.ok(guardianKey, declare)
		e.now += accountsecurity.Delay
		e.ok(saviorKey, e.system("saviorSweep(address,address,uint256)", victim, safe, balance))
		if e.balance(victim).Sign() != 0 || e.balance(safe).Cmp(balance) != 0 {
			t.Fatalf("rescued %v of %v", e.balance(safe), balance)
		}
	}
}

// TestGuardianLowersLimit checks that the guardian can tighten a limit at once,
// and can't use this for anything else.
func TestGuardianLowersLimit(t *testing.T) {
	lower := func(e *limEnv, account common.Address, limit, period any) limTx {
		return e.system("lowerSpendingLimit(address,uint256,uint64)", account, limit, period)
	}
	e := newLimEnv(t)
	e.fails(guardianKey, lower(e, victim, 1, limDay), vm.ErrExecutionReverted) // no limit yet
	e.setLimit(1000, limDay)
	for _, key := range []*ecdsa.PrivateKey{victimKey, saviorKey, thiefKey} {
		e.fails(key, lower(e, victim, 1, limDay), vm.ErrExecutionReverted)
	}
	for _, tx := range []limTx{
		lower(e, victim, ether(1001), limDay), lower(e, victim, ether(1000), limDay-1), // higher amount or rate
		lower(e, victim, 1, 0), lower(e, thief, 1, limDay), // removal, another account
		lower(e, victim, 0, limDay), // zero
	} {
		e.fails(guardianKey, tx, vm.ErrExecutionReverted)
	}
	// A company raises the limit for one payment, and lowers it afterwards
	e.ok(victimKey, e.system("setSpendingLimit(uint256,uint64)", ether(50_000), limDay))
	e.ok(guardianKey, e.system(confirmLimit, victim, ether(50_000), limDay, int(e.now+accountsecurity.Delay)))
	e.ok(victimKey, limTx{to: &thief, value: ether(40_000), gas: 40_000})
	e.ok(guardianKey, lower(e, victim, ether(1000), limDay))
	if h := e.header(); h.Limit.Amount.ToBig().Cmp(ether(1000)) != 0 || !h.Available().IsZero() {
		t.Fatalf("limit not lowered: %+v", h)
	}
	// It drops what a thief has scheduled, and all but stops the outflow
	e.now += 2 * limDay
	e.ok(victimKey, e.system("removeSpendingLimit()"))
	e.ok(guardianKey, lower(e, victim, 1, limDay))
	if h := e.header(); h.Pending || !h.Limited || h.Available().Uint64() > 1 {
		t.Fatalf("limit not lowered: %+v", h)
	}
	e.invalid(victimKey, limTx{to: &thief, gas: 40_000})
	e.now += 2 * accountsecurity.Delay
	e.invalid(victimKey, limTx{to: &thief, gas: 40_000})

	// The owner still gets out, with the guardian and the savior
	e.ok(guardianKey, e.system("declareCompromisedFor(address)", victim))
	e.fails(guardianKey, lower(e, victim, 1, limDay), vm.ErrExecutionReverted)
	e.ok(saviorKey, e.system("saviorSweep(address,address,uint256)", victim, safe, 1))
}

// TestRolesDiffer checks that the account, its savior and its guardian are three
// addresses, also counting what is scheduled.
func TestRolesDiffer(t *testing.T) {
	e := newLimEnv(t)
	set := func(role string, holder common.Address) limTx { return e.system(role, holder) }
	const setSavior, setGuardian = "setCompromisedSavior(address)", "setGuardian(address)"
	for _, tx := range []limTx{
		set(setSavior, victim), set(setGuardian, victim),
		set(setSavior, guardian), set(setGuardian, savior),
	} {
		e.fails(victimKey, tx, vm.ErrExecutionReverted)
	}
	// What is scheduled for one role can't be scheduled for the other
	e.ok(victimKey, set(setSavior, safe))
	e.fails(victimKey, set(setGuardian, safe), vm.ErrExecutionReverted)
	e.ok(victimKey, set(setSavior, savior)) // cancels
	e.ok(victimKey, set(setGuardian, safe))
	e.fails(victimKey, set(setSavior, safe), vm.ErrExecutionReverted)

	// Once the guardian is replaced, the old one is free again
	e.now += accountsecurity.Delay
	e.ok(victimKey, set(setSavior, guardian))
	e.fails(victimKey, set(setGuardian, guardian), vm.ErrExecutionReverted)

	// Removing the guardian is not held back by the zero address
	e = newBareLimEnv(t)
	e.ok(victimKey, set(setGuardian, common.Address{}))
}

// TestZeroLimit checks that a limit of zero can't be set. The limit is turned off
// by removing it, which takes the delay.
func TestZeroLimit(t *testing.T) {
	e := newLimEnv(t)
	zero := e.system("setSpendingLimit(uint256,uint64)", 0, limDay)
	e.fails(victimKey, zero, vm.ErrExecutionReverted)
	e.setLimit(1000, limDay)
	e.fails(victimKey, zero, vm.ErrExecutionReverted)
	if h := e.header(); h.Limit.Amount.IsZero() || h.Pending {
		t.Fatalf("limit changed: %+v", h)
	}
	e.ok(victimKey, e.system("setSpendingLimit(uint256,uint64)", 1, limDay))
}

// TestDeclarationDropsScheduledGuardian covers a thief who schedules a guardian of
// its own before the real one declares. Nobody could cancel it afterwards, and it
// would show up for those who ask for the guardian of the account.
func TestDeclarationDropsScheduledGuardian(t *testing.T) {
	for _, key := range []*ecdsa.PrivateKey{guardianKey, victimKey} {
		e := newLimEnv(t)
		e.setLimit(1000, limDay)
		e.ok(victimKey, e.system("setGuardian(address)", thief))
		declare := e.system("declareCompromisedFor(address)", victim)
		if key == victimKey {
			declare = e.system("declareCompromised()")
		}
		e.ok(key, declare)
		e.now += 2 * accountsecurity.Delay
		if e.slot(accountsecurity.NextGuardianSlot(victim)) != (common.Hash{}) || e.slot(accountsecurity.GuardianSlot(victim)) != common.BytesToHash(guardian[:]) {
			t.Fatal("guardian of the thief still scheduled")
		}
		res := e.ok(saviorKey, e.system("guardianOf(address)", victim))
		if common.BytesToAddress(res.ReturnData) != guardian {
			t.Fatalf("guardian is %x", res.ReturnData)
		}
	}
}

// TestReplacedGuardian checks that a new guardian takes over at the second it is
// due, without any write, and that the old one is then free for another role.
func TestReplacedGuardian(t *testing.T) {
	e := newLimEnv(t)
	e.setLimit(1000, limDay)
	e.ok(victimKey, e.system("setGuardian(address)", thief))
	lower := func(to int64) limTx {
		return e.system("lowerSpendingLimit(address,uint256,uint64)", victim, ether(to), limDay)
	}
	e.now += accountsecurity.Delay - 1
	e.fails(thiefKey, lower(900), vm.ErrExecutionReverted)
	e.ok(guardianKey, lower(900))
	e.fails(victimKey, e.system("setCompromisedSavior(address)", guardian), vm.ErrExecutionReverted) // still the guardian
	e.now++
	e.fails(guardianKey, lower(800), vm.ErrExecutionReverted)
	e.fails(guardianKey, e.system("declareCompromisedFor(address)", victim), vm.ErrExecutionReverted)
	e.ok(thiefKey, lower(800))
	// Nothing was written for the change, and the roles are still told apart
	e.fails(victimKey, e.system("setCompromisedSavior(address)", thief), vm.ErrExecutionReverted)
	e.ok(victimKey, e.system("setCompromisedSavior(address)", guardian))
	e.ok(thiefKey, e.system("declareCompromisedFor(address)", victim))
}
