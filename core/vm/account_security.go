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
package vm

import (
	"bytes"
	"encoding/binary"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/accountsecurity"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

// This file implements the native system contract holding the spending limit,
// the compromised flag, the savior and the guardian of accounts, and the EVM-side
// hooks which enforce them. The accounting rules live in core/accountsecurity.

func securitySelector(sig string) [4]byte {
	return [4]byte(crypto.Keccak256([]byte(sig))[:4])
}

var (
	selSetSpendingLimit    = securitySelector("setSpendingLimit(uint256,uint64)")
	selRemoveSpendingLimit = securitySelector("removeSpendingLimit()")
	selSetSavior           = securitySelector("setCompromisedSavior(address)")
	selSetGuardian         = securitySelector("setGuardian(address)")
	selConfirmLimit        = securitySelector("confirmSpendingLimit(address,uint256,uint64,uint256)")
	selLowerLimit          = securitySelector("lowerSpendingLimit(address,uint256,uint64)")
	selDeclare             = securitySelector("declareCompromised()")
	selDeclareFor          = securitySelector("declareCompromisedFor(address)")
	selSweep               = securitySelector("saviorSweep(address,address,uint256)")
	selIsCompromised       = securitySelector("isCompromised(address)")
	selSaviorOf            = securitySelector("saviorOf(address)")
	selSpendingLimitOf     = securitySelector("spendingLimitOf(address)")
	selPendingSaviorOf     = securitySelector("pendingSaviorOf(address)")
	selGuardianOf          = securitySelector("guardianOf(address)")
	selPendingGuardianOf   = securitySelector("pendingGuardianOf(address)")
	selPendingLimitOf      = securitySelector("pendingLimitOf(address)")

	eventLimit       = crypto.Keccak256Hash([]byte("SpendingLimitSet(address,uint256,uint64,uint256)"))
	eventSavior      = crypto.Keccak256Hash([]byte("CompromisedSaviorSet(address,address,uint256)"))
	eventGuardian    = crypto.Keccak256Hash([]byte("GuardianSet(address,address,uint256)"))
	eventCompromised = crypto.Keccak256Hash([]byte("Compromised(address,address)"))
	eventSweep       = crypto.Keccak256Hash([]byte("SaviorSweep(address,address,uint256)"))
)

// securityCall is one execution of the system contract. Storage is metered like
// SLOAD and SSTORE, except that no refunds are given.
type securityCall struct {
	evm    *EVM
	caller common.Address
	args   []byte
	gas    GasBudget
	static bool
	now    uint64
}

// runAccountSecurity executes a CALL or STATICCALL to the system contract. The
// enclosing frame reverts the state if an error is returned.
func (evm *EVM) runAccountSecurity(caller common.Address, input []byte, gas GasBudget, value *uint256.Int, static bool) ([]byte, GasBudget, error) {
	c := &securityCall{evm: evm, caller: caller, gas: gas, static: static, now: evm.Context.Time}
	ret, err := c.run(input, value)
	if reason, ok := err.(securityRevert); ok {
		ret, err = reason.encode(), ErrExecutionReverted
	}
	if evm.Config.Tracer.HasGasHook() {
		evm.Config.Tracer.EmitGasChange(gas.AsTracing(), c.gas.AsTracing(), tracing.GasChangeCallPrecompiledContract)
	}
	return ret, c.gas, err
}

// securityRevert is returned to the caller as a Solidity Error(string).
type securityRevert string

func (r securityRevert) Error() string { return string(r) }

func (r securityRevert) encode() []byte {
	out := append([]byte{0x08, 0xc3, 0x79, 0xa0}, word(32)...)
	out = append(out, word(uint64(len(r)))...)
	return append(out, common.RightPadBytes([]byte(r), (len(r)+31)/32*32)...)
}

func word(v uint64) []byte {
	var b [32]byte
	binary.BigEndian.PutUint64(b[24:], v)
	return b[:]
}

func boolWord(v bool) []byte {
	if v {
		return word(1)
	}
	return word(0)
}

func (c *securityCall) use(execution uint64) error {
	if _, ok := c.gas.ChargeExecution(execution); !ok {
		return ErrOutOfGas
	}
	return nil
}

func (c *securityCall) load(key common.Hash) (common.Hash, error) {
	if err := c.use(c.evm.securitySlotAccess(key)); err != nil {
		return common.Hash{}, err
	}
	c.evm.StateDB.AddSlotToAccessList(accountsecurity.Address, key)
	return c.evm.StateDB.GetState(accountsecurity.Address, key), nil
}

func (c *securityCall) store(key, value common.Hash) error {
	current, original := c.evm.StateDB.GetStateAndCommittedState(accountsecurity.Address, key)
	if current == value {
		return nil
	}
	var cost GasCosts
	if current == original {
		cost.ExecutionGas = params.StorageWriteAmsterdam
		if original == (common.Hash{}) {
			cost.StateGas = params.StorageCreationSize * c.evm.Context.CostPerStateByte
		}
	}
	if _, ok := c.gas.Charge(cost); !ok {
		return ErrOutOfGas
	}
	c.evm.StateDB.SetState(accountsecurity.Address, key, value)
	return nil
}

func (c *securityCall) log(data []byte, topics ...common.Hash) error {
	cost := params.LogGas + params.LogTopicGas*uint64(len(topics)) + params.LogDataGas*uint64(len(data))
	if err := c.use(cost); err != nil {
		return err
	}
	c.evm.StateDB.AddLog(&types.Log{Address: accountsecurity.Address, Topics: topics, Data: data})
	return nil
}

// header loads the header of an account, settled to the current time.
func (c *securityCall) header(account common.Address) (accountsecurity.Header, error) {
	raw, err := c.load(accountsecurity.HeaderSlot(account))
	if err != nil {
		return accountsecurity.Header{}, err
	}
	var pendingErr error
	h := accountsecurity.Resolve(raw, func() common.Hash {
		var pending common.Hash
		pending, pendingErr = c.load(accountsecurity.PendingSlot(account))
		return pending
	}, c.now)
	return h, pendingErr
}

// securityRole is an address an account names in advance, together with the
// change scheduled for it.
type securityRole struct {
	active, next func(common.Address) common.Hash // slots
	event        common.Hash
	approval     common.Hash // key in the transient storage of an account without a key
	optional     bool        // whether an account with a limit can do without
}

var (
	roleSavior   = securityRole{accountsecurity.SaviorSlot, accountsecurity.NextSaviorSlot, eventSavior, accountsecurity.SaviorApprovalSlot, false}
	roleGuardian = securityRole{accountsecurity.GuardianSlot, accountsecurity.NextGuardianSlot, eventGuardian, accountsecurity.GuardianApprovalSlot, true}
)

// role returns the active holder of a role and the change scheduled for it,
// treating a matured change as applied. No change matures once compromised,
// since the declaration resolves and clears what was scheduled.
func (c *securityCall) role(r securityRole, account common.Address) (common.Address, accountsecurity.PendingSavior, error) {
	raw, err := c.load(r.active(account))
	if err != nil {
		return common.Address{}, accountsecurity.PendingSavior{}, err
	}
	rawNext, err := c.load(r.next(account))
	if err != nil {
		return common.Address{}, accountsecurity.PendingSavior{}, err
	}
	next := accountsecurity.DecodePendingSavior(rawNext)
	if next.Present && c.now >= next.EffectiveAt {
		return next.Savior, accountsecurity.PendingSavior{}, nil
	}
	return common.BytesToAddress(raw[:]), next, nil
}

func (c *securityCall) storeRole(r securityRole, account, active common.Address, next accountsecurity.PendingSavior) error {
	if err := c.store(r.active(account), common.BytesToHash(active[:])); err != nil {
		return err
	}
	return c.store(r.next(account), next.Encode())
}

func (c *securityCall) word(i int) *uint256.Int {
	return new(uint256.Int).SetBytes32(c.args[32*i:])
}

func (c *securityCall) address(i int) (common.Address, error) {
	w := c.args[32*i : 32*i+32]
	if !bytes.Equal(w[:12], make([]byte, 12)) {
		return common.Address{}, securityRevert("invalid address")
	}
	return common.BytesToAddress(w), nil
}

func (c *securityCall) run(input []byte, value *uint256.Int) ([]byte, error) {
	if value != nil && !value.IsZero() {
		return nil, securityRevert("not payable")
	}
	// Without its code, the account would be removed as empty, and its storage
	// with it. Calls must not appear to succeed then.
	if c.evm.StateDB.GetCodeSize(accountsecurity.Address) == 0 {
		return nil, securityRevert("system contract not deployed")
	}
	if len(input) < 4 {
		return nil, securityRevert("unknown function")
	}
	var (
		words    int
		mutating bool
		fn       func() ([]byte, error)
	)
	switch [4]byte(input[:4]) {
	case selSetSpendingLimit:
		words, mutating, fn = 2, true, c.setSpendingLimit
	case selRemoveSpendingLimit:
		words, mutating, fn = 0, true, func() ([]byte, error) { return nil, c.changeLimit(nil) }
	case selSetSavior:
		words, mutating, fn = 1, true, func() ([]byte, error) { return nil, c.setRole(roleSavior) }
	case selSetGuardian:
		words, mutating, fn = 1, true, func() ([]byte, error) { return nil, c.setRole(roleGuardian) }
	case selConfirmLimit:
		words, mutating, fn = 4, true, func() ([]byte, error) { return nil, c.confirmLimit() }
	case selLowerLimit:
		words, mutating, fn = 3, true, func() ([]byte, error) { return nil, c.lowerLimit() }
	case selDeclare:
		words, mutating, fn = 0, true, func() ([]byte, error) { return nil, c.declare(c.caller) }
	case selDeclareFor:
		words, mutating, fn = 1, true, c.declareFor
	case selSweep:
		words, mutating, fn = 3, true, c.sweep
	case selIsCompromised:
		words, fn = 1, c.isCompromised
	case selSaviorOf:
		words, fn = 1, func() ([]byte, error) { return c.roleOf(roleSavior) }
	case selPendingSaviorOf:
		words, fn = 1, func() ([]byte, error) { return c.pendingRoleOf(roleSavior) }
	case selGuardianOf:
		words, fn = 1, func() ([]byte, error) { return c.roleOf(roleGuardian) }
	case selPendingGuardianOf:
		words, fn = 1, func() ([]byte, error) { return c.pendingRoleOf(roleGuardian) }
	case selSpendingLimitOf:
		words, fn = 1, c.spendingLimitOf
	case selPendingLimitOf:
		words, fn = 1, c.pendingLimitOf
	default:
		return nil, securityRevert("unknown function")
	}
	if mutating && c.static {
		return nil, ErrWriteProtection
	}
	c.args = input[4:]
	if len(c.args) < 32*words {
		return nil, securityRevert("short calldata")
	}
	return fn()
}

func (c *securityCall) setSpendingLimit() ([]byte, error) {
	limit, err := c.limit(0)
	if err != nil {
		return nil, err
	}
	return nil, c.changeLimit(limit)
}

// limit decodes a limit from two arguments, starting at the given one.
func (c *securityCall) limit(i int) (*accountsecurity.Limit, error) {
	amount, period := c.word(i), c.word(i+1)
	// An account with a limit of zero couldn't pay for any transaction, so a
	// thief could set one to hold the funds hostage. The limit is turned off by
	// removing it, which takes the delay.
	if amount.IsZero() {
		return nil, securityRevert("limit of zero")
	}
	if amount.Gt(accountsecurity.MaxLimit) {
		return nil, securityRevert("limit too large")
	}
	if period.IsZero() || !period.IsUint64() || period.Uint64() > 1<<32-1 {
		return nil, securityRevert("invalid period")
	}
	return &accountsecurity.Limit{Amount: *amount, Period: uint32(period.Uint64())}, nil
}

// changeLimit applies a strengthening at once, dropping any scheduled weakening
// with it, and schedules everything else.
func (c *securityCall) changeLimit(limit *accountsecurity.Limit) error {
	h, err := c.header(c.caller)
	if err != nil {
		return err
	}
	if h.Compromised {
		return securityRevert("account compromised")
	}
	// A limited account always has a savior. Limits can be tightened at once, so
	// a thief could otherwise set a tiny one to hold the funds hostage, as the
	// account could no longer pay for any transaction. It can do without a
	// guardian, but one named by a thief could raise the limit at once.
	if limit != nil && !h.Limited {
		for _, r := range []struct {
			role    securityRole
			missing securityRevert
		}{{roleSavior, "no active savior"}, {roleGuardian, ""}} {
			active, next, err := c.role(r.role, c.caller)
			if err != nil {
				return err
			}
			if active == (common.Address{}) && !r.role.optional {
				return r.missing
			}
			// It could be by a thief who waits, so the owner has to cancel it first.
			if next.Present {
				return securityRevert("savior or guardian change scheduled")
			}
		}
	}
	effective := c.now
	switch {
	case limit == nil && !h.Limited:
		return securityRevert("no spending limit")
	case !h.Limited || (limit != nil && limit.StrongerOrEqual(&h.Limit)):
		h.Pending = false
		h.SetLimit(limit, c.now)
	default:
		effective = c.now + accountsecurity.Delay
		pending := accountsecurity.PendingLimit{Limit: limit, EffectiveAt: effective}
		if _, err := c.load(accountsecurity.PendingSlot(c.caller)); err != nil {
			return err
		}
		if err := c.store(accountsecurity.PendingSlot(c.caller), pending.Encode()); err != nil {
			return err
		}
		h.Pending = true
	}
	if err := c.store(accountsecurity.HeaderSlot(c.caller), h.Encode()); err != nil {
		return err
	}
	return c.logLimit(c.caller, limit, effective)
}

// logLimit reports a new limit, or its removal, and when it takes effect.
func (c *securityCall) logLimit(account common.Address, limit *accountsecurity.Limit, effective uint64) error {
	// A removal is reported as a zero period, which can't be configured.
	var data []byte
	if limit != nil {
		amount := limit.Amount.Bytes32()
		data = append(append(data, amount[:]...), word(uint64(limit.Period))...)
	} else {
		data = make([]byte, 64)
	}
	return c.log(append(data, word(effective)...), eventLimit, common.BytesToHash(account[:]))
}

// setRole schedules a change of the savior or the guardian.
func (c *securityCall) setRole(r securityRole) error {
	holder, err := c.address(0)
	if err != nil {
		return err
	}
	if holder == c.caller {
		return securityRevert("address is the account")
	}
	h, err := c.header(c.caller)
	if err != nil {
		return err
	}
	if h.Compromised {
		return securityRevert("account compromised")
	}
	active, scheduled, err := c.role(r, c.caller)
	if err != nil {
		return err
	}
	// A savior can be replaced, but not removed. Only the guardian is optional.
	// Without an active savior, the zero address still cancels a scheduled one.
	if holder == (common.Address{}) && !r.optional && active != (common.Address{}) {
		return securityRevert("savior can't be removed")
	}
	// The savior takes the funds of a compromised account, and the guardian can
	// declare it compromised. One address in both roles could do it all alone,
	// so they differ, also from what is scheduled for the other role.
	if holder != (common.Address{}) {
		other := roleGuardian
		if r.optional {
			other = roleSavior
		}
		otherActive, otherNext, err := c.role(other, c.caller)
		if err != nil {
			return err
		}
		if holder == otherActive || (otherNext.Present && holder == otherNext.Savior) {
			return securityRevert("address is the savior or the guardian already")
		}
	}
	// A call in the name of an account doesn't show that its owner agrees. Many
	// contracts holding ether for others make calls chosen by their users, and so
	// does the code of delegated accounts for session keys. Whoever names the
	// savior and the guardian gets everything in the end, so this takes more:
	//
	//   - a transaction of the account to this contract, which needs its key, or
	//   - for an account without a key to use, the address at a fixed key of its
	//     own transient storage. Its users can choose its calls, but not what it
	//     stores.
	//
	// Naming the active address again only cancels a scheduled change. It puts
	// nobody new in charge, so any call of the account will do.
	if holder != active && !(c.evm.depth == 0 && c.caller == c.evm.Origin) {
		if err := c.use(params.WarmAccountAccessAmsterdam); err != nil {
			return err
		}
		if types.IsEIP7702Delegation(c.evm.StateDB.GetCode(c.caller)) {
			return securityRevert("needs a transaction of the account")
		}
		// The approval is transient, so that none stays behind which somebody
		// else could use later, or which was planted long ago.
		if err := c.use(params.WarmStorageReadCostEIP2929); err != nil {
			return err
		}
		if c.evm.StateDB.GetTransientState(c.caller, r.approval) != accountsecurity.Approval(holder) {
			return securityRevert("not approved in the transient storage of the account")
		}
	}
	var (
		next      accountsecurity.PendingSavior
		effective = c.now
	)
	if holder != active {
		effective = c.now + accountsecurity.Delay
		next = accountsecurity.PendingSavior{Present: true, Savior: holder, EffectiveAt: effective}
	}
	if err := c.storeRole(r, c.caller, active, next); err != nil {
		return err
	}
	// Users of a contract that never opted in can make it call this as well. No
	// event should suggest that it did.
	if holder == active && !scheduled.Present {
		return nil
	}
	return c.log(word(effective), r.event, common.BytesToHash(c.caller[:]), common.BytesToHash(holder[:]))
}

// guarded loads the account in the first argument, for a call by its guardian.
func (c *securityCall) guarded() (common.Address, accountsecurity.Header, error) {
	account, err := c.address(0)
	if err != nil {
		return common.Address{}, accountsecurity.Header{}, err
	}
	guardian, _, err := c.role(roleGuardian, account)
	if err != nil {
		return common.Address{}, accountsecurity.Header{}, err
	}
	if guardian == (common.Address{}) || guardian != c.caller {
		return common.Address{}, accountsecurity.Header{}, securityRevert("caller is not the guardian")
	}
	h, err := c.header(account)
	if err != nil {
		return common.Address{}, accountsecurity.Header{}, err
	}
	if h.Compromised {
		return common.Address{}, accountsecurity.Header{}, securityRevert("account compromised")
	}
	return account, h, nil
}

// lowerLimit is a strengthening by the guardian. Like one by the account, it
// applies at once and drops a scheduled change of the limit.
func (c *securityCall) lowerLimit() error {
	account, h, err := c.guarded()
	if err != nil {
		return err
	}
	limit, err := c.limit(1)
	if err != nil {
		return err
	}
	if !h.Limited || !limit.StrongerOrEqual(&h.Limit) {
		return securityRevert("not a lower limit")
	}
	h.Pending = false
	h.SetLimit(limit, c.now)
	if err := c.store(accountsecurity.HeaderSlot(account), h.Encode()); err != nil {
		return err
	}
	return c.logLimit(account, limit, c.now)
}

// The delay protects an account from whoever took over its key or its code. A
// guardian who agrees to a higher limit makes it unnecessary. It can't start a
// change, and has to name the one it agrees to and when that is due. Nobody can
// thus replace the change in the meantime, or use the confirmation for a later
// one.
//
// Everything else always takes the delay: the removal of the limit, and a new
// savior or guardian. Whoever took over the guardian could otherwise name a
// savior of its own, or end the protection.

// confirmLimit applies the scheduled limit at once.
func (c *securityCall) confirmLimit() error {
	account, h, err := c.guarded()
	if err != nil {
		return err
	}
	if !h.Pending {
		return securityRevert("change not scheduled")
	}
	raw, err := c.load(accountsecurity.PendingSlot(account))
	if err != nil {
		return err
	}
	var (
		pending   = accountsecurity.DecodePending(raw)
		scheduled = pending.Limit
	)
	if scheduled == nil {
		return securityRevert("removal can't be confirmed")
	}
	if !c.word(1).Eq(&scheduled.Amount) || !c.word(2).Eq(uint256.NewInt(uint64(scheduled.Period))) || !c.word(3).Eq(uint256.NewInt(pending.EffectiveAt)) {
		return securityRevert("change not scheduled")
	}
	h.Pending = false
	h.SetLimit(scheduled, c.now)
	if err := c.store(accountsecurity.HeaderSlot(account), h.Encode()); err != nil {
		return err
	}
	return c.logLimit(account, scheduled, c.now)
}

// declareFor is the declaration by the guardian. It does not depend on the key
// of the account, which a thief may have disabled or replaced, nor on its nonce,
// which a thief with the key can race.
//
// The guardian gains nothing from it, as the funds only go to the savior. The
// savior gains everything, so it can never declare.
func (c *securityCall) declareFor() ([]byte, error) {
	account, err := c.address(0)
	if err != nil {
		return nil, err
	}
	guardian, _, err := c.role(roleGuardian, account)
	if err != nil {
		return nil, err
	}
	if guardian == (common.Address{}) || guardian != c.caller {
		return nil, securityRevert("caller is not the guardian")
	}
	return nil, c.declare(account)
}

// declare marks an account compromised. An active savior is required, otherwise
// the call would lock the funds forever, which a thief could use for extortion.
func (c *securityCall) declare(account common.Address) error {
	h, err := c.header(account)
	if err != nil {
		return err
	}
	if h.Compromised {
		return securityRevert("account compromised")
	}
	savior, _, err := c.role(roleSavior, account)
	if err != nil {
		return err
	}
	if savior == (common.Address{}) {
		return securityRevert("no active savior")
	}
	h.Compromised, h.Pending = true, false
	if err := c.store(accountsecurity.HeaderSlot(account), h.Encode()); err != nil {
		return err
	}
	if err := c.storeRole(roleSavior, account, savior, accountsecurity.PendingSavior{}); err != nil {
		return err
	}
	// Nothing can be cancelled anymore, so a guardian that a thief has scheduled
	// is dropped as well. It has no say here, but others may ask who it is.
	guardian, _, err := c.role(roleGuardian, account)
	if err != nil {
		return err
	}
	if err := c.storeRole(roleGuardian, account, guardian, accountsecurity.PendingSavior{}); err != nil {
		return err
	}
	return c.log(nil, eventCompromised, common.BytesToHash(account[:]), common.BytesToHash(savior[:]))
}

// sweep moves ether out of a compromised account. No code runs at the
// destination. The maximum amount stands for the whole balance.
func (c *securityCall) sweep() ([]byte, error) {
	account, err := c.address(0)
	if err != nil {
		return nil, err
	}
	destination, err := c.address(1)
	if err != nil {
		return nil, err
	}
	h, err := c.header(account)
	if err != nil {
		return nil, err
	}
	if !h.Compromised {
		return nil, securityRevert("account not compromised")
	}
	savior, _, err := c.role(roleSavior, account)
	if err != nil {
		return nil, err
	}
	if savior != c.caller {
		return nil, securityRevert("caller is not the savior")
	}
	if destination == account {
		return nil, securityRevert("destination is the account")
	}
	db := c.evm.StateDB
	for _, addr := range []common.Address{account, destination} {
		access := params.WarmAccountAccessAmsterdam
		if !db.AddressInAccessList(addr) {
			access = params.ColdAccountAccessAmsterdam
		}
		if err := c.use(access + params.AccountWriteAmsterdam); err != nil {
			return nil, err
		}
		db.AddAddressToAccessList(addr)
	}
	amount, balance := c.word(2), db.GetBalance(account)
	if amount.Eq(new(uint256.Int).SetAllOne()) {
		amount.Set(balance)
	}
	if amount.Gt(balance) {
		return nil, securityRevert("insufficient balance")
	}
	if !amount.IsZero() {
		if db.Empty(destination) {
			if _, ok := c.gas.ChargeState(params.AccountCreationSize * c.evm.Context.CostPerStateByte); !ok {
				return nil, ErrOutOfGas
			}
		}
		c.evm.Context.Transfer(db, account, destination, amount, &c.evm.chainRules)
	}
	out := amount.Bytes32()
	return out[:], c.log(out[:], eventSweep, common.BytesToHash(account[:]), common.BytesToHash(destination[:]))
}

func (c *securityCall) isCompromised() ([]byte, error) {
	account, err := c.address(0)
	if err != nil {
		return nil, err
	}
	raw, err := c.load(accountsecurity.HeaderSlot(account))
	if err != nil {
		return nil, err
	}
	h := accountsecurity.DecodeHeader(raw)
	return boolWord(h.Compromised), nil
}

func (c *securityCall) roleOf(r securityRole) ([]byte, error) {
	account, err := c.address(0)
	if err != nil {
		return nil, err
	}
	active, _, err := c.role(r, account)
	return common.BytesToHash(active[:]).Bytes(), err
}

// pendingRoleOf returns (bool scheduled, address holder, uint256 effectiveAt).
func (c *securityCall) pendingRoleOf(r securityRole) ([]byte, error) {
	account, err := c.address(0)
	if err != nil {
		return nil, err
	}
	_, next, err := c.role(r, account)
	out := append(boolWord(next.Present), common.BytesToHash(next.Savior[:]).Bytes()...)
	return append(out, word(next.EffectiveAt)...), err
}

// spendingLimitOf returns (bool limited, uint256 limit, uint64 period, uint256
// available). Available is the maximum uint256 for unrestricted accounts.
func (c *securityCall) spendingLimitOf() ([]byte, error) {
	account, err := c.address(0)
	if err != nil {
		return nil, err
	}
	h, err := c.header(account)
	if err != nil {
		return nil, err
	}
	available := new(uint256.Int).SetAllOne()
	if h.Restricted() {
		available = h.Available()
	}
	amount, avail := h.Limit.Amount.Bytes32(), available.Bytes32()
	out := append(boolWord(h.Limited), amount[:]...)
	return append(append(out, word(uint64(h.Limit.Period))...), avail[:]...), nil
}

// pendingLimitOf returns (bool scheduled, uint256 limit, uint64 period, uint256
// effectiveAt). A scheduled removal has a zero period.
func (c *securityCall) pendingLimitOf() ([]byte, error) {
	account, err := c.address(0)
	if err != nil {
		return nil, err
	}
	h, err := c.header(account)
	if err != nil {
		return nil, err
	}
	if !h.Pending {
		return make([]byte, 128), nil
	}
	raw, err := c.load(accountsecurity.PendingSlot(account))
	if err != nil {
		return nil, err
	}
	p := accountsecurity.DecodePending(raw)
	var limit accountsecurity.Limit
	if p.Limit != nil {
		limit = *p.Limit
	}
	amount := limit.Amount.Bytes32()
	out := append(word(1), amount[:]...)
	return append(append(out, word(uint64(limit.Period))...), word(p.EffectiveAt)...), nil
}

// securitySlotAccess returns the cost of reading a slot of the system contract.
func (evm *EVM) securitySlotAccess(key common.Hash) uint64 {
	if _, warm := evm.StateDB.SlotInAccessList(accountsecurity.Address, key); warm {
		return params.WarmStorageAccessAmsterdam
	}
	return params.ColdStorageAccessAmsterdam
}

// maySpend reports whether an outflow is within the limit of the account,
// without recording it.
func (evm *EVM) maySpend(from common.Address, amount *uint256.Int) bool {
	if !evm.chainRules.IsAccountLimits || amount.IsZero() {
		return true
	}
	h := accountsecurity.Load(evm.StateDB, from, evm.Context.Time)
	return !h.Restricted() || !amount.Gt(h.Available())
}

// spend records an outflow, or reports false if it exceeds the limit.
func (evm *EVM) spend(from common.Address, amount *uint256.Int) bool {
	if !evm.chainRules.IsAccountLimits {
		return true
	}
	return accountsecurity.Debit(evm.StateDB, from, amount, evm.Context.Time)
}

// withLimitGas extends the dynamic gas of an opcode by the cost of the spending
// limit check, whenever outflow tells that ether leaves the executing account.
// The charge is in place while inner runs, since CALL derives the forwarded gas
// from what is left.
//
// Accounts without a limit pay nothing, although their header is read as well.
// To keep that read from being free, it only happens if the frame has at least
// minGas left, which the opcode is going to consume in any case.
func withLimitGas(inner gasFunc, minGas uint64, outflow func(evm *EVM, contract *Contract, stack *Stack) bool) gasFunc {
	return func(evm *EVM, contract *Contract, stack *Stack, mem *Memory, memorySize uint64) (GasCosts, error) {
		if evm.readOnly || contract.Gas.ExecutionGas < minGas || !outflow(evm, contract, stack) {
			return inner(evm, contract, stack, mem, memorySize)
		}
		var (
			self  = contract.Address()
			total uint64
			saved = contract.Gas
		)
		defer func() { contract.Gas = saved }()

		charge := func(cost uint64) bool {
			total += cost
			return contract.chargeExecution(cost, evm.Config.Tracer, tracing.GasChangeIgnored)
		}
		access := func(key common.Hash) bool {
			if !charge(evm.securitySlotAccess(key)) {
				return false
			}
			evm.StateDB.AddSlotToAccessList(accountsecurity.Address, key)
			return true
		}
		header := accountsecurity.HeaderSlot(self)
		current, original := evm.StateDB.GetStateAndCommittedState(accountsecurity.Address, header)
		h := accountsecurity.DecodeHeader(current)
		if !h.Restricted() {
			return inner(evm, contract, stack, mem, memorySize)
		}
		if !access(header) {
			return GasCosts{}, ErrOutOfGas
		}
		if h.Pending {
			if !access(accountsecurity.PendingSlot(self)) {
				return GasCosts{}, ErrOutOfGas
			}
			// Nothing is recorded anymore once a scheduled removal is effective.
			h = accountsecurity.Load(evm.StateDB, self, evm.Context.Time)
		}
		if h.Limited && !h.Compromised && current == original && !charge(params.StorageWriteAmsterdam) {
			return GasCosts{}, ErrOutOfGas
		}
		cost, err := inner(evm, contract, stack, mem, memorySize)
		if err != nil {
			return cost, err
		}
		if cost.ExecutionGas+total < total {
			return GasCosts{}, ErrGasUintOverflow
		}
		cost.ExecutionGas += total
		return cost, nil
	}
}

// enableAccountLimits charges the opcodes which can move ether out of the
// executing account for the spending limit check.
func enableAccountLimits(jt *JumpTable) {
	wrap := func(op OpCode, minGas uint64, outflow func(*EVM, *Contract, *Stack) bool) {
		jt[op].dynamicGas = withLimitGas(jt[op].dynamicGas, minGas, outflow)
	}
	// The others have paid a sufficient constant cost by then.
	wrap(CALL, params.CallValueTransferAmsterdam, func(evm *EVM, contract *Contract, stack *Stack) bool {
		return !stack.back(2).IsZero() && common.Address(stack.back(1).Bytes20()) != contract.Address()
	})
	create := func(evm *EVM, contract *Contract, stack *Stack) bool { return !stack.peek().IsZero() }
	wrap(CREATE, 0, create)
	wrap(CREATE2, 0, create)
	wrap(SELFDESTRUCT, 0, func(evm *EVM, contract *Contract, stack *Stack) bool {
		return common.Address(stack.peek().Bytes20()) != contract.Address() && !evm.StateDB.GetBalance(contract.Address()).IsZero()
	})
}
