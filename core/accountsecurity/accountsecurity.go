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
// Package accountsecurity implements the state layout and the accounting rules
// of protocol-enforced account spending limits. It holds no EVM or transaction
// logic, so that the state transition, the EVM and the transaction pool all
// decide on the same numbers.
//
// Every account owns six slots of the system contract, at address || field:
//
//	0 header   flags(8) | period(32) | updated(40) | limit(88) | spent(88)
//	1 pending  hasLimit(8) | period(32) | effectiveAt(40) | limit(88) | zero(88)
//	2 savior   address(160), right aligned
//	3 next     present(8) | zero(24) | effectiveAt(64) | address(160)
//	4 guardian address(160), right aligned
//	5 next     like field 3, for the guardian
//
// All enforcement data sits in the header, so an account that never opted in
// costs a single slot read, and a limited one a single additional write.
package accountsecurity

import (
	"encoding/binary"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/holiman/uint256"
)

const (
	flagLimited     = 1 << 0 // a spending limit is configured
	flagCompromised = 1 << 1 // the account was declared compromised
	flagPending     = 1 << 2 // the pending slot holds a scheduled weakening

	fieldHeader       = 0
	fieldPending      = 1
	fieldSavior       = 2
	fieldNextSavior   = 3
	fieldGuardian     = 4
	fieldNextGuardian = 5

	// Delay is the time in seconds before a security-weakening change applies.
	Delay = 14 * 24 * 60 * 60
)

var (
	// Address is the system contract. The value is a placeholder.
	Address = common.HexToAddress("0x0000000000000000000000000000000000005ec5")

	// Code is deployed at Address. It is a lone INVALID, so any way of running
	// it other than the natively handled CALL and STATICCALL halts.
	Code = []byte{0xfe}

	// SaviorApprovalSlot and GuardianApprovalSlot are where an account without a
	// key stores the address it agrees to, in its own transient storage. As for
	// the slots of ERC-1967, no preimage of the keys is known.
	SaviorApprovalSlot   = approvalSlot("accountsecurity.approval.savior")
	GuardianApprovalSlot = approvalSlot("accountsecurity.approval.guardian")

	// MaxLimit is the largest storable limit, 2^88-1 wei, about 309M ether.
	MaxLimit = new(uint256.Int).Sub(new(uint256.Int).Lsh(uint256.NewInt(1), 88), uint256.NewInt(1))
)

// State is the storage access needed by the accounting rules.
type State interface {
	GetState(common.Address, common.Hash) common.Hash
	SetState(common.Address, common.Hash, common.Hash) common.Hash
}

func approvalSlot(name string) common.Hash {
	key := new(uint256.Int).SetBytes(crypto.Keccak256([]byte(name)))
	return key.SubUint64(key, 1).Bytes32()
}

// Approval is the content of an approval slot for the given address. The first
// byte tells the removal, with the zero address, from a key never written.
func Approval(holder common.Address) (value common.Hash) {
	value[0] = 1
	copy(value[12:], holder[:])
	return value
}

func slot(addr common.Address, field byte) (key common.Hash) {
	copy(key[:], addr[:])
	key[31] = field
	return key
}

// HeaderSlot returns the only slot enforcement has to read for most accounts.
func HeaderSlot(addr common.Address) common.Hash { return slot(addr, fieldHeader) }

// HeaderOwner returns the account a slot is the header of, if it is one.
func HeaderOwner(key common.Hash) (common.Address, bool) {
	addr := common.BytesToAddress(key[:20])
	return addr, key == HeaderSlot(addr)
}

// PendingSlot returns the slot of a scheduled limit change.
func PendingSlot(addr common.Address) common.Hash { return slot(addr, fieldPending) }

// SaviorSlot returns the slot of the active savior.
func SaviorSlot(addr common.Address) common.Hash { return slot(addr, fieldSavior) }

// NextSaviorSlot returns the slot of a scheduled savior change.
func NextSaviorSlot(addr common.Address) common.Hash { return slot(addr, fieldNextSavior) }

// GuardianSlot returns the slot of the active guardian.
func GuardianSlot(addr common.Address) common.Hash { return slot(addr, fieldGuardian) }

// NextGuardianSlot returns the slot of a scheduled guardian change.
func NextGuardianSlot(addr common.Address) common.Hash { return slot(addr, fieldNextGuardian) }

// Limit is a token bucket configuration: Amount may leave at once, and what was
// spent is restored linearly over Period seconds. The outflow over any interval
// of t seconds is therefore at most Amount + Amount*t/Period.
type Limit struct {
	Amount uint256.Int
	Period uint32
}

// StrongerOrEqual reports whether l permits neither a larger burst nor a higher
// sustained rate than old.
func (l *Limit) StrongerOrEqual(old *Limit) bool {
	if l.Amount.Gt(&old.Amount) {
		return false
	}
	// l.Amount/l.Period <= old.Amount/old.Period; 88+32 bits can't overflow.
	a := new(uint256.Int).Mul(&l.Amount, uint256.NewInt(uint64(old.Period)))
	b := new(uint256.Int).Mul(&old.Amount, uint256.NewInt(uint64(l.Period)))
	return !a.Gt(b)
}

// Header is the decoded header slot.
type Header struct {
	Limited     bool
	Compromised bool
	Pending     bool
	Updated     uint64
	Limit       Limit
	Spent       uint256.Int
}

func putUint88(b []byte, v *uint256.Int) {
	full := v.Bytes32()
	copy(b[:11], full[21:])
}

// DecodeHeader unpacks a header slot.
func DecodeHeader(raw common.Hash) (h Header) {
	h.Limited = raw[0]&flagLimited != 0
	h.Compromised = raw[0]&flagCompromised != 0
	h.Pending = raw[0]&flagPending != 0
	h.Limit.Period = binary.BigEndian.Uint32(raw[1:5])
	h.Updated = uint64(raw[5])<<32 | uint64(binary.BigEndian.Uint32(raw[6:10]))
	h.Limit.Amount.SetBytes(raw[10:21])
	h.Spent.SetBytes(raw[21:32])
	return h
}

// Encode packs the header into its slot value.
func (h *Header) Encode() (raw common.Hash) {
	if h.Limited {
		raw[0] |= flagLimited
	}
	if h.Compromised {
		raw[0] |= flagCompromised
	}
	if h.Pending {
		raw[0] |= flagPending
	}
	binary.BigEndian.PutUint32(raw[1:5], h.Limit.Period)
	raw[5] = byte(h.Updated >> 32)
	binary.BigEndian.PutUint32(raw[6:10], uint32(h.Updated))
	putUint88(raw[10:21], &h.Limit.Amount)
	putUint88(raw[21:32], &h.Spent)
	return raw
}

// Restricted reports whether outflows of the account are subject to a check.
func (h *Header) Restricted() bool { return h.Limited || h.Compromised }

// Available returns how much may leave the account. It is only meaningful for
// restricted accounts whose header was settled to the current time.
func (h *Header) Available() *uint256.Int {
	if h.Compromised || !h.Limit.Amount.Gt(&h.Spent) {
		return new(uint256.Int)
	}
	return new(uint256.Int).Sub(&h.Limit.Amount, &h.Spent)
}

// settle restores the allowance accrued since the last update.
func (h *Header) settle(now uint64) {
	if !h.Limited || now <= h.Updated {
		return
	}
	restored := new(uint256.Int).Mul(&h.Limit.Amount, uint256.NewInt(now-h.Updated))
	restored.Div(restored, uint256.NewInt(uint64(h.Limit.Period)))
	if restored.Lt(&h.Spent) {
		h.Spent.Sub(&h.Spent, restored)
	} else {
		h.Spent.Clear()
	}
	h.Updated = now
}

// SetLimit installs a limit, keeping what was already spent. The carried amount
// is capped, so a full allowance is always restored within one period.
func (h *Header) SetLimit(l *Limit, now uint64) {
	if l == nil {
		h.Limited, h.Limit, h.Updated = false, Limit{}, 0
		h.Spent.Clear()
		return
	}
	h.Limited, h.Limit, h.Updated = true, *l, now
	if h.Spent.Gt(&l.Amount) {
		h.Spent.Set(&l.Amount)
	}
}

// PendingLimit is a scheduled weakening. A nil Limit removes the limit.
type PendingLimit struct {
	Limit       *Limit
	EffectiveAt uint64
}

// DecodePending unpacks a pending limit slot.
func DecodePending(raw common.Hash) (p PendingLimit) {
	p.EffectiveAt = uint64(raw[5])<<32 | uint64(binary.BigEndian.Uint32(raw[6:10]))
	if raw[0] != 0 {
		p.Limit = &Limit{Period: binary.BigEndian.Uint32(raw[1:5])}
		p.Limit.Amount.SetBytes(raw[10:21])
	}
	return p
}

// Encode packs the pending limit into its slot value.
func (p *PendingLimit) Encode() (raw common.Hash) {
	raw[5] = byte(p.EffectiveAt >> 32)
	binary.BigEndian.PutUint32(raw[6:10], uint32(p.EffectiveAt))
	if p.Limit != nil {
		raw[0] = 1
		binary.BigEndian.PutUint32(raw[1:5], p.Limit.Period)
		putUint88(raw[10:21], &p.Limit.Amount)
	}
	return raw
}

// PendingSavior is a scheduled change of the savior or, in its own slot, of the
// guardian. A zero address removes it.
type PendingSavior struct {
	Present     bool
	Savior      common.Address
	EffectiveAt uint64
}

// DecodePendingSavior unpacks a pending savior slot.
func DecodePendingSavior(raw common.Hash) PendingSavior {
	return PendingSavior{
		Present:     raw[0] != 0,
		EffectiveAt: binary.BigEndian.Uint64(raw[4:12]),
		Savior:      common.BytesToAddress(raw[12:]),
	}
}

// Encode packs the pending savior into its slot value.
func (p *PendingSavior) Encode() (raw common.Hash) {
	if !p.Present {
		return raw
	}
	raw[0] = 1
	binary.BigEndian.PutUint64(raw[4:12], p.EffectiveAt)
	copy(raw[12:], p.Savior[:])
	return raw
}

// Resolve decodes a header, applies a matured pending change and settles the
// bucket to the given time. The pending slot is only read when one is flagged.
func Resolve(raw common.Hash, pending func() common.Hash, now uint64) Header {
	h := DecodeHeader(raw)
	h.settle(now)
	if h.Pending && !h.Compromised {
		if p := DecodePending(pending()); now >= p.EffectiveAt {
			h.Pending = false
			h.SetLimit(p.Limit, now)
		}
	}
	return h
}

// Load returns the settled header of an account without modifying the state.
func Load(db State, addr common.Address, now uint64) Header {
	return Resolve(db.GetState(Address, HeaderSlot(addr)), func() common.Hash {
		return db.GetState(Address, PendingSlot(addr))
	}, now)
}

// Debit records an outflow of the account, and reports false without touching
// the state if the account may not spend that much.
func Debit(db State, addr common.Address, amount *uint256.Int, now uint64) bool {
	if amount.IsZero() {
		return true
	}
	h := Load(db, addr, now)
	if !h.Restricted() {
		return true
	}
	if amount.Gt(h.Available()) {
		return false
	}
	h.Spent.Add(&h.Spent, amount)
	db.SetState(Address, HeaderSlot(addr), h.Encode())
	return true
}

// Credit takes back a part of an earlier debit of the same transaction. It is
// used for returned gas only, never for incoming transfers.
func Credit(db State, addr common.Address, amount *uint256.Int, now uint64) {
	h := Load(db, addr, now)
	if !h.Limited || h.Spent.IsZero() || amount.IsZero() {
		return
	}
	if amount.Lt(&h.Spent) {
		h.Spent.Sub(&h.Spent, amount)
	} else {
		h.Spent.Clear()
	}
	db.SetState(Address, HeaderSlot(addr), h.Encode())
}
