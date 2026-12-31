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
	"encoding/json"
	"math/big"
	"math/rand"
	"os"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/accountsecurity"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

// limStep is one transaction of a trace, and the storage of the victim after it.
type limStep struct {
	Op     string `json:"op"`
	Now    uint64 `json:"now"`
	A      string `json:"a"` // first argument, hex
	B      string `json:"b"` // second argument, hex
	Caller string `json:"caller"`
	Due    string `json:"due"`    // of the change to confirm
	Fee    string `json:"fee"`    // prepaid by the victim, zero if sent by others
	Refund string `json:"refund"` // returned for unused gas
	Valid  bool   `json:"valid"`
	Ok     bool   `json:"ok"`

	Slots [6]common.Hash `json:"slots"`
}

type limTrace struct {
	Self  common.Address `json:"self"`
	Slots [6]common.Hash `json:"slots"`
	Steps []limStep      `json:"steps"`
}

// TestLimitTraces records random transactions, with a preference for boundary
// values, for replay in a formal model of the accounting. It only runs if
// ACCOUNT_LIMITS_TRACE names the output file.
func TestLimitTraces(t *testing.T) {
	path := os.Getenv("ACCOUNT_LIMITS_TRACE")
	if path == "" {
		t.Skip("ACCOUNT_LIMITS_TRACE not set")
	}
	const gas = 700_000
	var (
		traces []limTrace
		hex    = func(v *big.Int) string { return "0x" + v.Text(16) }
		slots  = func(e *limEnv) (out [6]common.Hash) {
			for i, key := range []common.Hash{accountsecurity.HeaderSlot(victim), accountsecurity.PendingSlot(victim), accountsecurity.SaviorSlot(victim), accountsecurity.NextSaviorSlot(victim), accountsecurity.GuardianSlot(victim), accountsecurity.NextGuardianSlot(victim)} {
				out[i] = e.db.GetState(limSystem, key)
			}
			return out
		}
	)
	for seed := int64(0); seed < 400; seed++ {
		rng := rand.New(rand.NewSource(seed))
		e := newLimEnv(t)
		if seed%4 == 0 {
			e = newBareLimEnv(t)
		}
		if seed%4 < 2 {
			e.db.SetState(limSystem, accountsecurity.GuardianSlot(victim), common.Hash{})
		}
		e.delegate(limCaller)
		if seed%4 == 3 {
			e.ok(victimKey, e.system("setSpendingLimit(uint256,uint64)", ether(20), limDay))
		}
		// The model has no balances, so never let this one be what stops a transfer.
		e.db.SetBalance(victim, new(uint256.Int).Lsh(uint256.NewInt(1), 100), tracing.BalanceChangeUnspecified)
		trace := limTrace{Self: victim, Slots: slots(e)}
		amount := func() *big.Int {
			h := e.header()
			switch rng.Intn(8) {
			case 0:
				return new(big.Int)
			case 1:
				return big.NewInt(1)
			case 2:
				return h.Limit.Amount.ToBig()
			case 3:
				return h.Available().ToBig()
			case 4:
				return new(big.Int).Add(h.Available().ToBig(), common.Big1)
			case 5:
				return accountsecurity.MaxLimit.ToBig()
			default:
				return new(big.Int).Rand(rng, ether(20))
			}
		}
		period := func() *big.Int {
			switch rng.Intn(8) {
			case 0:
				return big.NewInt(int64(rng.Intn(2)))
			case 1:
				return big.NewInt(1<<32 - int64(rng.Intn(2)))
			case 2, 3:
				return big.NewInt(int64(e.header().Limit.Period))
			default:
				return big.NewInt(1 + rng.Int63n(3*limDay))
			}
		}
		for i := 0; i < 40; i++ {
			// Advance to around a scheduled change, or by some other time.
			due := e.now
			if p := accountsecurity.DecodePending(slots(e)[1]); rng.Intn(2) == 0 && p.EffectiveAt > e.now {
				due = p.EffectiveAt
			} else if p := accountsecurity.DecodePendingSavior(slots(e)[3]); p.EffectiveAt > e.now {
				due = p.EffectiveAt
			} else if p := accountsecurity.DecodePendingSavior(slots(e)[5]); p.EffectiveAt > e.now {
				due = p.EffectiveAt
			}
			// Confirm a scheduled change while it is still waiting, every now and then
			var waiting []int
			if s := slots(e); accountsecurity.DecodeHeader(s[0]).Pending {
				waiting = append(waiting, 30)
			}
			confirm := len(waiting) > 0 && rng.Intn(3) == 0
			advance := rng.Intn(6)
			if confirm {
				advance = 3
			}
			switch advance {
			case 0:
				e.now = max(e.now, due-1+uint64(rng.Intn(3)))
			case 1, 2:
				e.now += uint64(rng.Intn(2 * limDay))
			case 3:
				e.now += uint64(rng.Intn(20))
			}
			var (
				step = limStep{Now: e.now, A: "0x0", B: "0x0", Caller: "0x0", Due: "0x0", Fee: "0x0", Refund: "0x0"}
				key  = victimKey
				tx   limTx
				tip  = []int64{0, 0, 0, 1, 20}[rng.Intn(5)]
			)
			op := rng.Intn(40)
			if confirm {
				op = waiting[rng.Intn(len(waiting))]
			}
			switch {
			case op < 6:
				v := amount()
				step.Op, step.A, tx = "transfer", hex(v), limTx{to: &safe, value: v}
			case op < 10:
				// Internal transfer by the code of the victim, paid by another account.
				v := amount()
				step.Op, step.A, key, tx = "transfer", hex(v), thiefKey, limTx{to: &victim, data: arg(safe, v)}
			case op < 15:
				a, p := amount(), period()
				step.Op, step.A, step.B, tx = "set_limit", hex(a), hex(p), e.system("setSpendingLimit(uint256,uint64)", a, p)
			case op < 17:
				step.Op, tx = "remove_limit", e.system("removeSpendingLimit()")
			case op < 21:
				to := []common.Address{savior, savior, thief, {}, {}, victim}[rng.Intn(6)]
				step.Op, step.A, tx = "set_savior", hex(to.Big()), e.system("setCompromisedSavior(address)", to)
			case (op == 21 || op == 22) && i > 15:
				step.Op, tx = "declare", e.system("declareCompromised()")
			case op >= 24 && op < 28:
				to := []common.Address{guardian, guardian, thief, {}, {}, victim}[rng.Intn(6)]
				step.Op, step.A, tx = "set_guardian", hex(to.Big()), e.system("setGuardian(address)", to)
			case op == 28 && i > 10:
				caller := guardian
				key = guardianKey
				switch rng.Intn(4) {
				case 0:
					key, caller = thiefKey, thief
				case 1, 2:
					key, caller = saviorKey, savior
				}
				step.Op, step.Caller, tx = "declare_for", hex(caller.Big()), e.system("declareCompromisedFor(address)", victim)
			case op > 36:
				// Mostly a tightening, by the guardian or others
				a, p := amount(), period()
				if l := e.header().Limit; rng.Intn(3) > 0 && l.Period > 0 {
					a, p = new(big.Int).Div(l.Amount.ToBig(), big.NewInt(1+rng.Int63n(3))), big.NewInt(int64(l.Period))
				}
				caller := guardian
				key = guardianKey
				if rng.Intn(6) == 0 {
					key, caller = thiefKey, thief
				}
				step.Op, step.Caller, step.A, step.B, tx = "lower_limit", hex(caller.Big()), hex(a), hex(p), e.system("lowerSpendingLimit(address,uint256,uint64)", victim, a, p)
			case op > 28:
				// Mostly by the guardian, and mostly for what is scheduled
				caller := guardian
				key = guardianKey
				if rng.Intn(5) == 0 {
					key, caller = thiefKey, thief
				}
				step.Caller = hex(caller.Big())
				a, p := new(big.Int), new(big.Int)
				pending := accountsecurity.DecodePending(slots(e)[1])
				if l := pending.Limit; l != nil {
					a, p = l.Amount.ToBig(), big.NewInt(int64(l.Period))
				}
				switch rng.Intn(15) {
				case 0:
					a = amount()
				case 1:
					p = period()
				case 2:
					pending.EffectiveAt++
				}
				due := new(big.Int).SetUint64(pending.EffectiveAt)
				step.Op, step.A, step.B, step.Due, tx = "confirm_limit", hex(a), hex(p), hex(due), e.system(confirmLimit, victim, a, p, due)
			default:
				caller := savior
				key = saviorKey
				if rng.Intn(2) == 0 {
					key, caller = thiefKey, thief
				}
				step.Op, step.Caller, tx = "sweep", hex(caller.Big()), e.system("saviorSweep(address,address,uint256)", victim, safe, 1)
			}
			tx.gas, tx.tip = gas, tip
			res, err := e.try(key, tx)
			step.Valid = err == nil
			if key == victimKey {
				price := big.NewInt((1 + tip) * params.GWei)
				step.Fee = hex(new(big.Int).Mul(big.NewInt(gas), price))
				if res != nil {
					step.Refund = hex(new(big.Int).Mul(new(big.Int).SetUint64(gas-res.UsedGas), price))
				}
			}
			step.Ok = err == nil && res.Err == nil
			step.Slots = slots(e)
			trace.Steps = append(trace.Steps, step)
		}
		traces = append(traces, trace)
	}
	out, err := json.Marshal(traces)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, out, 0o644); err != nil {
		t.Fatal(err)
	}
}
