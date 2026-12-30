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
package accountsecurity

import (
	"math/rand"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/holiman/uint256"
)

type memState map[common.Hash]common.Hash

func (m memState) GetState(_ common.Address, k common.Hash) common.Hash { return m[k] }
func (m memState) SetState(_ common.Address, k, v common.Hash) common.Hash {
	prev := m[k]
	m[k] = v
	return prev
}

func TestEncoding(t *testing.T) {
	h := Header{Limited: true, Compromised: true, Pending: true, Updated: 1<<40 - 2, Limit: Limit{Amount: *MaxLimit, Period: 1<<32 - 1}}
	h.Spent.SetUint64(12345)
	if got := DecodeHeader(h.Encode()); got != h {
		t.Fatalf("header: got %+v want %+v", got, h)
	}
	p := PendingLimit{Limit: &Limit{Amount: *uint256.NewInt(7), Period: 9}, EffectiveAt: 1<<40 - 3}
	if got := DecodePending(p.Encode()); *got.Limit != *p.Limit || got.EffectiveAt != p.EffectiveAt {
		t.Fatalf("pending: got %+v want %+v", got, p)
	}
	s := PendingSavior{Present: true, Savior: common.Address{0xff, 19: 0x01}, EffectiveAt: 1<<64 - 1}
	if got := DecodePendingSavior(s.Encode()); got != s {
		t.Fatalf("savior: got %+v want %+v", got, s)
	}
}

func TestStrongerOrEqual(t *testing.T) {
	limit := func(amount uint64, period uint32) *Limit {
		return &Limit{Amount: *uint256.NewInt(amount), Period: period}
	}
	for _, tc := range []struct {
		new, old *Limit
		want     bool
	}{
		{limit(100, 10), limit(100, 10), true},
		{limit(99, 10), limit(100, 10), true},
		{limit(101, 10), limit(100, 10), false},  // larger burst
		{limit(101, 100), limit(100, 10), false}, // larger burst, lower rate
		{limit(50, 5), limit(100, 10), true},     // smaller burst, same rate
		{limit(50, 4), limit(100, 10), false},    // smaller burst, higher rate
		{limit(0, 1), limit(100, 10), true},
	} {
		if got := tc.new.StrongerOrEqual(tc.old); got != tc.want {
			t.Errorf("%v vs %v: got %v", tc.new, tc.old, got)
		}
	}
}

// TestOutflowBound drives the bucket with a greedy random spender and checks
// every interval, not just those from the start, against the documented bound.
func TestOutflowBound(t *testing.T) {
	for seed := int64(0); seed < 200; seed++ {
		var (
			rng    = rand.New(rand.NewSource(seed))
			db     = memState{}
			addr   = common.Address{1}
			limit  = uint64(1 + rng.Intn(1_000_000))
			period = uint64(1 + rng.Intn(1000))
			now    = uint64(1_000_000)
			h      = Header{}
			times  []uint64
			spends []uint64
		)
		h.SetLimit(&Limit{Amount: *uint256.NewInt(limit), Period: uint32(period)}, now)
		db.SetState(Address, HeaderSlot(addr), h.Encode())

		for i := 0; i < 150; i++ {
			now += uint64(rng.Intn(int(period)/4 + 2))
			load := Load(db, addr, now)
			have := load.Available().Uint64()
			if Debit(db, addr, uint256.NewInt(have+1), now) {
				t.Fatalf("seed %d: overspending accepted", seed)
			}
			amount := have
			if rng.Intn(3) == 0 {
				amount = uint64(rng.Int63n(int64(have) + 1))
			}
			if !Debit(db, addr, uint256.NewInt(amount), now) {
				t.Fatalf("seed %d: available amount rejected", seed)
			}
			times, spends = append(times, now), append(spends, amount)
		}
		for i := range times {
			var sum uint64
			for j := i; j < len(times); j++ {
				sum += spends[j]
				if bound := limit + limit*(times[j]-times[i])/period; sum > bound {
					t.Fatalf("seed %d: spent %d in %ds, bound %d", seed, sum, times[j]-times[i], bound)
				}
			}
		}
	}
}
