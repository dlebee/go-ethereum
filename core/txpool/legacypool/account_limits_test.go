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

package legacypool

import (
	"errors"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/accountsecurity"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

// TestAccountLimits checks that the pool holds no more transactions of a limited
// sender than it can pay the fees of, and none of a compromised one.
func TestAccountLimits(t *testing.T) {
	config := *params.MergedTestChainConfig
	config.AmsterdamTime, config.BogotaTime, config.AccountLimitsTime = new(uint64), new(uint64), new(uint64)
	pool, key := setupPoolWithConfig(&config)
	defer pool.Close()

	const gas = 40000
	from := crypto.PubkeyToAddress(key.PublicKey)
	testAddBalance(pool, from, big.NewInt(params.Ether))

	var header accountsecurity.Header
	update := func(change func()) {
		change()
		pool.mu.Lock()
		pool.currentState.SetNonce(accountsecurity.Address, 1, tracing.NonceChangeUnspecified)
		pool.currentState.SetState(accountsecurity.Address, accountsecurity.HeaderSlot(from), header.Encode())
		pool.mu.Unlock()
	}
	check := func(pending, queued int) {
		t.Helper()
		<-pool.requestReset(nil, nil)
		if p, q := pool.Stats(); p != pending || q != queued {
			t.Fatalf("have %d pending and %d queued, want %d and %d", p, q, pending, queued)
		}
		if err := validatePoolInternals(pool); err != nil {
			t.Fatal(err)
		}
	}
	add := func(nonce, gas uint64, price int64, want error) {
		t.Helper()
		if err := pool.addRemoteSync(pricedTransaction(nonce, gas, big.NewInt(price), key)); !errors.Is(err, want) {
			t.Fatalf("nonce %d: have error %v, want %v", nonce, err, want)
		}
	}
	// The allowance covers the fees of three transactions
	update(func() {
		header.SetLimit(&accountsecurity.Limit{Amount: *uint256.NewInt(3 * gas), Period: 86400}, 0)
	})
	add(0, params.TxGas, 1, core.ErrIntrinsicGas) // LimitedSenderGas is missing
	add(0, gas, 1, nil)
	add(1, gas, 1, nil)
	add(2, gas, 2, core.ErrSpendingLimit)
	add(2, gas, 1, nil)
	add(3, gas, 1, core.ErrSpendingLimit)
	add(2, gas, 2, core.ErrSpendingLimit) // replacement
	check(3, 0)

	// What the allowance no longer covers together is dropped
	update(func() { header.Spent.SetUint64(gas) })
	check(2, 0)

	// Once spent, the remaining transactions can't be included
	update(func() { header.Spent.SetUint64(2*gas + 1) })
	check(0, 0)

	// Nor can any be, after the account was declared compromised
	update(func() { header.Spent.Clear() })
	add(0, gas, 1, nil)
	add(2, gas, 1, nil)
	check(1, 1)
	update(func() { header.Compromised = true })
	check(0, 0)
	add(0, gas, 1, core.ErrSpendingLimit)
}

// TestAccountLimitsPromotion checks that transactions arriving out of order are
// not promoted beyond what the allowance pays the fees of.
func TestAccountLimitsPromotion(t *testing.T) {
	config := *params.MergedTestChainConfig
	config.AmsterdamTime, config.BogotaTime, config.AccountLimitsTime = new(uint64), new(uint64), new(uint64)
	pool, key := setupPoolWithConfig(&config)
	defer pool.Close()

	const gas = 40000
	from := crypto.PubkeyToAddress(key.PublicKey)
	testAddBalance(pool, from, big.NewInt(params.Ether))

	var header accountsecurity.Header
	header.SetLimit(&accountsecurity.Limit{Amount: *uint256.NewInt(3 * gas), Period: 86400}, 0)
	pool.mu.Lock()
	pool.currentState.SetNonce(accountsecurity.Address, 1, tracing.NonceChangeUnspecified)
	pool.currentState.SetState(accountsecurity.Address, accountsecurity.HeaderSlot(from), header.Encode())
	pool.mu.Unlock()

	for nonce := uint64(1); nonce <= 40; nonce++ {
		if err := pool.addRemoteSync(pricedTransaction(nonce, gas, big.NewInt(1), key)); err != nil {
			t.Fatalf("nonce %d: %v", nonce, err)
		}
	}
	if err := pool.addRemoteSync(pricedTransaction(0, gas, big.NewInt(1), key)); err != nil {
		t.Fatal(err)
	}
	if pending, queued := pool.Stats(); pending != 3 || queued != 0 {
		t.Fatalf("have %d pending and %d queued, want 3 and 0", pending, queued)
	}
	if err := validatePoolInternals(pool); err != nil {
		t.Fatal(err)
	}
}
