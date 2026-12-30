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

package blobpool

import (
	"crypto/ecdsa"
	"errors"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/accountsecurity"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/types/bal"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

// TestAccountLimits checks that the pool holds no more transactions of a limited
// sender than it can pay the fees of, and none of a compromised one, although
// the sender itself did nothing in the block changing that.
func TestAccountLimits(t *testing.T) {
	config := *params.MergedTestChainConfig
	config.AmsterdamTime, config.BogotaTime, config.AccountLimitsTime = new(uint64), new(uint64), new(uint64)

	for _, withAccessList := range []bool{true, false} {
		var (
			spender, _  = crypto.GenerateKey()
			declared, _ = crypto.GenerateKey()
			keys        = []*ecdsa.PrivateKey{spender, declared}
			headers     [2]accountsecurity.Header
		)
		statedb, _ := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
		chain := &testBlockChain{config: &config, basefee: uint256.NewInt(1), blobfee: uint256.NewInt(1), statedb: statedb}
		statedb.SetNonce(accountsecurity.Address, 1, tracing.NonceChangeUnspecified)

		tx := func(nonce uint64, key *ecdsa.PrivateKey) *types.Transaction {
			inner := makeUnsignedTx(nonce, 1, 1, 1)
			inner.Gas = 40000
			return types.MustSignNewTx(key, types.LatestSigner(&config), inner)
		}
		// The allowance covers the fees of two transactions
		fees := uint64(40000 + params.BlobTxBlobGasPerBlob)
		store := func(i int) (common.Hash, common.Hash) {
			slot, value := accountsecurity.HeaderSlot(crypto.PubkeyToAddress(keys[i].PublicKey)), headers[i].Encode()
			statedb.SetState(accountsecurity.Address, slot, value)
			return slot, value
		}
		now := chain.CurrentBlock().Time
		for i, key := range keys {
			statedb.AddBalance(crypto.PubkeyToAddress(key.PublicKey), uint256.NewInt(params.Ether), tracing.BalanceChangeUnspecified)
			headers[i].SetLimit(&accountsecurity.Limit{Amount: *uint256.NewInt(2 * fees), Period: 1 << 31}, now)
			store(i)
		}
		pool := New(Config{Datadir: t.TempDir()}, chain, nil)
		if err := pool.Init(1, chain.CurrentBlock(), newReserver()); err != nil {
			t.Fatalf("failed to create blob pool: %v", err)
		}
		for i, key := range keys {
			for nonce, want := range []error{nil, nil, core.ErrSpendingLimit} {
				if err := pool.Add([]*types.Transaction{tx(uint64(nonce), key)}, true)[0]; !errors.Is(err, want) {
					t.Fatalf("sender %d nonce %d: have error %v, want %v", i, nonce, err, want)
				}
			}
		}
		// The next block uses up a part of the first allowance, and declares the
		// second account compromised.
		headers[0].Spent.SetUint64(1)
		headers[1].Compromised = true
		changes := bal.NewConstructionBlockAccessList()
		for i := range keys {
			slot, value := store(i)
			changes.StorageWrite(1, accountsecurity.Address, slot, value)
		}
		head := chain.CurrentBlock()
		header := &types.Header{Number: new(big.Int).Add(head.Number, common.Big1), Difficulty: common.Big0, Time: head.Time, GasLimit: head.GasLimit, BaseFee: head.BaseFee}
		block := types.NewBlockWithHeader(header)
		if withAccessList {
			block = block.WithAccessList(changes.ToEncodingObj())
		}
		chain.blocks = map[uint64]*types.Block{header.Number.Uint64(): block}
		pool.Reset(head, header)
		verifyPoolInternals(t, pool)

		// Without an access list, a lower allowance is only noticed once the
		// sender transacts. Declared accounts are always looked for.
		left := 1
		if !withAccessList {
			left = 2
		}
		if have := len(pool.index[crypto.PubkeyToAddress(spender.PublicKey)]); have != left {
			t.Errorf("access list %v: have %d transactions of the spender, want %d", withAccessList, have, left)
		}
		if have := len(pool.index[crypto.PubkeyToAddress(declared.PublicKey)]); have != 0 {
			t.Errorf("access list %v: have %d transactions of the compromised account, want none", withAccessList, have)
		}
		pool.Close()
	}
}
