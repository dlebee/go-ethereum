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

package gasestimator

import (
	"context"
	"errors"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus/beacon"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/accountsecurity"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

// TestAccountLimits checks that the gas limit tried first is one the sender may
// pay for, and that the estimate of a limited sender includes its extra gas.
func TestAccountLimits(t *testing.T) {
	config := *params.MergedTestChainConfig
	config.AmsterdamTime, config.BogotaTime, config.AccountLimitsTime = new(uint64), new(uint64), new(uint64)

	from, to := common.HexToAddress("0xf00"), common.HexToAddress("0xf01")
	estimate := func(header accountsecurity.Header) (uint64, error) {
		alloc := core.SystemContractAllocs()
		alloc[from] = types.Account{Balance: big.NewInt(9 * params.Ether)}
		alloc[to] = types.Account{Balance: big.NewInt(params.Ether)}
		alloc[accountsecurity.Address] = types.Account{Nonce: 1, Balance: new(big.Int), Code: accountsecurity.Code,
			Storage: map[common.Hash]common.Hash{accountsecurity.HeaderSlot(from): header.Encode()}}
		genesis := &core.Genesis{Config: &config, Alloc: alloc, GasLimit: 60_000_000, Difficulty: new(big.Int)}
		chain, err := core.NewBlockChain(rawdb.NewMemoryDatabase(), genesis, beacon.New(ethash.NewFaker()), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer chain.Stop()
		statedb, err := chain.State()
		if err != nil {
			t.Fatal(err)
		}
		call := &core.Message{From: from, To: &to, Value: uint256.NewInt(1), GasPrice: uint256.NewInt(10 * params.GWei),
			GasFeeCap: uint256.NewInt(10 * params.GWei), GasTipCap: uint256.NewInt(params.GWei)}
		call.SkipNonceCheck()
		gas, _, err := Estimate(context.Background(), call, &Options{Config: &config, Chain: chain, Header: chain.CurrentHeader(), State: statedb}, 50_000_000)
		return gas, err
	}
	plain, err := estimate(accountsecurity.Header{})
	if err != nil {
		t.Fatal(err)
	}
	// 0.1 ether pay for 10M gas, less than the 50M tried otherwise
	var header accountsecurity.Header
	header.SetLimit(&accountsecurity.Limit{Amount: *uint256.NewInt(params.Ether / 10), Period: 86400}, 0)
	limited, err := estimate(header)
	if err != nil {
		t.Fatal(err)
	}
	if limited < plain+params.LimitedSenderGas || limited > (plain+params.LimitedSenderGas)*102/100 {
		t.Errorf("have estimate %d, want about %d", limited, plain+params.LimitedSenderGas)
	}
	header.Compromised = true
	if _, err := estimate(header); !errors.Is(err, core.ErrSpendingLimit) {
		t.Errorf("have error %v, want %v", err, core.ErrSpendingLimit)
	}
}
