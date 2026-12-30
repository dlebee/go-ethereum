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
	"context"
	"crypto/ecdsa"
	"encoding/binary"
	"maps"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus/beacon"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core/accountsecurity"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/core/vm/program"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethdb/pebble"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/holiman/uint256"
)

// BenchmarkAccountLimits executes a block of plain transfers, each from another
// sender, which is the worst case for the added lookup: one per 21000 gas. The
// state is on disk, and every iteration starts from a fresh state object.
func BenchmarkAccountLimits(b *testing.B) {
	const transfers, others = 1500, 50_000

	keys := make([]*ecdsa.PrivateKey, transfers)
	for i := range keys {
		keys[i], _ = crypto.ToECDSA(crypto.Keccak256(binary.BigEndian.AppendUint64(nil, uint64(i))))
	}
	record := accountsecurity.Header{}
	record.SetLimit(&accountsecurity.Limit{Amount: *uint256.MustFromBig(ether(1000)), Period: limDay}, 0)

	for _, bc := range []struct {
		name          string
		fork, limited bool
	}{{"before-fork", false, false}, {"not-opted-in", true, false}, {"limited", true, true}} {
		for _, sequential := range []bool{true, false} {
			name := bc.name + "/parallel"
			if sequential {
				name = bc.name + "/sequential"
			}
			b.Run(name, func(b *testing.B) {
				cfg := limConfig()
				if !bc.fork {
					cfg.AccountLimitsTime = nil
				}
				storage := make(map[common.Hash]common.Hash)
				alloc := maps.Clone(SystemContractAllocs())
				for i := 0; i < others; i++ { // unrelated accounts, all of them limited
					addr := common.BytesToAddress(crypto.Keccak256(binary.BigEndian.AppendUint64(nil, uint64(1<<32+i))))
					alloc[addr] = types.Account{Balance: ether(1)}
					storage[accountsecurity.HeaderSlot(addr)] = record.Encode()
				}
				for _, key := range keys {
					addr := crypto.PubkeyToAddress(key.PublicKey)
					alloc[addr] = types.Account{Balance: ether(100_000)}
					if bc.limited {
						storage[accountsecurity.HeaderSlot(addr)] = record.Encode()
					}
				}
				alloc[limSystem] = types.Account{Nonce: 1, Code: accountsecurity.Code, Balance: new(big.Int), Storage: storage}
				var (
					gspec  = &Genesis{Config: cfg, Alloc: alloc, GasLimit: 100_000_000}
					engine = beacon.New(ethash.NewFaker())
					signer = types.LatestSigner(cfg)
				)
				_, blocks, _ := GenerateChainWithGenesis(gspec, engine, 1, func(_ int, g *BlockGen) {
					for i, key := range keys {
						to := crypto.PubkeyToAddress(keys[(i+1)%len(keys)].PublicKey)
						g.AddTx(types.MustSignNewTx(key, signer, &types.DynamicFeeTx{
							ChainID: cfg.ChainID, To: &to, Value: big.NewInt(1), Gas: params.TxGas + params.LimitedSenderGas,
							GasFeeCap: big.NewInt(10 * params.GWei), GasTipCap: big.NewInt(1),
						}))
					}
				})
				pdb, err := pebble.New(b.TempDir(), 128, 128, "", false)
				if err != nil {
					b.Fatal(err)
				}
				db := rawdb.NewDatabase(pdb)
				defer db.Close()
				chain, err := NewBlockChain(db, gspec, engine, nil)
				if err != nil {
					b.Fatal(err)
				}
				defer chain.Stop()
				encoded, _ := rlp.EncodeToBytes(blocks[0].AccessList())
				rules := cfg.Rules(blocks[0].Number(), true, blocks[0].Time())

				b.ResetTimer()
				for b.Loop() {
					statedb, err := chain.State()
					if err != nil {
						b.Fatal(err)
					}
					if _, err := NewStateProcessor(chain).Process(context.Background(), blocks[0], statedb, nil, nil, vm.Config{DisableParallelExecution: sequential}, nil, nil); err != nil {
						b.Fatal(err)
					}
					if statedb.IntermediateRoot(rules) != blocks[0].Root() {
						b.Fatal("state root mismatch")
					}
				}
				b.ReportMetric(float64(b.Elapsed().Microseconds())/float64(b.N)/transfers, "µs/tx")
				b.ReportMetric(float64(blocks[0].GasUsed())/transfers, "gas/tx")
				b.ReportMetric(float64(len(encoded))/transfers, "BAL-bytes/tx")
			})
		}
	}
}

// BenchmarkAccountLimitsNested is the worst case for reads nobody pays for: one
// transaction makes many contracts send ether once each. None opted in.
func BenchmarkAccountLimitsNested(b *testing.B) {
	const calls = 1000
	sink := common.HexToAddress("0x51")
	alloc := maps.Clone(SystemContractAllocs())
	alloc[limSystem] = types.Account{Nonce: 1, Code: accountsecurity.Code, Balance: new(big.Int), Storage: map[common.Hash]common.Hash{}}
	for i := 0; i < 50_000; i++ {
		record := accountsecurity.Header{}
		record.SetLimit(&accountsecurity.Limit{Amount: *uint256.NewInt(1), Period: limDay}, 0)
		addr := common.BytesToAddress(crypto.Keccak256(binary.BigEndian.AppendUint64(nil, uint64(i))))
		alloc[limSystem].Storage[accountsecurity.HeaderSlot(addr)] = record.Encode()
	}
	code := program.New().Call(uint256.NewInt(0), sink, 1, 0, 0, 0, 0).Op(vm.STOP).Bytes()
	loop := program.New()
	for i := 0; i < calls; i++ {
		addr := common.BytesToAddress(crypto.Keccak256([]byte("sender"), binary.BigEndian.AppendUint64(nil, uint64(i))))
		alloc[addr] = types.Account{Nonce: 1, Code: code, Balance: big.NewInt(1000)}
		loop.Call(nil, addr, 0, 0, 0, 0, 0).Op(vm.POP)
	}
	entry := common.HexToAddress("0xe0")
	alloc[entry] = types.Account{Nonce: 1, Code: loop.Op(vm.STOP).Bytes(), Balance: new(big.Int)}
	alloc[sink] = types.Account{Nonce: 1, Balance: new(big.Int)}
	alloc[senderAddr] = types.Account{Balance: ether(100_000)}

	for _, name := range []string{"before-fork", "not-opted-in"} {
		b.Run(name, func(b *testing.B) {
			cfg := limConfig()
			if name == "before-fork" {
				cfg.AccountLimitsTime = nil
			}
			gspec := &Genesis{Config: cfg, Alloc: alloc, GasLimit: 100_000_000}
			engine := beacon.New(ethash.NewFaker())
			_, blocks, receipts := GenerateChainWithGenesis(gspec, engine, 1, func(_ int, g *BlockGen) {
				g.AddTx(types.MustSignNewTx(senderKey, types.LatestSigner(cfg), &types.DynamicFeeTx{
					ChainID: cfg.ChainID, To: &entry, Gas: params.MaxTxGas, GasFeeCap: big.NewInt(10 * params.GWei), GasTipCap: big.NewInt(1),
				}))
			})
			if receipts[0][0].Status != 1 {
				b.Fatal("transaction failed")
			}
			pdb, err := pebble.New(b.TempDir(), 128, 128, "", false)
			if err != nil {
				b.Fatal(err)
			}
			db := rawdb.NewDatabase(pdb)
			defer db.Close()
			chain, err := NewBlockChain(db, gspec, engine, nil)
			if err != nil {
				b.Fatal(err)
			}
			defer chain.Stop()
			encoded, _ := rlp.EncodeToBytes(blocks[0].AccessList())
			rules := cfg.Rules(blocks[0].Number(), true, blocks[0].Time())
			b.ResetTimer()
			for b.Loop() {
				statedb, err := chain.State()
				if err != nil {
					b.Fatal(err)
				}
				if _, err := NewStateProcessor(chain).Process(context.Background(), blocks[0], statedb, nil, nil, vm.Config{DisableParallelExecution: true}, nil, nil); err != nil {
					b.Fatal(err)
				}
				if statedb.IntermediateRoot(rules) != blocks[0].Root() {
					b.Fatal("state root mismatch")
				}
			}
			b.ReportMetric(float64(b.Elapsed().Microseconds())/float64(b.N)/calls, "µs/call")
			b.ReportMetric(float64(blocks[0].GasUsed())/calls, "gas/call")
			b.ReportMetric(float64(len(encoded))/calls, "BAL-bytes/call")
		})
	}
}
