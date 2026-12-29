package backend

import (
	"fmt"
	"math/rand/v2"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/aggregator-go/pkg/api"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/zkverifier/rsmt"
)

func BenchmarkConsistencyMemory(b *testing.B) {
	benchmarkConsistency(b, func(*testing.B) Backend { return consistencyMemory() })
}

func benchmarkConsistency(b *testing.B, open func(*testing.B) Backend) {
	for _, old := range []int{1_000_000, 100_000_000} {
		b.Run(fmt.Sprintf("old=%d", old), func(b *testing.B) {
			tree := open(b)
			defer func() { require.NoError(b, tree.Close()) }()
			rng := rand.NewChaCha8([32]byte{99})
			for offset := 0; offset < old; offset += 20_000 {
				inputs := make([]LeafInput, 20_000)
				for i := range inputs {
					key := make([]byte, 32)
					rng.Read(key)
					inputs[i] = LeafInput{Key: key, Value: key}
				}
				s, err := tree.CreateSnapshot(b.Context())
				require.NoError(b, err)
				r, err := s.AddLeavesClassified(b.Context(), inputs)
				require.NoError(b, err)
				require.NoError(b, r.ValidateAllAccepted(len(inputs)))
				require.NoError(b, s.Commit(b.Context(), CommitMetadata{BlockNumber: api.NewBigIntFromUint64(uint64(offset/20_000 + 1)), RootHash: r.CandidateRoot}))
			}
			for _, count := range []int{1_000, 10_000, 20_000} {
				b.Run(fmt.Sprintf("batch=%d", count), func(b *testing.B) {
					measureConsistency(b, tree, count)
				})
			}
		})
	}
}

func measureConsistency(b *testing.B, tree Backend, count int) {
	ctx := b.Context()
	rng := rand.NewChaCha8([32]byte{42})
	inputs := make([]LeafInput, count)
	accepted := make([]ConsistencyLeaf, count)
	const referenceTime = 1755000000
	for i := range inputs {
		key, tx := make([]byte, 32), make([]byte, 32)
		rng.Read(key)
		rng.Read(tx)
		inputs[i] = LeafInput{Key: key, Value: api.LeafValue(tx, referenceTime)}
		accepted[i] = ConsistencyLeaf{StateID: key, TransactionHash: tx}
	}
	b.Run("off", func(b *testing.B) {
		b.ReportAllocs()
		var reads int
		for range b.N {
			s, err := tree.CreateSnapshot(ctx)
			if err != nil {
				b.Fatal(err)
			}
			r, err := s.AddLeavesClassified(ctx, inputs)
			if err != nil {
				b.Fatal(err)
			}
			reads += r.Stats.NodeReads
			s.Discard(ctx)
		}
		b.ReportMetric(float64(reads)/float64(b.N), "reads/op")
	})
	s, err := tree.CreateSnapshot(ctx)
	require.NoError(b, err)
	defer s.Discard(ctx)
	r, err := s.AddLeavesClassified(ctx, inputs)
	require.NoError(b, err)
	require.NoError(b, r.ValidateAllAccepted(count))
	b.Run("proof", func(b *testing.B) {
		var reads int64
		disk, onDisk := tree.(*DiskBackend)
		if onDisk {
			reads = disk.store.Counters().NodePointReads
		}
		b.ReportAllocs()
		var proof []byte
		b.ResetTimer()
		for range b.N {
			proof, err = s.ConsistencyProof(ctx, accepted, referenceTime, 64<<20)
			if err != nil {
				b.Fatal(err)
			}
		}
		b.StopTimer()
		if onDisk {
			reads = disk.store.Counters().NodePointReads - reads
		}
		b.ReportMetric(float64(reads)/float64(b.N), "reads/op")
		b.ReportMetric(float64(len(proof)), "proof-B/op")
		env, err := rsmt.DecodeEnvelope(proof)
		require.NoError(b, err)
		old, err := rsmt.RootFromBytes(r.OldRoot)
		require.NoError(b, err)
		next, err := rsmt.RootFromBytes(r.CandidateRoot)
		require.NoError(b, err)
		require.NoError(b, rsmt.Verify(env, old, next, referenceTime))
	})
}
