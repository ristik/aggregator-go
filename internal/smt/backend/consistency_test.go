package backend

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math/rand"
	"os"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/zkverifier/rsmt"

	"github.com/unicitynetwork/aggregator-go/internal/smt"
	"github.com/unicitynetwork/aggregator-go/pkg/api"
)

func consistencyMemory() *MemoryBackend {
	return NewMemoryBackend(smt.NewThreadSafeSMT(smt.NewSparseMerkleTree(api.SHA256, 256)))
}

func TestConsistencyMemory(t *testing.T) {
	runConsistencyFixtures(t, func() Backend { return consistencyMemory() })
	checkConsistencyRounds(t, nil)
}

func runConsistencyFixtures(t *testing.T, open func() Backend) {
	t.Helper()
	var vectors struct {
		Time     uint64 `json:"reference_time"`
		SeedTime uint64 `json:"seed_reference_time"`
		Fixtures []struct {
			Name     string
			Seed     [][2]string `json:"seed_batch"`
			Batch    [][2]string
			Previous string `json:"prev_root"`
			Next     string `json:"new_root"`
			Envelope string
		}
	}
	raw, err := os.ReadFile("testdata/fixtures.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &vectors))
	require.NotEmpty(t, vectors.Fixtures)
	for _, f := range vectors.Fixtures {
		t.Run(f.Name, func(t *testing.T) {
			b := open()
			defer func() { require.NoError(t, b.Close()) }()
			seed, err := b.CreateSnapshot(t.Context())
			require.NoError(t, err)
			applyConsistency(t, seed, decodePairs(t, f.Seed), vectors.SeedTime)
			commitConsistency(t, seed, 1)
			s, err := b.CreateSnapshot(t.Context())
			require.NoError(t, err)
			defer s.Discard(t.Context())
			accepted := applyConsistency(t, s, decodePairs(t, f.Batch), vectors.Time)
			require.Equal(t, f.Previous, hex.EncodeToString(proofRoot(s.BaseRoot())))
			require.Equal(t, f.Envelope, hex.EncodeToString(checkConsistency(t, s, accepted, vectors.Time)))
			root, err := s.RootHashRaw(t.Context())
			require.NoError(t, err)
			require.Equal(t, f.Next, hex.EncodeToString(proofRoot(root)))
		})
	}
}

func decodePairs(t *testing.T, pairs [][2]string) []ConsistencyLeaf {
	t.Helper()
	var leaves []ConsistencyLeaf
	for _, p := range pairs {
		key, err := hex.DecodeString(p[0])
		require.NoError(t, err)
		tx, err := hex.DecodeString(p[1])
		require.NoError(t, err)
		leaves = append(leaves, ConsistencyLeaf{StateID: key, TransactionHash: tx})
	}
	return leaves
}

func applyConsistency(t *testing.T, s Snapshot, batch []ConsistencyLeaf, time uint64) []ConsistencyLeaf {
	t.Helper()
	inputs := make([]LeafInput, len(batch))
	for i, leaf := range batch {
		inputs[i] = LeafInput{Key: leaf.StateID, Value: api.LeafValue(leaf.TransactionHash, time)}
	}
	result, err := s.AddLeavesClassified(t.Context(), inputs)
	require.NoError(t, err)
	var accepted []ConsistencyLeaf
	for _, i := range result.AcceptedIndexes {
		accepted = append(accepted, batch[i])
	}
	return accepted
}

func commitConsistency(t *testing.T, s Snapshot, number uint64) {
	t.Helper()
	root, err := s.RootHashRaw(t.Context())
	require.NoError(t, err)
	require.NoError(t, s.Commit(t.Context(), CommitMetadata{BlockNumber: api.NewBigIntFromUint64(number), RootHash: root}))
}

func proofRoot(root []byte) []byte {
	if bytes.Equal(root, make([]byte, 32)) {
		return nil
	}
	return root
}

func checkConsistency(t *testing.T, s Snapshot, batch []ConsistencyLeaf, time uint64) []byte {
	t.Helper()
	before := slices.Clone(batch)
	proof, err := s.ConsistencyProof(t.Context(), batch, time, 64<<20)
	require.NoError(t, err)
	require.Equal(t, before, batch)
	env, err := rsmt.DecodeEnvelope(proof)
	require.NoError(t, err)
	require.Len(t, env.Leaves, len(batch))
	old, err := rsmt.RootFromBytes(proofRoot(s.BaseRoot()))
	require.NoError(t, err)
	root, err := s.RootHashRaw(t.Context())
	require.NoError(t, err)
	next, err := rsmt.RootFromBytes(proofRoot(root))
	require.NoError(t, err)
	require.NoError(t, rsmt.Verify(env, old, next, time))
	exact, err := s.ConsistencyProof(t.Context(), batch, time, len(proof))
	require.NoError(t, err)
	require.Equal(t, proof, exact)
	short, err := s.ConsistencyProof(t.Context(), batch, time, len(proof)-1)
	require.ErrorIs(t, err, ErrConsistencyProofTooLarge)
	require.Nil(t, short)
	return proof
}

func checkConsistencyRounds(t *testing.T, reopen func(string) *DiskBackend) {
	t.Helper()
	rng := rand.New(rand.NewSource(42))
	for _, prefix := range []int{0, 13, 247} {
		dir := t.TempDir()
		memory := consistencyMemory()
		var old []ConsistencyLeaf
		for round := uint64(1); round <= 12; round++ {
			backends := []Backend{memory}
			if reopen != nil {
				backends = append(backends, reopen(dir))
			}
			var batch []ConsistencyLeaf
			for range 1 + rng.Intn(80) {
				key, tx := make([]byte, 32), make([]byte, 32)
				rng.Read(key)
				rng.Read(tx)
				for bit := range prefix {
					key[bit/8] &= ^(byte(0x80) >> (bit % 8))
				}
				batch = append(batch, ConsistencyLeaf{StateID: key, TransactionHash: tx})
			}
			batch = append(batch, batch[0], ConsistencyLeaf{StateID: batch[0].StateID, TransactionHash: make([]byte, 32)})
			if len(old) > 0 {
				batch = append(batch, old[rng.Intn(len(old))])
			}
			rng.Shuffle(len(batch), func(i, j int) { batch[i], batch[j] = batch[j], batch[i] })
			forkKey := slices.Clone(batch[0].StateID)
			forkKey[31] ^= 1
			forkBatch := []ConsistencyLeaf{{StateID: forkKey, TransactionHash: batch[0].TransactionHash}, batch[0]}
			var expected, forkProof []byte
			for _, b := range backends {
				s, err := b.CreateSnapshot(t.Context())
				require.NoError(t, err)
				mid := len(batch) / 2
				accepted := applyConsistency(t, s, batch[:mid], round)
				accepted = append(accepted, applyConsistency(t, s, batch[mid:], round)...)
				slices.Reverse(accepted)
				proof := checkConsistency(t, s, accepted, round)
				if b == memory {
					expected = proof
					old = append(old, accepted...)
				} else {
					require.True(t, bytes.Equal(expected, proof), "prefix %d round %d", prefix, round)
				}
				child, err := s.Fork(t.Context())
				require.NoError(t, err)
				childBatch := applyConsistency(t, child, forkBatch, round+1)
				childProof := checkConsistency(t, child, childBatch, round+1)
				if b == memory {
					forkProof = childProof
				} else {
					require.True(t, bytes.Equal(forkProof, childProof), "fork prefix %d round %d", prefix, round)
				}
				child.Discard(t.Context())
				commitConsistency(t, s, round)
				if b != memory {
					require.NoError(t, b.Close())
				}
			}
		}
	}
}

func TestConsistencyRejectsInvalidBatch(t *testing.T) {
	s, err := consistencyMemory().CreateSnapshot(t.Context())
	require.NoError(t, err)
	leaf := ConsistencyLeaf{StateID: make([]byte, 32), TransactionHash: []byte("tx")}
	applyConsistency(t, s, []ConsistencyLeaf{leaf}, 1)
	for _, batch := range [][]ConsistencyLeaf{
		{leaf, leaf},
		{{StateID: leaf.StateID, TransactionHash: []byte("other")}},
		{{StateID: make([]byte, 31), TransactionHash: leaf.TransactionHash}},
		{{StateID: leaf.StateID, TransactionHash: make([]byte, 65536)}},
		{{StateID: bytes.Repeat([]byte{1}, 32), TransactionHash: leaf.TransactionHash}},
	} {
		proof, err := s.ConsistencyProof(t.Context(), batch, 1, 1<<20)
		require.Error(t, err)
		require.Nil(t, proof)
	}
	_, err = s.ConsistencyProof(t.Context(), []ConsistencyLeaf{leaf}, 2, 1<<20)
	require.Error(t, err)
}
