//go:build rocksdb

package backend

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/aggregator-go/internal/smt/disk/rocksstore"
)

func TestConsistencyDisk(t *testing.T) {
	runConsistencyFixtures(t, func() Backend { return newTestDiskBackend(t) })
	checkConsistencyRounds(t, func(dir string) *DiskBackend {
		store, err := rocksstore.Open(dir, rocksstore.Options{})
		require.NoError(t, err)
		b, err := NewDiskBackend(store, diskBackendTestOptions())
		require.NoError(t, err)
		return b
	})
}

func BenchmarkConsistencyDisk(b *testing.B) {
	benchmarkConsistency(b, func(b *testing.B) Backend {
		store, err := rocksstore.Open(b.TempDir(), rocksstore.Options{DisableWAL: true, NoSyncWrites: true})
		require.NoError(b, err)
		tree, err := NewDiskBackend(store, diskBackendTestOptions())
		require.NoError(b, err)
		return tree
	})
}
