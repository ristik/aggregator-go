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
