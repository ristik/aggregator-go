//go:build rocksdb

package round

import "testing"

func TestDiskRoundGap(t *testing.T) {
	testRoundGap(t, testDiskBFTShardConfig)
}
