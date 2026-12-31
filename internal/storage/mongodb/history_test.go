package mongodb

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"
)

func TestHistorySummary(t *testing.T) {
	zero, root := strings.Repeat("0", 64), strings.Repeat("1", 64)
	first := historyBlock{Index: 2, Root: root, Leaves: [][2]string{{"key", "value"}}}
	var s HistorySummary
	require.NoError(t, s.add(first))
	require.NoError(t, s.add(historyBlock{Position: 1, Index: 5, Previous: root, Root: root}))
	require.Equal(t, HistorySummary{First: 2, Last: 5, Previous: zero, Root: root, Blocks: 2, Changes: 1, Leaves: 1, Skipped: 2}, s)
	for _, bad := range []historyBlock{
		{Position: 2, Index: 6, Previous: zero, Root: zero},
		{Position: 2, Index: 6, Previous: root, Root: zero},
		{Position: 2, Index: 6, Previous: root, Root: root, Leaves: first.Leaves},
		{Position: 2, Index: 5, Previous: root, Root: root},
		{Position: 3, Index: 6, Previous: root, Root: root},
	} {
		copy := s
		require.Error(t, copy.add(bad))
	}
}

func TestHistoryPartialHeader(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "history")
	require.NoError(t, err)
	defer f.Close()
	for cut := 1; cut < len(historyHeader); cut++ {
		_, err := f.WriteString(historyHeader[:cut])
		require.NoError(t, err)
		_, err = f.Seek(0, 0)
		require.NoError(t, err)
		s, last, offset, err := historyPrefix(f)
		require.NoError(t, err)
		require.Empty(t, s)
		require.Nil(t, last)
		require.Zero(t, offset)
		pos, err := f.Seek(0, 1)
		require.NoError(t, err)
		require.Zero(t, pos)
		info, err := f.Stat()
		require.NoError(t, err)
		require.Zero(t, info.Size())
	}
}

func TestHistoryPrefix(t *testing.T) {
	const line = `{"position":0,"index":1,"root":"","previous":"","time":1,"certificate":"","leaves":[]}` + "\n"
	for _, input := range []string{"foreign", "foreign\n", historyHeader + "bad\n", historyHeader + line + line} {
		file := filepath.Join(t.TempDir(), "history")
		require.NoError(t, os.WriteFile(file, []byte(input), 0600))
		f, err := os.Open(file)
		require.NoError(t, err)
		_, _, _, err = historyPrefix(f)
		require.Error(t, err)
		require.NoError(t, f.Close())
	}
	f, err := os.CreateTemp(t.TempDir(), "history")
	require.NoError(t, err)
	defer f.Close()
	_, err = f.WriteString(historyHeader + line + "partial")
	require.NoError(t, err)
	_, err = f.Seek(0, 0)
	require.NoError(t, err)
	s, last, offset, err := historyPrefix(f)
	require.NoError(t, err)
	require.Equal(t, uint64(1), s.Blocks)
	require.Equal(t, line, string(last))
	require.Equal(t, int64(len(historyHeader+line)), offset)
}

func TestHistoryCertificate(t *testing.T) {
	root := make([]byte, 32)
	root[0] = 1
	uc := types.NewUnicityCertificate()
	uc.InputRecord = &types.InputRecord{Version: 1, RoundNumber: 1, Hash: root, Timestamp: 1755000000}
	uc.TRHash = make([]byte, 32)
	data, err := types.Cbor.Marshal(uc)
	require.NoError(t, err)
	b := historyBlock{Index: 1, Time: uc.InputRecord.Timestamp, Root: "01" + strings.Repeat("0", 62), Certificate: fmt.Sprintf("%x", data)}
	require.NoError(t, b.checkCertificate())
	b.Position = 1
	require.Error(t, b.checkCertificate())
	b.Position = 0
	b.Time++
	require.Error(t, b.checkCertificate())
}
