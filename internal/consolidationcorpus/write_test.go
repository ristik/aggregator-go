package consolidationcorpus

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestWriteNewDirPreservesPublishedCorpus(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "version")
	old := Files{"manifest.json": []byte("{}"), "vector": []byte("published")}
	require.NoError(t, old.WriteNewDir(dir))
	require.Error(t, Files{"manifest.json": []byte("new")}.WriteNewDir(dir))
	got, err := ReadDir(dir)
	require.NoError(t, err)
	require.Equal(t, old, got)
}
