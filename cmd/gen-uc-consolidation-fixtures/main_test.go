package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/aggregator-go/internal/consolidationcorpus"
)

func TestFrozenCorpus(t *testing.T) {
	checkCorpus(t, "../../testdata/uc-consolidation/v1")
}

func TestGeneratedCorpus(t *testing.T) {
	generateDir := func() string {
		files, err := generate("test")
		require.NoError(t, err)
		dir := filepath.Join(t.TempDir(), "corpus")
		require.NoError(t, files.WriteNewDir(dir))
		return dir
	}
	first := checkCorpus(t, generateDir())
	second, err := consolidationcorpus.ReadDir(generateDir())
	require.NoError(t, err)
	require.Equal(t, first, second)
}

func checkCorpus(t *testing.T, dir string) consolidationcorpus.Files {
	t.Helper()
	all, err := consolidationcorpus.ReadDir(dir)
	require.NoError(t, err)
	require.NoError(t, all.CheckManifest())
	var m manifest
	require.NoError(t, all.Decode("manifest.json", &m))
	require.NotEmpty(t, m.Cases)
	cases := make(map[string]consolidationcorpus.Files)
	for _, c := range m.Cases {
		files := consolidationcorpus.Files{}
		for name, data := range all {
			if rel, ok := strings.CutPrefix(name, c.Name+"/"); ok {
				files[rel] = data
			}
		}
		cases[c.Name] = files
	}
	for _, c := range m.Cases {
		files := cases[c.Name]
		var want consolidationcorpus.Result
		require.NoError(t, files.Decode(consolidationcorpus.FileExpected, &want))
		if c.Kind == "negative" {
			var delta negativeExpected
			require.NoError(t, files.Decode(consolidationcorpus.FileExpected, &delta))
			require.Contains(t, cases, delta.Base)
			files = cases[delta.Base].Clone()
			for _, name := range delta.ChangedFiles {
				require.Contains(t, cases[c.Name], name)
				files[name] = cases[c.Name][name]
			}
			for _, name := range delta.RemovedFiles {
				delete(files, name)
			}
			require.NotEqual(t, consolidationcorpus.StageOK, want.Stage, c.Name)
		} else {
			require.Equal(t, consolidationcorpus.StageOK, want.Stage, c.Name)
		}
		got, err := consolidationcorpus.Evaluate(files)
		require.NoError(t, err, c.Name)
		if c.Kind == "negative" {
			require.Equal(t, want.Stage, got.Stage, c.Name)
			require.Equal(t, want.Outcome, got.Outcome, c.Name)
			require.Equal(t, want.PipelineOutcome, got.PipelineOutcome, c.Name)
			require.Equal(t, want.RPC, got.RPC, c.Name)
			require.Empty(t, got.Bundle, c.Name)
		} else {
			require.Equal(t, &want, got, c.Name)
		}
		require.Equal(t, c.Outcome, got.Outcome, c.Name)
	}
	return all
}
