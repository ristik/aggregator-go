package round

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	mongoContainer "github.com/testcontainers/testcontainers-go/modules/mongodb"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"go.mongodb.org/mongo-driver/mongo/readconcern"

	"github.com/unicitynetwork/aggregator-go/internal/storage/mongodb"
	"github.com/unicitynetwork/aggregator-go/internal/testutil"
	"github.com/unicitynetwork/aggregator-go/internal/testutil/mongotest"
)

func TestHistoryExport(t *testing.T) {
	ctx := t.Context()
	container, err := mongotest.Run(ctx, "mongo:7.0", mongoContainer.WithReplicaSet("rs0"))
	if err != nil {
		t.Skipf("MongoDB unavailable: %v", err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		require.NoError(t, container.Terminate(cleanup))
	})
	uri, err := container.ConnectionString(ctx)
	require.NoError(t, err)
	cfg := stubTestConfig("history_export")
	cfg.Database.URI = uri + "&directConnection=true"
	cfg.Database.ConnectTimeout = 10 * time.Second
	cfg.Database.ServerSelectionTimeout = 10 * time.Second
	cfg.Processing.CommitmentStreamBufferSize = 512
	cfg.Processing.CollectPhaseDuration = 150 * time.Millisecond
	storage, err := mongodb.NewStorage(ctx, cfg)
	require.NoError(t, err)
	defer storage.Close(ctx)
	client, err := mongo.Connect(ctx, options.Client().ApplyURI(cfg.Database.URI).SetReadConcern(readconcern.Majority()))
	require.NoError(t, err)
	defer client.Disconnect(ctx)
	db := client.Database(cfg.Database.Database)
	rm, fatal := startStubManager(t, ctx, cfg, storage)
	defer rm.Stop(ctx)
	require.NoError(t, rm.Activate(ctx))
	requireBlocksUpTo(t, ctx, storage, fatal, 2)
	submit := func(name string) {
		head := latestBlock(t, ctx, storage)
		for _, c := range testutil.CreateTestCertificationRequests(t, 3, name) {
			require.NoError(t, storage.CommitmentQueue().Store(ctx, c))
		}
		requireBlocksUpTo(t, ctx, storage, fatal, head+3)
	}
	submit("first")
	dir := t.TempDir()
	export := func(name string, from, through uint64) (mongodb.HistorySummary, error) {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_RDWR, 0600)
		require.NoError(t, err)
		defer f.Close()
		return mongodb.ExportHistory(ctx, db, f, from, through)
	}
	first, err := export("parts", 1, 0)
	require.NoError(t, err)
	require.Equal(t, uint64(3), first.Leaves)
	require.NoError(t, rm.Deactivate(ctx))
	require.NoError(t, rm.Activate(ctx))
	submit("second")
	require.NoError(t, rm.Deactivate(ctx))
	full, err := export("full", 1, 0)
	require.NoError(t, err)
	require.Equal(t, uint64(6), full.Leaves)
	require.Greater(t, full.Last, first.Last)
	require.Greater(t, full.Blocks, full.Changes)
	parts, err := export("parts", first.Last, 0)
	require.NoError(t, err)
	require.Equal(t, full, parts)
	read := func(name string) []byte {
		data, err := os.ReadFile(filepath.Join(dir, name))
		require.NoError(t, err)
		return data
	}
	require.Equal(t, read("full"), read("parts"))
	suffix, err := export("suffix", first.Last, full.Last)
	require.NoError(t, err)
	require.Equal(t, first.Last, suffix.First)
	require.Equal(t, full.Last, suffix.Last)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "foreign"), []byte("unrelated"), 0600))
	_, err = export("foreign", 1, 0)
	require.Error(t, err)
	require.Equal(t, []byte("unrelated"), read("foreign"))
	if checker := os.Getenv("HISTORY_CHECKER"); checker != "" {
		output, err := exec.CommandContext(ctx, checker, "--stub", filepath.Join(dir, "parts")).CombinedOutput()
		require.NoError(t, err, string(output))
		require.Contains(t, string(output), "leaves=6")
		t.Log(string(output))
	}
	// A hole in a batch and a missing change must both stop a fresh export.
	records := db.Collection("aggregator_records")
	var leaf bson.M
	require.NoError(t, records.FindOne(ctx, bson.M{"leafIndex": 0}).Decode(&leaf))
	_, err = records.DeleteOne(ctx, bson.M{"_id": leaf["_id"]})
	require.NoError(t, err)
	_, err = export("missing-leaf", 1, 0)
	require.ErrorContains(t, err, "invalid record at leaf")
	_, err = records.InsertOne(ctx, leaf)
	require.NoError(t, err)
	_, err = db.Collection("blocks").DeleteOne(ctx, bson.M{"index": leaf["blockNumber"]})
	require.NoError(t, err)
	_, err = export("missing-block", 1, 0)
	require.ErrorContains(t, err, "previous root mismatch")
}
