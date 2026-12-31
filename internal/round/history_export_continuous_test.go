package round

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
	mongoContainer "github.com/testcontainers/testcontainers-go/modules/mongodb"
	redisContainer "github.com/testcontainers/testcontainers-go/modules/redis"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"go.mongodb.org/mongo-driver/mongo/readconcern"

	"github.com/unicitynetwork/aggregator-go/internal/events"
	"github.com/unicitynetwork/aggregator-go/internal/ha/state"
	"github.com/unicitynetwork/aggregator-go/internal/logger"
	"github.com/unicitynetwork/aggregator-go/internal/models"
	"github.com/unicitynetwork/aggregator-go/internal/smt"
	"github.com/unicitynetwork/aggregator-go/internal/storage/mongodb"
	redisStorage "github.com/unicitynetwork/aggregator-go/internal/storage/redis"
	"github.com/unicitynetwork/aggregator-go/internal/testutil"
	"github.com/unicitynetwork/aggregator-go/internal/testutil/mongotest"
	"github.com/unicitynetwork/aggregator-go/pkg/api"
)

// Resumes one export while blocks are finalized, across a node which dies while
// finalizing and the node which takes over. Redis puts the records through the
// precollector, which stages them before their block.
func TestHistoryExportWhileFinalizing(t *testing.T) {
	ctx := t.Context()
	mc, err := mongotest.Run(ctx, "mongo:7.0", mongoContainer.WithReplicaSet("rs0"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = mc.Terminate(context.Background()) })
	rc, err := redisContainer.Run(ctx, "redis:7-alpine")
	require.NoError(t, err)
	t.Cleanup(func() { _ = rc.Terminate(context.Background()) })
	uri, err := mc.ConnectionString(ctx)
	require.NoError(t, err)
	cfg := stubTestConfig("review_export")
	cfg.Database.URI = uri + "&directConnection=true"
	cfg.Database.ConnectTimeout = 10 * time.Second
	cfg.Database.ServerSelectionTimeout = 10 * time.Second
	cfg.Processing.CommitmentStreamBufferSize = 512
	cfg.Processing.CollectPhaseDuration = 20 * time.Millisecond
	cfg.BFT.StubDelay = 20 * time.Millisecond
	cfg.Storage.UseRedisForCommitments = true
	storage, err := mongodb.NewStorage(ctx, cfg)
	require.NoError(t, err)
	require.NoError(t, storage.Initialize(ctx))
	ruri, err := rc.ConnectionString(ctx)
	require.NoError(t, err)
	ropt, err := redis.ParseURL(ruri)
	require.NoError(t, err)

	start := func(c context.Context, server string) (*RoundManager, *redisStorage.CommitmentStorage, <-chan events.Event) {
		log, lerr := logger.New("error", "text", "stdout", false)
		require.NoError(t, lerr)
		q := redisStorage.NewCommitmentStorage(redis.NewClient(ropt), "review", server, redisStorage.DefaultBatchConfig(), log)
		require.NoError(t, q.Initialize(c))
		bus := events.NewEventBus(log)
		fatal := bus.Subscribe(events.TopicFatalError)
		tree := smt.NewThreadSafeSMT(smt.NewSparseMerkleTree(api.SHA256, api.StateTreeKeyLengthBits))
		rm, err := NewRoundManager(c, &cfg, log, q, storage, nil, state.NewSyncStateTracker(), nil, bus, tree, nil)
		require.NoError(t, err)
		require.NoError(t, rm.Start(c))
		require.NoError(t, rm.Activate(c))
		return rm, q, fatal
	}
	client, err := mongo.Connect(ctx, options.Client().ApplyURI(cfg.Database.URI).SetReadConcern(readconcern.Majority()))
	require.NoError(t, err)
	db := client.Database(cfg.Database.Database)

	dir := t.TempDir()
	export := func(name string, from uint64) (mongodb.HistorySummary, error) {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_RDWR, 0600)
		require.NoError(t, err)
		defer f.Close()
		return mongodb.ExportHistory(ctx, db, f, from, 0)
	}

	var current atomic.Pointer[redisStorage.CommitmentStorage]
	var submitted atomic.Int64
	stopSubmit := make(chan struct{})
	submitDone := make(chan struct{})
	certs := testutil.CreateTestCertificationRequests(t, 4000, "review")
	go func() {
		defer close(submitDone)
		for i, c := range certs {
			select {
			case <-stopSubmit:
				return
			case <-time.After(4 * time.Millisecond):
			}
			if q := current.Load(); q != nil {
				if err := q.Store(ctx, c); err == nil {
					submitted.Store(int64(i + 1))
				}
			}
		}
	}()

	firstCtx, kill := context.WithCancel(ctx)
	a, aq, aFatal := start(firstCtx, "a")
	current.Store(aq)
	require.Eventually(t, func() bool { return latestBlock(t, ctx, storage) >= 3 }, 20*time.Second, 5*time.Millisecond)

	exports := 0
	var last mongodb.HistorySummary
	exportFor := func(d time.Duration, fatal <-chan events.Event) {
		for end := time.Now().Add(d); time.Now().Before(end); {
			s, err := export("parts", 1)
			require.NoError(t, err, "export %d", exports)
			require.GreaterOrEqual(t, s.Last, last.Last)
			last = s
			exports++
			if exports%10 == 0 {
				_, err := export(fmt.Sprintf("fresh-%d", exports), 1)
				require.NoError(t, err)
				require.NoError(t, os.Remove(filepath.Join(dir, fmt.Sprintf("fresh-%d", exports))))
			}
			select {
			case e := <-fatal:
				t.Fatalf("node stopped: %+v", e)
			default:
			}
			time.Sleep(7 * time.Millisecond)
		}
	}
	exportFor(4*time.Second, aFatal)

	// leader A dies while a block with leaves is marked finalizing
	var interrupted *models.Block
	for tries := 0; tries < 50 && interrupted == nil; tries++ {
		a.finalizationMu.RLock()
		var candidate *models.Block
		require.Eventually(t, func() bool {
			blocks, err := storage.BlockStorage().GetUnfinalized(ctx)
			if err != nil || len(blocks) != 1 || blocks[0].Status != models.FinalityStatusFinalizing {
				return false
			}
			candidate = blocks[0]
			return true
		}, 10*time.Second, 2*time.Millisecond)
		n, err := db.Collection("aggregator_records").CountDocuments(ctx, bson.M{"proposalId": candidate.ProposalID})
		require.NoError(t, err)
		if n > 0 {
			interrupted = candidate
		} else {
			a.finalizationMu.RUnlock()
			time.Sleep(15 * time.Millisecond)
		}
	}
	require.NotNil(t, interrupted)
	current.Store(nil)
	s, err := export("parts", 1)
	require.NoError(t, err)
	require.Less(t, s.Last, interrupted.Index.Uint64(), "unfinalized block exported")
	kill()
	a.finalizationMu.RUnlock()
	stopCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = a.Stop(stopCtx)

	b, bq, bFatal := start(ctx, "b")
	current.Store(bq)
	exportFor(4*time.Second, bFatal)
	current.Store(nil)
	close(stopSubmit)
	<-submitDone
	require.NoError(t, b.Deactivate(ctx))
	require.NoError(t, b.Stop(ctx))

	final, err := export("parts", 1)
	require.NoError(t, err)
	full, err := export("full", 1)
	require.NoError(t, err)
	require.Equal(t, full, final)
	x, err := os.ReadFile(filepath.Join(dir, "full"))
	require.NoError(t, err)
	y, err := os.ReadFile(filepath.Join(dir, "parts"))
	require.NoError(t, err)
	require.Equal(t, x, y)
	require.Greater(t, full.Last, interrupted.Index.Uint64())
	if checker := os.Getenv("HISTORY_CHECKER"); checker != "" {
		output, err := exec.CommandContext(ctx, checker, "--stub", filepath.Join(dir, "parts")).CombinedOutput()
		require.NoError(t, err, string(output))
		t.Log(string(output))
	}
	proposals, err := db.Collection("aggregator_records").Distinct(ctx, "proposalId", bson.M{})
	require.NoError(t, err)
	records, err := db.Collection("aggregator_records").CountDocuments(ctx, bson.M{})
	require.NoError(t, err)
	t.Logf("submitted=%d exports=%d interrupted=%s summary=%+v records_in_db=%d proposals=%d bytes=%d",
		submitted.Load(), exports, interrupted.Index.String(), full, records, len(proposals), len(x))
}
