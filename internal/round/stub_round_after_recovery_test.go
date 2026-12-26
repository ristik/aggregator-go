package round

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/aggregator-go/internal/config"
	"github.com/unicitynetwork/aggregator-go/internal/events"
	"github.com/unicitynetwork/aggregator-go/internal/ha/state"
	"github.com/unicitynetwork/aggregator-go/internal/models"
	"github.com/unicitynetwork/aggregator-go/internal/smt"
	"github.com/unicitynetwork/aggregator-go/internal/storage/mongodb"
	"github.com/unicitynetwork/aggregator-go/internal/testutil"
	"github.com/unicitynetwork/aggregator-go/pkg/api"
)

// The stub's first round follows the blocks the node holds, not the number read when it was constructed.

func stubTestConfig(database string) config.Config {
	return config.Config{
		Database:   config.DatabaseConfig{Database: database},
		Processing: config.ProcessingConfig{CollectPhaseDuration: 50 * time.Millisecond, CommitmentStreamBufferSize: 16, MaxCommitmentsPerRound: 1000},
		Sharding:   config.ShardingConfig{Mode: config.ShardingModeStandalone},
		BFT:        config.BFTConfig{StubDelay: 50 * time.Millisecond},
	}
}

func startStubManager(t *testing.T, ctx context.Context, cfg config.Config, storage *mongodb.Storage) (*RoundManager, <-chan events.Event) {
	t.Helper()
	log := newTestLogger(t)
	bus := events.NewEventBus(log)
	fatal := bus.Subscribe(events.TopicFatalError)
	tree := smt.NewThreadSafeSMT(smt.NewSparseMerkleTree(api.SHA256, api.StateTreeKeyLengthBits))
	rm, err := NewRoundManager(ctx, &cfg, log, storage.CommitmentQueue(), storage, nil, state.NewSyncStateTracker(), nil, bus, tree, nil)
	require.NoError(t, err)
	require.NoError(t, rm.Start(ctx))
	return rm, fatal
}

func latestBlock(t *testing.T, ctx context.Context, storage *mongodb.Storage) uint64 {
	t.Helper()
	number, err := storage.BlockStorage().GetLatestNumber(ctx)
	require.NoError(t, err)
	if number == nil {
		return 0
	}
	return number.Uint64()
}

func requireBlocksUpTo(t *testing.T, ctx context.Context, storage *mongodb.Storage, fatal <-chan events.Event, number uint64) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for latestBlock(t, ctx, storage) < number {
		select {
		case event := <-fatal:
			t.Fatalf("the node stopped: %+v", event)
		default:
		}
		require.True(t, time.Now().Before(deadline), "no block %d, latest is %d", number, latestBlock(t, ctx, storage))
		time.Sleep(5 * time.Millisecond)
	}
}

// A node is killed after it has marked a block as finalizing, with its certificate, and before the block is marked finalized. The next start
// recovers the block and goes on with the one after it.
func TestStubRestartAfterStopDuringFinalization(t *testing.T) {
	for name, withRequest := range map[string]bool{"idle": false, "with a waiting request": true} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			cfg := stubTestConfig("test_stub_stop_finalizing")
			storage := testutil.SetupTestStorage(t, cfg)

			firstCtx, kill := context.WithCancel(ctx)
			first, firstFatal := startStubManager(t, firstCtx, cfg, storage)
			require.NoError(t, first.Activate(firstCtx))
			requireBlocksUpTo(t, ctx, storage, firstFatal, 3)

			// holds the first node inside FinalizeBlock: it writes the finalizing marker and waits for this lock
			first.finalizationMu.RLock()
			defer func() {
				kill()
				first.finalizationMu.RUnlock()
				stopCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				_ = first.Stop(stopCtx)
			}()
			var interrupted *models.Block
			require.Eventually(t, func() bool {
				blocks, err := storage.BlockStorage().GetUnfinalized(ctx)
				if err != nil || len(blocks) != 1 || blocks[0].Status != models.FinalityStatusFinalizing {
					return false
				}
				interrupted = blocks[0]
				return true
			}, 30*time.Second, 5*time.Millisecond)
			require.NotEmpty(t, interrupted.UnicityCertificate)
			number := interrupted.Index.Uint64()

			second, fatal := startStubManager(t, ctx, cfg, storage)
			defer second.Stop(ctx)
			require.Equal(t, number, latestBlock(t, ctx, storage), "startup recovery finalizes the block")
			if withRequest {
				second.commitmentStream <- testutil.CreateTestCertificationRequest(t, "waiting_request")
			}
			require.NoError(t, second.Activate(ctx))
			requireBlocksUpTo(t, ctx, storage, fatal, number+2)
		})
	}
}

// A node that is deactivated and activated again, as in a change of leader, goes on after the last block.
func TestStubReactivationContinuesAfterTheLastBlock(t *testing.T) {
	ctx := t.Context()
	cfg := stubTestConfig("test_stub_reactivation")
	storage := testutil.SetupTestStorage(t, cfg)
	rm, fatal := startStubManager(t, ctx, cfg, storage)
	defer rm.Stop(ctx)

	require.NoError(t, rm.Activate(ctx))
	requireBlocksUpTo(t, ctx, storage, fatal, 3)
	require.NoError(t, rm.Deactivate(ctx))
	stoppedAt := latestBlock(t, ctx, storage)

	require.NoError(t, rm.Activate(ctx))
	requireBlocksUpTo(t, ctx, storage, fatal, stoppedAt+2)
}
