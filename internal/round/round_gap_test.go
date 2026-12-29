package round

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/aggregator-go/internal/bft"
	"github.com/unicitynetwork/aggregator-go/internal/config"
	"github.com/unicitynetwork/aggregator-go/internal/events"
	"github.com/unicitynetwork/aggregator-go/internal/ha/state"
	"github.com/unicitynetwork/aggregator-go/internal/models"
	"github.com/unicitynetwork/aggregator-go/internal/smt"
	"github.com/unicitynetwork/aggregator-go/internal/storage/interfaces"
	"github.com/unicitynetwork/aggregator-go/internal/storage/mongodb"
	"github.com/unicitynetwork/aggregator-go/internal/testutil"
	"github.com/unicitynetwork/aggregator-go/pkg/api"
)

// The root assigns the next round number with every certificate. After it timed
// out waiting for a shard, that number is higher than the certified one plus one.

const gapRef = uint64(1755000000)

// replayQueue redelivers accepted requests until they are acknowledged, as the
// Redis stream does.
type replayQueue struct {
	resetRecordingCommitmentQueue
	mu     sync.Mutex
	open   []*models.CertificationRequest
	stream chan *models.CertificationRequest
}

func (q *replayQueue) accept(request *models.CertificationRequest) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.open = append(q.open, request)
	q.stream <- request
}

func (q *replayQueue) ResetPendingSweep() {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, request := range q.open {
		redelivery := *request
		q.stream <- &redelivery
	}
}

func (q *replayQueue) MarkProcessed(_ context.Context, entries []interfaces.CertificationRequestAck) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, entry := range entries {
		q.open = slices.DeleteFunc(q.open, func(r *models.CertificationRequest) bool {
			return r.StateID.String() == entry.StateID.String()
		})
	}
	return nil
}

func (q *replayQueue) GetByStateIDs(_ context.Context, stateIDs []api.StateID) (map[string]*models.CertificationRequest, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	found := map[string]*models.CertificationRequest{}
	for _, request := range q.open {
		if slices.ContainsFunc(stateIDs, func(id api.StateID) bool { return id.String() == request.StateID.String() }) {
			found[request.StateID.String()] = request
		}
	}
	return found, nil
}

type gapNode struct {
	t       *testing.T
	cfg     config.Config
	storage *mongodb.Storage
	queue   *replayQueue
	rm      *RoundManager
	client  *ucLockClient
	fatal   <-chan events.Event
	roots   map[string]string // round -> the one root ever proposed for it
}

func newGapNode(t *testing.T, cfg config.Config) *gapNode {
	t.Helper()
	cfg.Storage.UseRedisForCommitments = true
	n := &gapNode{t: t, cfg: cfg, storage: testutil.SetupTestStorage(t, cfg), queue: &replayQueue{}, roots: map[string]string{}}
	n.start()
	t.Cleanup(n.stop)
	return n
}

func (n *gapNode) start() {
	n.t.Helper()
	log := newTestLogger(n.t)
	bus := events.NewEventBus(log)
	rm, err := NewRoundManager(n.t.Context(), &n.cfg, log, n.queue, n.storage, nil, state.NewSyncStateTracker(), nil, bus,
		smt.NewThreadSafeSMT(smt.NewSparseMerkleTree(api.SHA256, api.StateTreeKeyLengthBits)), nil)
	require.NoError(n.t, err)
	n.client = &ucLockClient{entered: make(chan *models.Block, 16), sent: make(chan *models.Block, 16)}
	rm.bftClient = n.client
	n.rm, n.queue.stream, n.fatal = rm, rm.commitmentStream, bus.Subscribe(events.TopicFatalError)
	require.NoError(n.t, rm.Start(n.t.Context()))
	// As Activate does: the precollector outlives the round that started it.
	rm.activeCtx, rm.activeCancel = context.WithCancel(n.t.Context())
}

func (n *gapNode) stop() {
	n.t.Helper()
	if n.rm == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(n.t, n.rm.Deactivate(ctx))
	require.NoError(n.t, n.rm.Stop(ctx))
	n.rm = nil
}

func (n *gapNode) accept(name string) *models.CertificationRequest {
	request := testutil.CreateTestCertificationRequest(n.t, name)
	request.StreamID = name
	n.queue.accept(request)
	return request
}

// precollected waits until the precollector took every delivered request.
func (n *gapNode) precollected() {
	n.t.Helper()
	require.Eventually(n.t, func() bool { return len(n.queue.stream) == 0 }, 5*time.Second, time.Millisecond)
}

// requirePrecollected checks that the current round uses the collected requests.
func (n *gapNode) requirePrecollected() {
	n.t.Helper()
	n.rm.roundMutex.RLock()
	defer n.rm.roundMutex.RUnlock()
	require.True(n.t, n.rm.currentRound.PreCollected)
}

func (n *gapNode) proposal(number uint64) *models.Block {
	n.t.Helper()
	block := requireProposalAtBoundary(n.t, n.client.sent, n.fatal)
	n.rm.roundWG.Wait()
	require.EqualValues(n.t, number, block.Index.Uint64())
	if root, sent := n.roots[block.Index.String()]; sent {
		require.Equal(n.t, root, block.RootHash.String(), "round %d proposed twice", number)
	}
	n.roots[block.Index.String()] = block.RootHash.String()
	return block
}

func (n *gapNode) finalize(block *models.Block) {
	n.t.Helper()
	uc, err := testProofUC(block.Index.Uint64(), block.Index.Uint64(), block.RootHash)
	require.NoError(n.t, err)
	block.UnicityCertificate = uc
	require.NoError(n.t, n.rm.FinalizeBlock(n.t.Context(), block))
}

func (n *gapNode) next(number, referenceTime uint64) {
	n.t.Helper()
	require.NoError(n.t, n.rm.StartNextRoundFromPrecollector(n.t.Context(), api.NewBigIntFromUint64(number), referenceTime))
}

// first certifies round 1 with one request.
func (n *gapNode) first() *models.Block {
	n.t.Helper()
	request := n.accept("first")
	require.NoError(n.t, n.rm.StartNewRound(n.t.Context(), api.NewBigIntFromUint64(1), gapRef))
	block := n.proposal(1)
	n.finalize(block)
	n.certifiedOnce(request, 1, gapRef)
	return block
}

// certifiedOnce checks that the request has one record over all certified rounds.
func (n *gapNode) certifiedOnce(request *models.CertificationRequest, number, referenceTime uint64) {
	n.t.Helper()
	found := 0
	for i := uint64(1); i <= 12; i++ {
		records, err := n.storage.AggregatorRecordStorage().GetByBlockNumber(n.t.Context(), api.NewBigIntFromUint64(i))
		require.NoError(n.t, err)
		for _, record := range records {
			if record.StateID.String() == request.StateID.String() {
				found++
				require.Equal(n.t, number, i)
				require.Equal(n.t, referenceTime, record.ReferenceTime)
			}
		}
	}
	require.Equal(n.t, 1, found, "certified rounds of the request")
	n.queue.mu.Lock()
	defer n.queue.mu.Unlock()
	for _, waiting := range n.queue.open {
		require.NotEqual(n.t, request.StateID.String(), waiting.StateID.String(), "still queued")
	}
}

// goesOn certifies one more request in the next round, from the precollector.
func (n *gapNode) goesOn(previous *models.Block, referenceTime uint64) {
	n.t.Helper()
	number := previous.Index.Uint64() + 1
	request := n.accept("goes on")
	n.precollected()
	n.next(number, referenceTime)
	n.requirePrecollected()
	block := n.proposal(number)
	require.Equal(n.t, previous.RootHash, block.PreviousBlockHash)
	n.finalize(block)
	n.certifiedOnce(request, number, referenceTime)
}

func testRoundGap(t *testing.T, newConfig func(*testing.T, string) config.Config) {
	for name, assigned := range map[string]uint64{"one round skipped": 3, "several rounds skipped": 7} {
		t.Run(name, func(t *testing.T) {
			n := newGapNode(t, newConfig(t, "round_gap"))
			first := n.first()
			request := n.accept("precollected")
			n.precollected()
			n.next(assigned, gapRef+1)
			n.requirePrecollected()
			block := n.proposal(assigned)
			require.Equal(t, first.RootHash, block.PreviousBlockHash)
			n.finalize(block)
			n.certifiedOnce(request, assigned, gapRef+1)
			skipped, err := getAggregatorRecordsByBlockAnyFinalization(t.Context(), n.storage, api.NewBigIntFromUint64(2))
			require.NoError(t, err)
			require.Empty(t, skipped)
			n.goesOn(block, gapRef+2)
		})
	}

	// A round was collected and certified beside the precollector, which
	// therefore no longer extends the committed tree.
	t.Run("precollector behind the committed tree", func(t *testing.T) {
		n := newGapNode(t, newConfig(t, "round_gap_base"))
		n.first()
		request := n.accept("precollected")
		n.precollected()
		beside := testutil.CreateTestCertificationRequest(t, "beside")
		n.rm.deferredCommitments = []*models.CertificationRequest{beside}
		require.NoError(t, n.rm.StartNewRound(t.Context(), api.NewBigIntFromUint64(2), gapRef+1))
		block := n.proposal(2)
		n.finalize(block)
		n.certifiedOnce(beside, 2, gapRef+1)

		n.next(3, gapRef+2)
		successor := n.proposal(3)
		require.Equal(t, block.RootHash, successor.PreviousBlockHash)
		n.finalize(successor)
		n.certifiedOnce(request, 3, gapRef+2)
		n.goesOn(successor, gapRef+3)
	})

	// The root repeats certificate 1 and assigns round 4 while proposal 2 waits.
	t.Run("repeat certificate replaces a waiting round", func(t *testing.T) {
		n := newGapNode(t, newConfig(t, "round_gap_repeat"))
		n.first()
		request := n.accept("waiting")
		n.precollected()
		n.next(2, gapRef+1)
		waiting := n.proposal(2)
		require.NoError(t, n.rm.AbandonDurableProposal(t.Context(), waiting))
		require.NoError(t, n.rm.StartNewRound(t.Context(), api.NewBigIntFromUint64(4), gapRef+2))
		block := n.proposal(4)
		n.finalize(block)
		n.certifiedOnce(request, 4, gapRef+2)
		n.goesOn(block, gapRef+3)
	})

	t.Run("restart with the proposal stored", func(t *testing.T) {
		n := newGapNode(t, newConfig(t, "round_gap_restart_stored"))
		n.first()
		request := n.accept("precollected")
		n.precollected()
		n.next(4, gapRef+1)
		sent := n.proposal(4)
		n.stop()
		n.start()
		stored, found, err := n.rm.LoadDurableProposal(t.Context(), sent.Index, false)
		require.NoError(t, err)
		require.True(t, found)
		require.Equal(t, sent.ProposalID, stored.ProposalID)
		require.Equal(t, sent.RootHash, stored.RootHash)
		uc, err := testProofUC(4, 4, sent.RootHash)
		require.NoError(t, err)
		recovered, err := n.rm.FinalizeCertifiedProposal(t.Context(), sent.Index, sent.RootHash, uc, nil)
		require.NoError(t, err)
		require.True(t, recovered)
		n.certifiedOnce(request, 4, gapRef+1)

		later := n.accept("after restart")
		require.NoError(t, n.rm.StartNewRound(t.Context(), api.NewBigIntFromUint64(6), gapRef+2))
		block := n.proposal(6)
		n.finalize(block)
		n.certifiedOnce(later, 6, gapRef+2)
		n.goesOn(block, gapRef+3)
	})

	t.Run("restart with only the records staged", func(t *testing.T) {
		n := newGapNode(t, newConfig(t, "round_gap_restart_staged"))
		n.first()
		request := n.accept("precollected")
		n.precollected()
		staged, err := n.rm.precollector.advance(api.NewBigIntFromUint64(4), gapRef+1, bft.ProofMode{})
		require.NoError(t, err)
		require.True(t, staged.recordsStaged)
		staged.snapshot.Discard(t.Context())
		n.stop()
		n.start()
		_, found, err := n.rm.LoadDurableProposal(t.Context(), api.NewBigIntFromUint64(4), false)
		require.NoError(t, err)
		require.False(t, found)
		n.queue.ResetPendingSweep()
		require.NoError(t, n.rm.StartNewRound(t.Context(), api.NewBigIntFromUint64(4), gapRef+1))
		block := n.proposal(4)
		n.finalize(block)
		n.certifiedOnce(request, 4, gapRef+1)
		n.goesOn(block, gapRef+2)
	})
}

func TestRoundGap(t *testing.T) {
	testRoundGap(t, func(_ *testing.T, name string) config.Config {
		return config.Config{
			Database:   config.DatabaseConfig{Database: "test_" + name},
			Processing: config.ProcessingConfig{CollectPhaseDuration: 100 * time.Millisecond, CommitmentStreamBufferSize: 64, MaxCommitmentsPerRound: 1000},
			Sharding:   config.ShardingConfig{Mode: config.ShardingModeBFTShard},
		}
	})
}
