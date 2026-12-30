package round

import (
	"context"
	"encoding/binary"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/aggregator-go/internal/bft"
	"github.com/unicitynetwork/aggregator-go/internal/metrics"
	"github.com/unicitynetwork/aggregator-go/internal/models"
	"github.com/unicitynetwork/aggregator-go/internal/smt"
	smtbackend "github.com/unicitynetwork/aggregator-go/internal/smt/backend"
	"github.com/unicitynetwork/aggregator-go/internal/testutil"
	"github.com/unicitynetwork/aggregator-go/pkg/api"
)

type proofTestClient struct {
	*ucLockClient
	limit           int
	limitErr        error
	staleAfterSplit bool
	limitCounts     []uint64
	proofs          chan bft.ConsistencyProof
}

func (c *proofTestClient) ProofMode() bft.ProofMode {
	return bft.ProofMode{Enabled: true, Epoch: 1}
}

func (c *proofTestClient) ProofLimit(_ uint64, _ uint64, _ []byte, count uint64) (int, error) {
	c.limitCounts = append(c.limitCounts, count)
	if c.staleAfterSplit && len(c.limitCounts) == 2 {
		return 0, bft.ErrStaleCertificationRound
	}
	return c.limit, c.limitErr
}

func (c *proofTestClient) CertificationRequestWithProof(ctx context.Context, block *models.Block, proof bft.ConsistencyProof) error {
	c.proofs <- proof
	return c.CertificationRequest(ctx, block)
}

func TestConsistencyProofRoundAndReplay(t *testing.T) {
	for _, empty := range []bool{false, true} {
		name := "first"
		if empty {
			name = "empty"
		}
		t.Run(name, func(t *testing.T) {
			rm, client, fatal := newSameRoundTestManager(t, "test_consistency_"+name)
			c := &proofTestClient{ucLockClient: client, limit: 1024, proofs: make(chan bft.ConsistencyProof, 1)}
			rm.bftClient = c
			rm.config.Processing.CollectMiniBatchSize = 1
			if !empty {
				first := testCommitment(t)
				rm.commitmentStream <- first
				conflict := testCommitment(t)
				conflict.CertificationData.TransactionHash = first.StateID
				rm.commitmentStream <- conflict
				rm.commitmentStream <- testutil.CreateTestCertificationRequest(t, "second")
			}
			require.NoError(t, rm.StartNewRound(t.Context(), api.NewBigIntFromUint64(1), 1755000000))
			block := requireProposalAtBoundary(t, client.sent, fatal)
			proof := <-c.proofs
			if empty {
				require.Equal(t, []byte{0, 0, 0, 0}, proof.Bytes)
			} else {
				require.EqualValues(t, 2, binary.BigEndian.Uint32(proof.Bytes))
				require.Contains(t, string(proof.Bytes), string(testCommitment(t).CertificationData.TransactionHash))
			}
			// A fresh manager has only the committed base and the durable records.
			takeover := &RoundManager{storage: rm.storage, bftClient: c,
				smtBackend: smtbackend.NewMemoryBackend(smt.NewThreadSafeSMT(smt.NewSparseMerkleTree(api.SHA256, api.StateTreeKeyLengthBits)))}
			stored, found, err := takeover.LoadDurableProposal(t.Context(), block.Index, false)
			require.NoError(t, err)
			require.True(t, found)
			valid, replay, err := takeover.ValidateDurableProposal(t.Context(), stored, block.ProposalBaseRoot, c.ProofMode())
			require.NoError(t, err)
			require.True(t, valid)
			require.Equal(t, proof, replay)
			c.limit = 3
			_, _, err = rm.ValidateDurableProposal(t.Context(), block, block.ProposalBaseRoot, c.ProofMode())
			require.Error(t, err)
		})
	}
}

func TestConsistencyProofPrecollectorPrefix(t *testing.T) {
	rm, client, _ := newSameRoundTestManager(t, "test_consistency_prefix")
	c := &proofTestClient{ucLockClient: client, limit: 71}
	rm.bftClient = c
	cp := rm.newActivePrecollector()
	first := testCommitment(t)
	second := testutil.CreateTestCertificationRequest(t, "second")
	cp.initial = []*models.CertificationRequest{first, second}
	snapshot, err := rm.smtBackend.CreateSnapshot(t.Context())
	require.NoError(t, err)
	cp.Start(t.Context(), snapshot)
	defer cp.Stop()
	result, err := cp.advance(api.NewBigIntFromUint64(1), 1755000000, c.ProofMode())
	require.NoError(t, err)
	defer result.snapshot.Discard(t.Context())
	require.Equal(t, []*models.CertificationRequest{first}, result.commitments)
	require.Len(t, result.proof.Bytes, 71)
	require.Equal(t, byte(1), result.proof.Bytes[70])
	require.EqualValues(t, 1755000000, second.ReferenceTime)
	c.limit = 1024
	next, err := cp.advance(api.NewBigIntFromUint64(2), 1755000001, c.ProofMode())
	require.NoError(t, err)
	defer next.snapshot.Discard(t.Context())
	require.Equal(t, []*models.CertificationRequest{second}, next.commitments)
	require.EqualValues(t, 1755000001, second.ReferenceTime)
	require.EqualValues(t, 1, next.proof.Count)
}

func histogramSample(t *testing.T, h prometheus.Histogram) *dto.Histogram {
	t.Helper()
	m := &dto.Metric{}
	require.NoError(t, h.Write(m))
	return m.GetHistogram()
}

func TestConsistencyProofOrdinaryPrefix(t *testing.T) {
	rm, client, fatal := newSameRoundTestManager(t, "test_consistency_ordinary_prefix")
	c := &proofTestClient{ucLockClient: client, limit: 71, proofs: make(chan bft.ConsistencyProof, 1)}
	rm.bftClient = c
	rm.config.Processing.CollectPhaseDuration = 50 * time.Millisecond
	first := testCommitment(t)
	second := testutil.CreateTestCertificationRequest(t, "second")
	rm.commitmentStream <- first
	rm.commitmentStream <- second
	builds := histogramSample(t, metrics.SMTConsistencyProofBuildDuration).GetSampleCount()
	sizes := histogramSample(t, metrics.SMTConsistencyProofSize)
	collections := histogramSample(t, metrics.RoundCollectionDuration).GetSampleCount()
	writes := histogramSample(t, metrics.ProposalStorageDuration).GetSampleCount()
	require.NoError(t, rm.StartNewRound(t.Context(), api.NewBigIntFromUint64(1), 1755000000))
	block := requireProposalAtBoundary(t, client.sent, fatal)
	require.Len(t, (<-c.proofs).Bytes, 71)
	require.Equal(t, builds+2, histogramSample(t, metrics.SMTConsistencyProofBuildDuration).GetSampleCount())
	encoded := histogramSample(t, metrics.SMTConsistencyProofSize)
	require.Equal(t, sizes.GetSampleCount()+1, encoded.GetSampleCount())
	require.Equal(t, sizes.GetSampleSum()+71, encoded.GetSampleSum())
	require.Equal(t, collections+1, histogramSample(t, metrics.RoundCollectionDuration).GetSampleCount())
	require.Equal(t, writes+1, histogramSample(t, metrics.ProposalStorageDuration).GetSampleCount())
	require.Equal(t, []*models.CertificationRequest{first}, rm.GetCurrentRound().Commitments)
	require.Equal(t, []*models.CertificationRequest{second}, rm.deferredCommitments)
	records, err := loadAggregatorRecordsForBlockAnyFinalization(t.Context(), rm.storage, block)
	require.NoError(t, err)
	require.Len(t, records, 1)
	require.Equal(t, first.StateID, records[0].StateID)
}

func TestConsistencyProofRepeatRebuildsUnderNewSeal(t *testing.T) {
	rm, client, fatal := newSameRoundTestManager(t, "test_consistency_repeat")
	c := &proofTestClient{ucLockClient: client, limit: 1024, proofs: make(chan bft.ConsistencyProof, 1)}
	rm.bftClient = c
	number := api.NewBigIntFromUint64(1)
	rm.commitmentStream <- testCommitment(t)
	require.NoError(t, rm.StartNewRound(t.Context(), number, 1755000000))
	first := requireProposalAtBoundary(t, client.sent, fatal)
	proof := <-c.proofs
	require.NoError(t, rm.AbandonDurableProposal(t.Context(), first))
	rm.commitmentStream <- testCommitment(t)
	require.NoError(t, rm.StartNewRound(t.Context(), number, 1755000001))
	second := requireProposalAtBoundary(t, client.sent, fatal)
	require.NotEqual(t, first.RootHash, second.RootHash)
	require.Equal(t, proof.Bytes, (<-c.proofs).Bytes)
	require.EqualValues(t, 1755000001, second.ReferenceTime)
}

func TestConsistencyProofStaleDuringPreparation(t *testing.T) {
	rm, client, fatal := newSameRoundTestManager(t, "test_consistency_stale")
	c := &proofTestClient{ucLockClient: client, limit: 1024, limitErr: bft.ErrStaleCertificationRound, proofs: make(chan bft.ConsistencyProof, 1)}
	rm.bftClient = c
	number := api.NewBigIntFromUint64(1)
	rm.commitmentStream <- testCommitment(t)
	// The client has seen the new seal but has yet to cancel this round.
	require.NoError(t, rm.StartNewRound(t.Context(), number, 1755000000))
	rm.roundWG.Wait()
	select {
	case event := <-fatal:
		t.Fatalf("stale proposal stopped the manager: %v", event)
	case <-client.sent:
		t.Fatal("sent stale proposal")
	default:
	}
	c.limitErr = nil
	rm.commitmentStream <- testCommitment(t)
	require.NoError(t, rm.StartNewRound(t.Context(), number, 1755000001))
	block := requireProposalAtBoundary(t, client.sent, fatal)
	require.EqualValues(t, 1755000001, block.ReferenceTime)
	require.EqualValues(t, 1, (<-c.proofs).Count)
}

func TestMongoProofSplitReplay(t *testing.T) {
	for _, tc := range []struct {
		name  string
		rows  int
		limit int
	}{
		{"new_seal_after_split", 2, 71},
		{"mixed_rounds", 64, 540},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			rm, client, fatal := newSameRoundTestManager(t, "test_split_"+tc.name)
			c := &proofTestClient{ucLockClient: client, limit: tc.limit, proofs: make(chan bft.ConsistencyProof, 1)}
			rm.bftClient = c
			rm.config.Processing.CollectPhaseDuration = 30 * time.Millisecond
			rm.commitmentStream = make(chan *models.CertificationRequest, 128)
			for _, row := range testutil.CreateTestCertificationRequests(t, tc.rows, tc.name) {
				require.NoError(t, rm.commitmentQueue.Store(ctx, row))
			}

			remaining := tc.rows
			for i := 0; i < 20 && remaining > 0; i++ {
				prefetchUntil(t, rm, remaining-len(rm.deferredCommitments))
				if (tc.rows == 2 && i == 1) || i == 4 {
					// Allow the remaining rows and any existing branches to fit.
					c.limit = 1 << 20
				}
				c.limitCounts = nil
				c.staleAfterSplit = i == 0 || (tc.rows > 2 && i == 2)
				number := api.NewBigIntFromUint64(uint64(i + 1))
				require.NoError(t, rm.StartNewRound(ctx, number, uint64(1755000000+i)))
				rm.roundWG.Wait()
				if c.staleAfterSplit {
					require.Equal(t, []uint64{uint64(remaining), uint64(remaining / 2)}, c.limitCounts)
					require.Len(t, rm.GetCurrentRound().Commitments, remaining)
					require.Empty(t, client.sent)
					require.Empty(t, fatal)
					continue
				}
				block := requireProposalAtBoundary(t, client.sent, fatal)
				<-client.entered
				proof := <-c.proofs
				if tc.rows > 2 && i == 3 {
					// The next round supersedes this proposal and keeps its deferred tail.
					require.NoError(t, rm.AbandonDurableProposal(ctx, block))
					rm.abandonSupersededRound(ctx, api.NewBigIntFromUint64(uint64(i+2)), uint64(1755000001+i))
					continue
				}
				var err error
				block.UnicityCertificate, err = testProofUC(number.Uint64(), number.Uint64(), block.RootHash)
				require.NoError(t, err)
				require.NoError(t, rm.FinalizeBlock(ctx, block))
				remaining -= int(proof.Count)
			}
			require.Zero(t, remaining)
			waiting, err := rm.commitmentQueue.CountUnprocessed(ctx)
			require.NoError(t, err)
			require.Zero(t, waiting)
			require.Empty(t, rm.mongoStaged)
		})
	}
}
