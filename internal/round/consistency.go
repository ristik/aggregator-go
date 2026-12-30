package round

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/unicitynetwork/aggregator-go/internal/bft"
	"github.com/unicitynetwork/aggregator-go/internal/metrics"
	"github.com/unicitynetwork/aggregator-go/internal/models"
	smtbackend "github.com/unicitynetwork/aggregator-go/internal/smt/backend"
	"github.com/unicitynetwork/aggregator-go/pkg/api"
)

type proofClient interface {
	ProofMode() bft.ProofMode
	ProofLimit(round, referenceTime uint64, root []byte, count uint64) (int, error)
	CertificationRequestWithProof(context.Context, *models.Block, bft.ConsistencyProof) error
}

func (rm *RoundManager) proofMode() bft.ProofMode {
	if client, ok := rm.bftClient.(proofClient); ok {
		return client.ProofMode()
	}
	return bft.ProofMode{}
}

func (rm *RoundManager) buildProof(ctx context.Context, snapshot smtbackend.Snapshot, mode bft.ProofMode, number *api.BigInt, referenceTime uint64, root []byte, pairs []smtbackend.ConsistencyLeaf) (bft.ConsistencyProof, error) {
	count := uint64(len(pairs))
	client, ok := rm.bftClient.(proofClient)
	if !ok {
		return bft.ConsistencyProof{}, fmt.Errorf("BFT client cannot submit consistency proofs")
	}
	limit, err := client.ProofLimit(number.Uint64(), referenceTime, root, count)
	if err != nil {
		return bft.ConsistencyProof{}, err
	}
	start := time.Now()
	envelope, err := snapshot.ConsistencyProof(ctx, pairs, referenceTime, limit)
	metrics.SMTConsistencyProofBuildDuration.Observe(time.Since(start).Seconds())
	if err == nil {
		metrics.SMTConsistencyProofSize.Observe(float64(len(envelope)))
	}
	return bft.ConsistencyProof{Mode: mode, Bytes: envelope, Count: count}, err
}

// prepareProof runs before staging, resolving drops or forking the next round.
// An oversized candidate is discarded and only a prefix is classified again.
func (rm *RoundManager) prepareProof(ctx context.Context, round *Round, drops []commitmentDrop) (tail []*models.CertificationRequest, acceptedDrops []commitmentDrop, err error) {
	raw := round.Commitments
	// On failure the caller still owns the entire batch, including any tail
	// cut off while sizing the proof.
	defer func() {
		if err != nil {
			round.Commitments = raw
		}
	}()
	for {
		root, err := round.Snapshot.RootHashRaw(ctx)
		if err != nil {
			return nil, nil, err
		}
		pairs := make([]smtbackend.ConsistencyLeaf, len(round.PendingCommitments))
		for i, request := range round.PendingCommitments {
			pairs[i] = smtbackend.ConsistencyLeaf{StateID: request.StateID, TransactionHash: request.CertificationData.TransactionHash}
		}
		proof, err := rm.buildProof(ctx, round.Snapshot, round.proof.Mode, round.Number, round.ReferenceTime, root, pairs)
		if err == nil {
			round.PendingRootHash = root
			round.proof = proof
			return raw[len(round.Commitments):], drops, nil
		}
		if !errors.Is(err, smtbackend.ErrConsistencyProofTooLarge) || len(round.Commitments) <= 1 {
			return nil, nil, err
		}
		next, err := rm.smtBackend.CreateSnapshot(ctx)
		if err != nil {
			return nil, nil, err
		}
		if !bytes.Equal(next.BaseRoot(), round.Snapshot.BaseRoot()) {
			next.Discard(ctx)
			return nil, nil, fmt.Errorf("committed root changed while reducing proposal")
		}
		round.Snapshot.Discard(ctx)
		round.Snapshot = next
		round.Commitments = raw[: len(round.Commitments)/2 : len(round.Commitments)/2]
		round.PendingCommitments = nil
		round.PendingLeaves = nil
		drops, err = rm.processMiniBatchForRound(ctx, round, round.Commitments)
		if err != nil {
			return nil, nil, err
		}
	}
}
