package bft

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"

	"github.com/unicitynetwork/aggregator-go/internal/logger"
	"github.com/unicitynetwork/aggregator-go/internal/models"
	"github.com/unicitynetwork/aggregator-go/pkg/api"
)

// The first delivery of the certificate for round 3 was lost. The root timed out
// waiting for round 4 and issued the certificate again, now assigning round 5: for
// this node it is a new certificate, which finalizes the block it proposed.
func TestBFTClientFinalizesOnReissuedCertificateAssigningALaterRound(t *testing.T) {
	log, err := logger.New("warn", "json", "", false)
	require.NoError(t, err)
	before := bytes.Repeat([]byte{0x10}, api.SiblingSize)
	proposed := bytes.Repeat([]byte{0x20}, api.SiblingSize)
	rm := &stubRoundManager{committedRoot: before}
	client := &BFTClientImpl{logger: log, roundManager: rm}
	client.status.Store(normal)
	client.luc.Store(testUnicityCertificate(2, 32, before, nil))
	client.lastRootRound.Store(32)
	client.nextExpectedRound.Store(3)
	client.proposedBlock = models.NewBlock(api.NewBigIntFromUint64(3), "unicity", 0, "1.0", "mainnet",
		api.NewHexBytes(proposed), api.NewHexBytes(before), nil, testSealTimestamp)

	require.NoError(t, client.handleUnicityCertificate(t.Context(),
		testUnicityCertificate(3, 44, proposed, before), &certification.TechnicalRecord{Round: 5, Epoch: 1}))
	require.Len(t, rm.finalizedBlocks, 1)
	require.EqualValues(t, 3, rm.finalizedBlocks[0].Index.Uint64())
	require.Len(t, rm.startedRounds, 1)
	require.EqualValues(t, 5, rm.startedRounds[0].Uint64())

	// The first issue arrives late, with the number that has been given up.
	require.ErrorIs(t, client.handleUnicityCertificate(t.Context(),
		testUnicityCertificate(3, 33, proposed, before), &certification.TechnicalRecord{Round: 4, Epoch: 1}), ErrStaleUC)
	require.Len(t, rm.finalizedBlocks, 1)
	require.Len(t, rm.startedRounds, 1)
	require.EqualValues(t, 5, client.nextExpectedRound.Load())
}
