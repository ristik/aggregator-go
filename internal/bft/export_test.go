package bft

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/network/protocol/certification"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/aggregator-go/internal/logger"
)

// InitializeWithCapturedRequests enters the real UC handler and captures signed
// submissions without sending them to any root.
func InitializeWithCapturedRequests(t *testing.T, log *logger.Logger, rm RoundManager, height, next uint64, root []byte) ([]*certification.BlockCertificationRequest, error) {
	t.Helper()
	p := newTestPeer(t)
	net, err := NewLibP2PNetwork(t.Context(), p, log, DefaultNetworkOptions)
	require.NoError(t, err)
	signer, err := abcrypto.NewInMemorySecp256K1Signer()
	require.NoError(t, err)
	var requests []*certification.BlockCertificationRequest
	client := &BFTClientImpl{logger: log, roundManager: rm, peer: p, network: net, signer: signer, partitionID: 1}
	client.deliver = func(_ context.Context, req *certification.BlockCertificationRequest, _ *types.UnicityCertificate) error {
		requests = append(requests, req)
		return nil
	}
	client.status.Store(initializing)
	err = client.handleUnicityCertificate(t.Context(), testUnicityCertificate(height, 90, root, nil),
		&certification.TechnicalRecord{Round: next, Epoch: 1})
	return requests, err
}
