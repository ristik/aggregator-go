package persist

import (
	"context"
	"errors"

	"github.com/unicitynetwork/aggregator-go/internal/smt"
	"github.com/unicitynetwork/aggregator-go/internal/smt/disk"
)

func (s *Snapshot) ConsistencyProof(ctx context.Context, accepted []smt.ConsistencyLeaf, referenceTime uint64, maxBytes int) ([]byte, error) {
	if s == nil || s.closed || s.tree == nil {
		return nil, errors.New("disk SMT snapshot unavailable")
	}
	return smt.BuildConsistencyProof(ctx, (*proofBranch)(s.tree.Root()), accepted, referenceTime, maxBytes)
}

// Read only the branches materialized by insertion. A stub supplies its hash
// for S, and the walk rejects it if an opening or a descent is required.
type proofBranch disk.Branch

func (b *proofBranch) ProofNode() smt.ProofNode {
	if b == nil {
		return smt.ProofNode{}
	}
	switch b.Kind {
	case disk.BranchKindLeaf:
		l := b.Leaf
		return smt.ProofNode{Hash: l.Hash[:], Key: l.Key[:], Value: l.Value}
	case disk.BranchKindInternal:
		n := b.Internal
		return smt.ProofNode{Hash: n.Hash[:], Depth: n.Depth, Region: n.Region[:], Left: (*proofBranch)(n.Left), Right: (*proofBranch)(n.Right)}
	default:
		return smt.ProofNode{Hash: b.StubHash[:]}
	}
}
