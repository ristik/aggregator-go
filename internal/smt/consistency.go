package smt

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"math"
	"slices"
	"sort"

	"github.com/unicitynetwork/aggregator-go/pkg/api"
)

type ConsistencyLeaf struct {
	StateID         api.StateID
	TransactionHash api.TransactionHash
}

var (
	ErrConsistencyProofTooLarge = errors.New("consistency proof exceeds byte limit")
	errInconsistentBatch        = errors.New("consistency proof: accepted batch does not match snapshot")
)

func (s *ThreadSafeSmtSnapshot) ConsistencyProof(ctx context.Context, accepted []ConsistencyLeaf, referenceTime uint64, maxBytes int) ([]byte, error) {
	s.rwMux.RLock()
	defer s.rwMux.RUnlock()
	tree := s.snapshot.SparseMerkleTree
	if tree.parentMode || tree.root.Depth != 0 || tree.keyLength != 256 || tree.algorithm != api.SHA256 {
		return nil, errors.New("consistency proof: unsupported tree")
	}
	var root branch = tree.root
	if tree.root.Left == nil {
		root = tree.root.Right
	} else if tree.root.Right == nil {
		root = tree.root.Left
	}
	return BuildConsistencyProof(ctx, root, accepted, referenceTime, maxBytes)
}

type proofWriter struct {
	ctx   context.Context
	time  uint64
	limit int
	data  []byte
}

func BuildConsistencyProof(ctx context.Context, root ProofBranch, accepted []ConsistencyLeaf, referenceTime uint64, maxBytes int) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(accepted) > 1<<20 {
		return nil, errors.New("consistency proof: too many leaves")
	}
	// Count, batch, one L per leaf and at least b-1 junctions.
	size := 4 + 35*len(accepted) + 2*max(0, len(accepted)-1)
	for _, leaf := range accepted {
		if len(leaf.StateID) != 32 || len(leaf.TransactionHash) > math.MaxUint16 {
			return nil, errors.New("consistency proof: invalid key or transaction length")
		}
		size += len(leaf.TransactionHash)
	}
	if size > maxBytes {
		return nil, ErrConsistencyProofTooLarge
	}
	out := binary.BigEndian.AppendUint32(make([]byte, 0, size), uint32(len(accepted)))
	if len(accepted) == 0 {
		return out, nil
	}
	compare := func(a, b ConsistencyLeaf) int { return bytes.Compare(a.StateID, b.StateID) }
	if !slices.IsSortedFunc(accepted, compare) {
		accepted = slices.Clone(accepted)
		slices.SortFunc(accepted, compare)
	}
	for i, leaf := range accepted {
		if i > 0 && bytes.Equal(accepted[i-1].StateID, leaf.StateID) {
			return nil, errors.New("consistency proof: duplicate accepted key")
		}
		out = append(out, leaf.StateID...)
		out = binary.BigEndian.AppendUint16(out, uint16(len(leaf.TransactionHash)))
		out = append(out, leaf.TransactionHash...)
	}
	w := proofWriter{ctx: ctx, time: referenceTime, limit: maxBytes, data: out}
	if _, err := w.walk(root, accepted); err != nil {
		return nil, err
	}
	return w.data, nil
}

// ProofBranch exposes only the precomputed data needed by the proof walk.
type ProofBranch interface {
	ProofNode() ProofNode
}

type ProofNode struct {
	Hash, Key, Value, Region []byte
	Depth                    uint8
	Left, Right              ProofBranch
}

func (n *LeafBranch) ProofNode() ProofNode {
	return ProofNode{Hash: n.rawHash[:], Key: n.Key, Value: n.Value}
}

func (n *NodeBranch) ProofNode() ProofNode {
	return ProofNode{Hash: n.rawHash[:], Depth: n.Depth, Region: n.Region, Left: n.Left, Right: n.Right}
}

// walk returns whether the subtree contained any old leaves. Only a sibling
// of an entirely new subtree needs an opening to establish the split.
func (w *proofWriter) walk(b ProofBranch, leaves []ConsistencyLeaf) (bool, error) {
	if b == nil {
		return false, errInconsistentBatch
	}
	if err := w.ctx.Err(); err != nil {
		return false, err
	}
	n := b.ProofNode()
	if n.Key != nil {
		if len(leaves) != 1 || !bytes.Equal(n.Key, leaves[0].StateID) ||
			!bytes.Equal(n.Value, api.LeafValue(leaves[0].TransactionHash, w.time)) {
			return false, errInconsistentBatch
		}
		return false, w.emit(1)
	}
	if n.Left == nil || n.Right == nil {
		return false, errInconsistentBatch
	}
	mid := sort.Search(len(leaves), func(i int) bool {
		return api.KeyBitBE(leaves[i].StateID, int(n.Depth)) != 0
	})
	switch mid {
	case 0:
		// Reserve the left sibling's minimum size until the right walk
		// tells us whether to expand it into an opening.
		start := len(w.data)
		var placeholder [33]byte
		if err := w.emit(placeholder[:]...); err != nil {
			return false, err
		}
		old, err := w.walk(n.Right, leaves)
		if err != nil {
			return false, err
		}
		if err := w.sibling(n.Left, old, start); err != nil {
			return false, err
		}
	case len(leaves):
		old, err := w.walk(n.Left, leaves)
		if err != nil {
			return false, err
		}
		if err := w.sibling(n.Right, old, len(w.data)); err != nil {
			return false, err
		}
	default:
		leftOld, err := w.walk(n.Left, leaves[:mid])
		if err != nil {
			return false, err
		}
		rightOld, err := w.walk(n.Right, leaves[mid:])
		if err != nil {
			return false, err
		}
		return leftOld || rightOld, w.emit(2, n.Depth)
	}
	return true, w.emit(2, n.Depth)
}

func (w *proofWriter) emit(data ...byte) error {
	if len(data) > w.limit-len(w.data) {
		return ErrConsistencyProofTooLarge
	}
	w.data = append(w.data, data...)
	return nil
}

func (w *proofWriter) sibling(b ProofBranch, old bool, start int) error {
	n := b.ProofNode()
	if len(n.Hash) != 32 {
		return errInconsistentBatch
	}
	size := 33
	if !old {
		switch {
		case n.Key != nil:
			if len(n.Key) != 32 || len(n.Value) > math.MaxUint16 {
				return errInconsistentBatch
			}
			size = 35 + len(n.Value)
		case n.Left != nil && n.Right != nil && len(n.Region) == 32:
			size = 98
		default:
			return errors.New("consistency proof: missing sibling opening")
		}
	}
	end := len(w.data)
	reserved := 0
	if start < end {
		reserved = 33
	}
	if size-reserved > w.limit-end {
		return ErrConsistencyProofTooLarge
	}
	w.data = slices.Grow(w.data, size-reserved)[:end+size-reserved]
	if reserved != 0 && size != reserved {
		copy(w.data[start+size:], w.data[start+reserved:end])
	}
	slot := w.data[start : start+size]
	switch {
	case old:
		slot[0] = 0
		copy(slot[1:], n.Hash)
	case n.Key != nil:
		slot[0] = 4
		copy(slot[1:], n.Key)
		binary.BigEndian.PutUint16(slot[33:], uint16(len(n.Value)))
		copy(slot[35:], n.Value)
	default:
		slot[0], slot[1] = 3, n.Depth
		copy(slot[2:], n.Region)
		copy(slot[34:], n.Left.ProofNode().Hash)
		copy(slot[66:], n.Right.ProofNode().Hash)
	}
	return nil
}
