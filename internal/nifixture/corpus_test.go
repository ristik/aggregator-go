package nifixture

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math/rand"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/aggregator-go/internal/consolidationcorpus"
	"github.com/unicitynetwork/aggregator-go/pkg/api"
	"github.com/unicitynetwork/aggregator-go/pkg/noninclusion"
)

const corpusDir = "../../testdata/non-inclusion/v2"

func readCorpus(t *testing.T) Files {
	t.Helper()
	files, err := consolidationcorpus.ReadDir(corpusDir)
	require.NoError(t, err)
	return Files(files)
}

func TestFrozenCorpus(t *testing.T) {
	checkCorpus(t, readCorpus(t))
}

func TestGeneratedCorpus(t *testing.T) {
	generate := func() Files {
		files, err := Generate("test")
		require.NoError(t, err)
		dir := filepath.Join(t.TempDir(), "corpus")
		require.NoError(t, consolidationcorpus.Files(files).WriteNewDir(dir))
		got, err := consolidationcorpus.ReadDir(dir)
		require.NoError(t, err)
		return Files(got)
	}
	first := generate()
	require.Equal(t, first, generate())
	checkCorpus(t, first)
}

func checkCorpus(t *testing.T, files Files) {
	t.Helper()
	require.NoError(t, consolidationcorpus.Files(files).CheckManifest())
	var contexts map[string]Context
	require.NoError(t, json.Unmarshal(files["contexts.json"], &contexts))
	var positives, negatives int
	for name, b := range files {
		isPos, isNeg := strings.HasPrefix(name, "cases/"), strings.HasPrefix(name, "negative/")
		if !isPos && !isNeg {
			continue
		}
		var v Vector
		require.NoError(t, json.Unmarshal(b, &v), name)
		c, ok := contexts[v.Context]
		require.True(t, ok, name)
		var tb types.RootTrustBase = decodeTB(t, files[c.TrustBaseBundle])
		w, q := unhex(v.Wrapper), [32]byte(unhex(v.Query))
		checkVerifier(t, v, c, tb, w, q)
		verdict, snap := Verdict(w, q, c, tb)
		want := expectedOf(verdict, snap, v.Query, v.Expected.Acceptable)
		want.Verdict = "" // the intended classification is not part of the files
		require.Equal(t, want, v.Expected, name)
		if want.Outcome == OutcomeRejected {
			require.Nil(t, v.Expected.Snapshot, name+": a rejection carries no snapshot")
			require.Empty(t, v.Expected.StateID, name)
		} else {
			require.Equal(t, v.Query, v.Expected.StateID, name)
			require.NotNil(t, v.Expected.Snapshot, name)
		}
		if isPos {
			positives++
			var leaves []Leaf
			for _, l := range v.Leaves {
				leaves = append(leaves, Leaf{Key: [32]byte(unhex(l.Key)), Value: [32]byte(unhex(l.Value))})
			}
			tree, err := Build(leaves)
			require.NoError(t, err)
			if r, ok := tree.Root(); ok {
				require.Equal(t, v.Root, hex.EncodeToString(r[:]), name)
			} else if v.Name == "zero-root" {
				require.Equal(t, strings.Repeat("00", 32), v.Root)
			} else {
				require.Equal(t, "", v.Root, name)
			}
			if v.Name != "zero-root" {
				require.Equal(t, v.Certificate, hex.EncodeToString(tree.Certificate(q)), name)
			}
			_, cert, _, err := DecodeWrapper(w)
			require.NoError(t, err)
			require.Equal(t, v.Certificate, hex.EncodeToString(cert))
		} else {
			negatives++
		}
	}
	require.GreaterOrEqual(t, positives, 25)
	require.GreaterOrEqual(t, negatives, 55)
}

// Exercise the public decoder and verifier as well as the independent model.
func checkVerifier(t *testing.T, v Vector, c Context, tb types.RootTrustBase, wrapper []byte, query [32]byte) {
	t.Helper()
	shard, err := ShardFromBits(c.Shard)
	require.NoError(t, err)
	ctx := noninclusion.Context{
		Shard: shard,
		Resolver: func(*types.UnicitySeal) (types.RootTrustBase, error) { return tb, nil },
	}
	if c.ShardConfHash != "" {
		ctx.ShardConfHash = unhex(c.ShardConfHash)
	}
	end, err := strconv.ParseUint(c.NextEpochStart, 10, 64)
	require.NoError(t, err)
	if end != 0 {
		ctx.EpochEnd = func(*types.UnicitySeal) (uint64, bool, error) { return end, true, nil }
	}
	verifier, err := noninclusion.NewVerifier(ctx)
	require.NoError(t, err)
	var response api.GetNonInclusionProofResponseV1
	if err := response.UnmarshalCBOR(wrapper); err != nil {
		require.ErrorIs(t, err, api.ErrNonInclusionProofMalformed)
		require.Equal(t, OutcomeRejected, v.Expected.Outcome, v.Name)
		require.Contains(t, append(v.Expected.Acceptable, v.Expected.Rejection), noninclusion.RejectionMalformed, v.Name)
		return
	}
	stateID := api.StateID(query[:])
	proof, err := response.Proof.ForState(stateID)
	require.NoError(t, err)
	result, err := verifier.Verify(stateID, proof)
	if v.Expected.Outcome == OutcomeRejected {
		require.Error(t, err, v.Name)
		require.Nil(t, result, v.Name)
		require.Contains(t, append(v.Expected.Acceptable, v.Expected.Rejection), noninclusion.RejectionOf(err), v.Name)
		return
	}
	require.NoError(t, err, v.Name)
	require.Equal(t, v.Expected.Outcome, string(result.Outcome()), v.Name)
	require.Equal(t, v.Expected.StateID, hx(result.StateID()), v.Name)
	snap := result.Snapshot()
	want := v.Expected.Snapshot
	require.EqualValues(t, want.NetworkID, snap.NetworkID())
	require.EqualValues(t, want.PartitionID, snap.PartitionID())
	require.Equal(t, want.ShardID, snap.ShardID().String())
	require.Equal(t, want.RootRound, dec(snap.RootRound()))
	require.Equal(t, want.SealTimestampSeconds, dec(snap.SealTimestampSeconds()))
	require.Equal(t, want.RootEpoch, dec(snap.RootEpoch()))
	require.Equal(t, want.ShardRound, dec(snap.ShardRound()))
	require.Equal(t, want.ShardEpoch, dec(snap.ShardEpoch()))
	if want.StateRoot == nil {
		require.True(t, snap.EmptyTree())
	} else {
		require.Equal(t, *want.StateRoot, hx(snap.StateRoot()))
	}
}

// decodeTB opens an authority bundle: exactly one genesis entry, pinned by its own EntryID (the way a verifier opens it).
func decodeTB(t *testing.T, b []byte) types.RootTrustBase {
	bundle, err := types.DecodeTrustBaseBundle(b, types.TrustBaseLimits{MaxBytes: len(b), MaxEntries: 1})
	require.NoError(t, err)
	require.Len(t, bundle.Entries, 1)
	id, err := bundle.Entries[0].EntryID()
	require.NoError(t, err)
	require.NoError(t, types.VerifyTrustBaseBundle(bundle, id))
	require.NoError(t, bundle.Entries[0].VerifyGenesis())
	return bundle.Entries[0]
}

// Property check of the reference relation on random trees: a query is absent iff the tree lacks it, a
// certificate for another key never verifies for a query choosing another branch, and any single bit flip of a
// verifying certificate stops it verifying as absent.
func TestReferenceRelationOnRandomTrees(t *testing.T) {
	rng := rand.New(rand.NewSource(42))
	for iter := 0; iter < 300; iter++ {
		n := rng.Intn(40)
		var leaves []Leaf
		seen := map[[32]byte]bool{}
		for len(leaves) < n {
			var l Leaf
			rng.Read(l.Key[:])
			if rng.Intn(3) == 0 && len(leaves) > 0 { // dense prefix sharing
				l.Key = leaves[rng.Intn(len(leaves))].Key
				l.Key[rng.Intn(32)] ^= 1 << uint(rng.Intn(8))
			}
			rng.Read(l.Value[:])
			if !seen[l.Key] {
				seen[l.Key] = true
				leaves = append(leaves, l)
			}
		}
		tree, err := Build(leaves)
		require.NoError(t, err)
		root, ok := tree.Root()
		var rp *[32]byte
		if ok {
			rp = &root
		}
		var q [32]byte
		rng.Read(q[:])
		if n > 0 && rng.Intn(4) == 0 {
			q = leaves[rng.Intn(n)].Key
		}
		cert := tree.Certificate(q)
		err = Verify(cert, q, rp)
		if tree.Contains(q) {
			require.ErrorIs(t, err, ErrStateIncluded)
			continue
		}
		require.NoError(t, err)
		for k := 0; k < 8 && len(cert) > 0; k++ {
			m := bytes.Clone(cert)
			m[rng.Intn(len(m))] ^= 1 << uint(rng.Intn(8))
			require.Error(t, Verify(m, q, rp), "mutated certificate verifies as absent")
		}
	}
}

// Every context's authority is a valid trust base v2 bundle, and acceptable verdicts are rejections. No file of the corpus is a JSON
// trust base.
func TestAuthorityBundlesAndAcceptableVerdicts(t *testing.T) {
	files := readCorpus(t)
	var contexts map[string]Context
	require.NoError(t, json.Unmarshal(files["contexts.json"], &contexts))
	for name, c := range contexts {
		cb, ok := files[c.TrustBaseBundle]
		require.True(t, ok, name)
		decodeTB(t, cb)
	}
	for name := range files {
		require.False(t, strings.HasPrefix(name, "authority/") && strings.HasSuffix(name, ".json"), name+": the corpus carries no JSON trust base")
	}
	for name, b := range files {
		if !strings.HasPrefix(name, "negative/") {
			continue
		}
		var v Vector
		require.NoError(t, json.Unmarshal(b, &v))
		for _, a := range v.Expected.Acceptable {
			require.Contains(t, []string{VerdictMalformed, VerdictUCInvalid, VerdictAuthority, VerdictCertInvalid}, a, name)
		}
		if v.Expected.Outcome != OutcomeRejected {
			require.Empty(t, v.Expected.Acceptable, name)
		}
	}
}

// The corpus partition is the fixed aggregation partition and every snapshot is of it; the schema has no freshness
// verdict or option.
func TestSchemaHasNoFreshnessAndTheFixedPartition(t *testing.T) {
	require.EqualValues(t, 7, Partition)
	files := readCorpus(t)
	require.NotContains(t, string(files["contexts.json"]), "minRootRound")
	require.NotContains(t, string(files["contexts.json"]), `"partition"`)
	for name, b := range files {
		if strings.HasPrefix(name, "cases/") || strings.HasPrefix(name, "negative/") {
			require.NotContains(t, string(b), "stale", name)
			var v Vector
			require.NoError(t, json.Unmarshal(b, &v))
			if v.Expected.Snapshot != nil {
				require.EqualValues(t, 7, v.Expected.Snapshot.PartitionID, name)
			}
		}
	}
}

// Every sharded and every large-value case is present with the snapshot fields the UC authenticates.
func TestSnapshotsOfTheCorpus(t *testing.T) {
	files := readCorpus(t)
	read := func(name string) Vector {
		var v Vector
		require.NoError(t, json.Unmarshal(files[name+".json"], &v), name)
		return v
	}
	big := read("cases/large-uint64-fields").Expected.Snapshot
	require.Equal(t, "18446744073709551613", big.RootRound)
	require.Equal(t, "18446744073709551612", big.SealTimestampSeconds)
	require.Equal(t, "18446744073709551611", big.RootEpoch)
	require.Equal(t, "18446744073709551610", big.ShardRound)
	require.Equal(t, "9007199254740993", big.ShardEpoch)
	empty := read("cases/empty-tree").Expected.Snapshot
	require.Nil(t, empty.StateRoot, "the certified empty tree is a null state root")
	sharded := read("cases/sharded-absent").Expected.Snapshot
	require.Equal(t, "00", sharded.ShardID)
	require.Equal(t, "", read("cases/shared-prefix").Expected.Snapshot.ShardID)
	require.NotNil(t, sharded.StateRoot)
	require.Equal(t, "01", read("cases/sharded-empty-tree").Expected.Snapshot.ShardID)
	require.Nil(t, read("cases/sharded-empty-tree").Expected.Snapshot.StateRoot)
	for _, n := range []string{"sharded-included", "sharded-shard-01-absent", "sharded-shard-11-singleton", "sharded-random-16", "sharded-same-seal-00", "sharded-same-seal-01"} {
		require.NotEmpty(t, read("cases/"+n).Expected.Snapshot.ShardID, n)
	}
	require.Equal(t, OutcomeIncluded, read("cases/sharded-included").Expected.Outcome)
	require.Equal(t, read("cases/sharded-same-seal-00").Expected.Snapshot.RootRound, read("cases/sharded-same-seal-01").Expected.Snapshot.RootRound)
}

// The policy examples follow from the reference policy over the verified snapshots.
func TestPolicyExamplesAreConsistent(t *testing.T) {
	files := readCorpus(t)
	var p struct {
		Examples []policyExample `json:"examples"`
	}
	require.NoError(t, json.Unmarshal(files["policy.json"], &p))
	require.GreaterOrEqual(t, len(p.Examples), 10)
	seen := map[string]bool{}
	for _, e := range p.Examples {
		require.Equal(t, e.Decision, PolicyDecision(e.Snapshot, e.Checkpoint), e.Name)
		seen[e.Decision] = true
		var v Vector
		require.NoError(t, json.Unmarshal(files[e.Vector+".json"], &v))
		require.Equal(t, *v.Expected.Snapshot, e.Snapshot, e.Name)
	}
	require.True(t, seen["accept"] && seen["reject"])
}
