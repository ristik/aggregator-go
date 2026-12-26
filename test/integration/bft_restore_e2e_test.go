//go:build e2e_bft

package integration

import (
	"context"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"

	"github.com/unicitynetwork/aggregator-go/internal/models"
	smtbackend "github.com/unicitynetwork/aggregator-go/internal/smt/backend"
	"github.com/unicitynetwork/aggregator-go/internal/testutil"
	"github.com/unicitynetwork/aggregator-go/pkg/api"
)

// The database of a single-shard aggregator is replaced by a copy taken before further rounds that
// added no leaves: the root has certified later rounds with the same root. The aggregator must
// continue from the copy, keep serving the leaves it holds and certify new ones.
//
//	go test -tags=e2e_bft ./test/integration -run TestBFTRestoreBehindByEmptyRoundsE2E -v
func TestBFTRestoreBehindByEmptyRoundsE2E(t *testing.T) {
	ctx := t.Context()
	ubft := buildBinary(t, os.Getenv("UBFT_BIN"), "github.com/unicitynetwork/bft-core/cli/ubft", "ubft")
	mongoURI := startMongoCleanly(t)
	redisHost, redisPort := startRedisCleanly(t)
	// Keep the fixed listeners out of the ephemeral range used by earlier tests.
	c := newCluster(t, ubft, mongoURI, redisHost, redisPort, 1, 9550, nil, "restore")
	sh := c.shards[0]
	stop := func() { sh.stopFn(); sh.stopFn = nil }
	start := func() { sh.stopFn = startConsolidationAggregator(ctx, t, sh.opts) }

	var sent []*api.CertificationRequest
	certify := func(tag string) {
		req := c.newState(sh, tag)
		require.Eventually(t, func() bool { return c.submit(sh, req) }, 30*time.Second, 200*time.Millisecond)
		sent = append(sent, req)
		verifyAll(t, c, sh, sent)
	}
	certify("before-copy")
	stop()

	client, err := mongo.Connect(ctx, options.Client().ApplyURI(mongoURI))
	require.NoError(t, err)
	defer func() { _ = client.Disconnect(context.Background()) }()
	db := client.Database(dbNameFor(sh.opts))
	backup := dumpDatabase(t, db)
	copiedAt := latestBlockNumber(t, db)

	start()
	waitForBlock(t, sh.serving(), copiedAt+5, 60*time.Second)
	stop()
	require.Greater(t, latestBlockNumber(t, db), copiedAt+3)

	restoreDatabase(t, db, backup)
	require.Equal(t, copiedAt, latestBlockNumber(t, db))
	start()
	waitForBlock(t, sh.serving(), copiedAt+6, 60*time.Second)
	verifyAll(t, c, sh, sent)
	certify("after-restore")

}

// A backup can contain a proposal from a round the root certified as empty.
// Its leaf must still be eligible for submission after the restore.
func TestBFTRestoreResubmitsSkippedProposalOnceE2E(t *testing.T) {
	ctx := t.Context()
	ubft := buildBinary(t, os.Getenv("UBFT_BIN"), "github.com/unicitynetwork/bft-core/cli/ubft", "ubft")
	mongoURI := startMongoCleanly(t)
	redisHost, redisPort := startRedisCleanly(t)
	c := newCluster(t, ubft, mongoURI, redisHost, redisPort, 1, 9610, nil, "skipped")
	sh := c.shards[0]
	stop := func() { sh.stopFn(); sh.stopFn = nil }
	start := func() { sh.stopFn = startConsolidationAggregator(ctx, t, sh.opts) }

	client, err := mongo.Connect(ctx, options.Client().ApplyURI(mongoURI))
	require.NoError(t, err)
	defer func() { _ = client.Disconnect(context.Background()) }()
	db := client.Database(dbNameFor(sh.opts))

	checkProof := func(req *api.CertificationRequest) *models.AggregatorRecord {
		proof := fetchInclusionProofV2(t, sh.serving(), req.StateID, 35*time.Second)
		require.NoError(t, c.verifyProof(sh, req, proof))
		var uc types.UnicityCertificate
		require.NoError(t, types.Cbor.Unmarshal(proof.InclusionProof.UnicityCertificate, &uc))
		require.Equal(t, uc.GetRoundNumber(), proof.BlockNumber)
		record, err := sh.agg.stor.AggregatorRecordStorage().GetByStateID(ctx, req.StateID)
		require.NoError(t, err)
		require.NotNil(t, record)
		require.LessOrEqual(t, record.BlockNumber.Uint64(), proof.BlockNumber)
		require.NotNil(t, proof.InclusionProof.ReferenceTime)
		require.Equal(t, record.ReferenceTime, *proof.InclusionProof.ReferenceTime)
		block, err := sh.agg.stor.BlockStorage().GetByNumber(ctx, record.BlockNumber)
		require.NoError(t, err)
		require.NotNil(t, block)
		require.Equal(t, block.ReferenceTime, record.ReferenceTime)
		return record
	}

	first := c.newState(sh, "original")
	require.Eventually(t, func() bool { return c.submit(sh, first) }, 30*time.Second, 200*time.Millisecond)
	original := checkProof(first)
	pending := testutil.CreateTestCertificationRequest(t, "skipped")
	snapshot, err := sh.agg.mgr.GetSMTBackend().CreateSnapshot(ctx)
	require.NoError(t, err)
	baseRoot := snapshot.BaseRoot()
	key, err := pending.StateID.GetTreeKey()
	require.NoError(t, err)
	pending.ReferenceTime = sh.agg.mgr.CurrentReferenceTime()
	value, err := pending.LeafValue(pending.ReferenceTime)
	require.NoError(t, err)
	applied, err := snapshot.AddLeavesClassified(ctx, []smtbackend.LeafInput{{Key: key, Value: value}})
	snapshot.Discard(ctx)
	require.NoError(t, err)
	require.NoError(t, applied.ValidateAllAccepted(1))

	stop()
	backup := dumpDatabase(t, db)
	copiedAt := latestBlockNumber(t, db)
	start()
	waitForBlock(t, sh.serving(), copiedAt+5, 60*time.Second)
	head, err := sh.agg.stor.BlockStorage().GetLatest(ctx)
	require.NoError(t, err)
	require.NotNil(t, head)
	require.Equal(t, baseRoot, []byte(head.RootHash))
	stop()

	restoreDatabase(t, db, backup)
	// Replace any in-flight empty proposal at this index with the pending leaf.
	index := api.NewBigIntFromUint64(uint64(copiedAt + 1))
	block := models.NewBlock(index, "unicity", 0, "1.0", "testnet", applied.CandidateRoot, head.RootHash, nil, pending.ReferenceTime)
	block.ProposalBaseRoot = head.RootHash
	block.Status = models.FinalityStatusProposed
	block.ProposalID = "skipped"
	record := models.NewAggregatorRecord(pending, index, api.NewBigIntFromUint64(0))
	record.ProposalID = block.ProposalID
	rawBlock, err := block.ToBSON()
	require.NoError(t, err)
	rawRecord, err := record.ToBSON()
	require.NoError(t, err)
	_, err = db.Collection("blocks").ReplaceOne(ctx, bson.M{"index": rawBlock.Index, "finalized": false}, rawBlock, options.Replace().SetUpsert(true))
	require.NoError(t, err)
	_, err = db.Collection("aggregator_records").InsertOne(ctx, rawRecord)
	require.NoError(t, err)

	start()
	waitForBlock(t, sh.serving(), head.Index.Int64()+1, 60*time.Second)
	require.Equal(t, original.ReferenceTime, checkProof(first).ReferenceTime)
	req := pending.ToAPI()
	require.Eventually(t, func() bool { return c.submit(sh, req) }, 30*time.Second, 200*time.Millisecond)
	finalized := checkProof(req)
	require.Greater(t, finalized.BlockNumber.Uint64(), head.Index.Uint64())
	require.Equal(t, original.ReferenceTime, checkProof(first).ReferenceTime)

	stop()
	start()
	waitForBlock(t, sh.serving(), finalized.BlockNumber.Int64()+1, 60*time.Second)
	require.Equal(t, original.ReferenceTime, checkProof(first).ReferenceTime)
	require.Equal(t, finalized.ReferenceTime, checkProof(req).ReferenceTime)
	skipped, err := sh.agg.stor.BlockStorage().GetByNumber(ctx, index)
	require.NoError(t, err)
	require.Nil(t, skipped)
	count, err := db.Collection("aggregator_records").CountDocuments(ctx, bson.M{"stateId": req.StateID.String()})
	require.NoError(t, err)
	require.Equal(t, int64(2), count, "one pending record and one finalized record")
}

func verifyAll(t *testing.T, c *cluster, sh *clusterShard, sent []*api.CertificationRequest) {
	t.Helper()
	for _, req := range sent {
		require.NoError(t, c.verifyProof(sh, req, fetchInclusionProofV2(t, sh.serving(), req.StateID, 35*time.Second)))
	}
}

// dumpDatabase returns every document of every collection; the aggregator must be stopped.
func dumpDatabase(t *testing.T, db *mongo.Database) map[string][]any {
	t.Helper()
	names, err := db.ListCollectionNames(t.Context(), bson.D{})
	require.NoError(t, err)
	out := make(map[string][]any, len(names))
	for _, name := range names {
		cur, err := db.Collection(name).Find(t.Context(), bson.D{})
		require.NoError(t, err)
		var docs []bson.Raw
		require.NoError(t, cur.All(t.Context(), &docs))
		for _, doc := range docs {
			out[name] = append(out[name], doc)
		}
	}
	return out
}

// restoreDatabase replaces the documents of the database with the dumped ones, keeping the indexes.
func restoreDatabase(t *testing.T, db *mongo.Database, dump map[string][]any) {
	t.Helper()
	names, err := db.ListCollectionNames(t.Context(), bson.D{})
	require.NoError(t, err)
	for _, name := range names {
		_, err := db.Collection(name).DeleteMany(t.Context(), bson.D{})
		require.NoError(t, err)
		if docs := dump[name]; len(docs) > 0 {
			_, err := db.Collection(name).InsertMany(t.Context(), docs)
			require.NoError(t, err)
		}
	}
}

// latestBlockNumber is the number of the newest finalized block in the database.
func latestBlockNumber(t *testing.T, db *mongo.Database) int64 {
	t.Helper()
	var block struct {
		Index primitive.Decimal128 `bson:"index"`
	}
	require.NoError(t, db.Collection("blocks").FindOne(t.Context(), bson.M{"finalized": true},
		options.FindOne().SetSort(bson.M{"index": -1})).Decode(&block))
	n, err := strconv.ParseInt(block.Index.String(), 10, 64)
	require.NoError(t, err)
	return n
}
