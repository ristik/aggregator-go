//go:build e2e_bft

package integration

import (
	"context"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"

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
	c := newCluster(t, ubft, mongoURI, redisHost, redisPort, 1, 39600, nil, "restore")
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
