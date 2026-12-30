package round

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	promtest "github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson/primitive"

	"github.com/unicitynetwork/aggregator-go/internal/config"
	"github.com/unicitynetwork/aggregator-go/internal/logger"
	"github.com/unicitynetwork/aggregator-go/internal/metrics"
	"github.com/unicitynetwork/aggregator-go/internal/models"
	"github.com/unicitynetwork/aggregator-go/internal/testutil"
	"github.com/unicitynetwork/aggregator-go/pkg/api"
)

// Keep the row visible until certification, as Mongo does. Return a fresh
// object on each read and signal each poll so the test need not sleep.
type waitingQueue struct {
	resetRecordingCommitmentQueue
	rows  []*models.CertificationRequest
	polls chan struct{}
}

func (q *waitingQueue) GetUnprocessedBatchWithCursor(ctx context.Context, cursor string, _ int) ([]*models.CertificationRequest, string, error) {
	if q.polls != nil {
		select {
		case q.polls <- struct{}{}:
		case <-ctx.Done():
			return nil, "", ctx.Err()
		}
	}
	var rows []*models.CertificationRequest
	for _, row := range q.rows {
		if row.ID.Hex() > cursor {
			copy := *row
			rows = append(rows, &copy)
		}
	}
	if len(rows) == 0 {
		return nil, "", nil
	}
	return rows, rows[len(rows)-1].ID.Hex(), nil
}

func (q *waitingQueue) CountUnprocessed(context.Context) (int64, error) {
	return int64(len(q.rows)), nil
}

func TestPrefetchWaitingCommitment(t *testing.T) {
	rm := newStatusRM(t)
	rm.config = &config.Config{}
	rm.commitmentStream = make(chan *models.CertificationRequest, 128)
	row := testutil.CreateTestCertificationRequest(t, "waiting")
	row.ID = primitive.NewObjectID()
	queue := &waitingQueue{rows: []*models.CertificationRequest{row}, polls: make(chan struct{})}
	rm.commitmentQueue = queue
	rm.startCommitmentPrefetcher(t.Context())
	t.Cleanup(rm.stopCommitmentPrefetcher)

	poll := func() {
		t.Helper()
		select {
		case <-queue.polls:
		case <-time.After(5 * time.Second):
			t.Fatal("prefetcher did not poll")
		}
	}
	poll()
	poll()
	require.Len(t, rm.commitmentStream, 1)
	for range 4 {
		poll()
	}
	require.Len(t, rm.commitmentStream, 1, "while buffered")

	rm.startStatusRound(t, 1, 1000)
	delivery := <-rm.commitmentStream
	rm.currentRound.Commitments = append(rm.currentRound.Commitments, delivery)
	process(t, rm, delivery)
	for range 4 {
		poll()
	}
	require.Empty(t, rm.commitmentStream, "while awaiting certification")

	rm.abandonSupersededRound(t.Context(), api.NewBigIntFromUint64(3), 1001)
	for range 4 {
		poll()
	}
	require.Len(t, rm.commitmentStream, 1, "after a skipped round")
	require.Equal(t, row.ID, (<-rm.commitmentStream).ID)
}

func TestPrefetchLateInsertBehindCursor(t *testing.T) {
	rm := newStatusRM(t)
	rm.commitmentStream = make(chan *models.CertificationRequest, 128)
	first := testutil.CreateTestCertificationRequest(t, "first")
	first.ID = primitive.NewObjectID()
	queue := &waitingQueue{rows: []*models.CertificationRequest{first}}
	rm.commitmentQueue = queue
	rm.prefetchMongoBatch(t.Context())

	late := testutil.CreateTestCertificationRequest(t, "late")
	late.ID = primitive.NewObjectIDFromTimestamp(first.ID.Timestamp().Add(-time.Second))
	queue.rows = []*models.CertificationRequest{late, first}
	rm.prefetchMongoBatch(t.Context())
	rm.prefetchMongoBatch(t.Context())
	require.Len(t, rm.commitmentStream, 2)
	require.Equal(t, first.ID, (<-rm.commitmentStream).ID)
	require.Equal(t, late.ID, (<-rm.commitmentStream).ID)
}

func TestPrefetchDeliveryExpiresOnce(t *testing.T) {
	ctx := t.Context()
	rm := newStatusRM(t)
	logFile := filepath.Join(t.TempDir(), "prefetch.log")
	log, err := logger.NewWithConfig(logger.LogConfig{FilePath: logFile, Level: "warn", Format: "text"})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, log.Close()) })
	rm.logger = log
	rm.commitmentStream = make(chan *models.CertificationRequest, 128)
	row := testutil.CreateTestCertificationRequest(t, "outstanding")
	row.ID = primitive.NewObjectID()
	rm.commitmentQueue = &waitingQueue{rows: []*models.CertificationRequest{row}}
	before := promtest.ToFloat64(metrics.MongoPrefetchExpirationsTotal)

	rm.prefetchMongoBatch(ctx)
	original := <-rm.commitmentStream
	staged := rm.mongoStaged[row.ID].stagedAt
	rm.sweepMongoDeliveries(ctx, staged.Add(4*time.Minute))
	require.Len(t, rm.mongoStaged, 1)
	rm.sweepMongoDeliveries(ctx, staged.Add(5*time.Minute+time.Second))
	require.Empty(t, rm.mongoStaged)
	rm.sweepMongoDeliveries(ctx, staged.Add(5*time.Minute+2*time.Second))
	require.Equal(t, before+1, promtest.ToFloat64(metrics.MongoPrefetchExpirationsTotal))
	data, err := os.ReadFile(logFile)
	require.NoError(t, err)
	require.Equal(t, 1, strings.Count(string(data), "MongoDB delivery eligible for retry"))
	require.Contains(t, string(data), "level=WARN")

	rm.prefetchMongoBatch(ctx)
	require.Len(t, rm.commitmentStream, 1)
	retry := <-rm.commitmentStream
	require.NotSame(t, original, retry)
	require.Equal(t, original.ID, retry.ID)
	// A late cleanup of the first delivery cannot release the new one.
	rm.releaseMongo(original)
	require.Same(t, retry, rm.mongoStaged[row.ID].request)
	rm.startStatusRound(t, 1, 1000)
	defer rm.currentRound.Snapshot.Discard(ctx)
	process(t, rm, original, retry)
	require.Len(t, rm.currentRound.PendingCommitments, 1)
	require.Len(t, rm.currentRound.PendingLeaves, 1)
}

func TestPrefetchRevisitsOlderRowsDuringTraffic(t *testing.T) {
	ctx := t.Context()
	rm := newStatusRM(t)
	rm.commitmentStream = make(chan *models.CertificationRequest, 128)
	queue := &waitingQueue{}
	rm.commitmentQueue = queue
	newRow := func(offset int) *models.CertificationRequest {
		row := testutil.CreateTestCertificationRequest(t, "traffic")
		row.ID = primitive.NewObjectIDFromTimestamp(time.Unix(1000+int64(offset), 0))
		return row
	}
	first := newRow(1)
	queue.rows = append(queue.rows, first)
	rm.prefetchMongoBatch(ctx)
	delivery := <-rm.commitmentStream

	late := newRow(0)
	queue.rows = append([]*models.CertificationRequest{late}, queue.rows...)
	for i := 2; i <= 4; i++ {
		newer := newRow(i)
		queue.rows = append(queue.rows, newer)
		rm.prefetchMongoBatch(ctx)
		require.Len(t, rm.commitmentStream, 1)
		require.Equal(t, newer.ID, (<-rm.commitmentStream).ID)
	}

	rm.sweepMongoDeliveries(ctx, rm.nextMongoSweep)
	queue.rows = append(queue.rows, newRow(5))
	rm.prefetchMongoBatch(ctx)
	require.Len(t, rm.commitmentStream, 2)
	require.Equal(t, late.ID, (<-rm.commitmentStream).ID)
	require.Equal(t, queue.rows[5].ID, (<-rm.commitmentStream).ID)

	rm.releaseMongo(delivery)
	queue.rows = append(queue.rows, newRow(6))
	rm.prefetchMongoBatch(ctx)
	require.Len(t, rm.commitmentStream, 2)
	require.Equal(t, first.ID, (<-rm.commitmentStream).ID)
	require.Equal(t, queue.rows[6].ID, (<-rm.commitmentStream).ID)
}
