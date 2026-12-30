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

func (q *waitingQueue) GetUnprocessedBatchWithCursor(ctx context.Context, cursor string, limit int) ([]*models.CertificationRequest, string, error) {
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
			if len(rows) == limit {
				break
			}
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

// These fixtures fit in a single page. Allow a full rescan interval and
// another interval if a row was released just after the previous rescan.
func prefetchUntil(t *testing.T, rm *RoundManager, want int) {
	t.Helper()
	for range 20 {
		if len(rm.commitmentStream) >= want {
			break
		}
		rm.prefetchMongoBatch(t.Context())
	}
	require.Len(t, rm.commitmentStream, want)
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
	reads := histogramSample(t, metrics.MongoPrefetchDuration).GetSampleCount()
	rm.prefetchMongoBatch(t.Context())
	rm.prefetchMongoBatch(t.Context())
	require.Equal(t, reads+1, histogramSample(t, metrics.MongoPrefetchDuration).GetSampleCount())

	late := testutil.CreateTestCertificationRequest(t, "late")
	late.ID = primitive.NewObjectIDFromTimestamp(first.ID.Timestamp().Add(-time.Second))
	queue.rows = []*models.CertificationRequest{late, first}
	prefetchUntil(t, rm, 2)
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
	other := testutil.CreateTestCertificationRequest(t, "also_outstanding")
	other.ID = primitive.NewObjectID()
	rm.commitmentQueue = &waitingQueue{rows: []*models.CertificationRequest{row, other}}
	before := promtest.ToFloat64(metrics.MongoPrefetchExpirationsTotal)

	rm.prefetchMongoBatch(ctx)
	original := <-rm.commitmentStream
	<-rm.commitmentStream
	staged := rm.mongoStaged[other.ID].stagedAt
	rm.sweepMongoDeliveries(ctx, staged.Add(4*time.Minute))
	require.Len(t, rm.mongoStaged, 2)
	rm.sweepMongoDeliveries(ctx, staged.Add(5*time.Minute+time.Second))
	require.Empty(t, rm.mongoStaged)
	rm.sweepMongoDeliveries(ctx, staged.Add(5*time.Minute+2*time.Second))
	require.Equal(t, before+2, promtest.ToFloat64(metrics.MongoPrefetchExpirationsTotal))
	data, err := os.ReadFile(logFile)
	require.NoError(t, err)
	require.Equal(t, 1, strings.Count(string(data), "MongoDB deliveries eligible for retry"))
	require.Contains(t, string(data), "level=WARN")
	require.Contains(t, string(data), "count=2")

	prefetchUntil(t, rm, 2)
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
	rm.prefetchMongoBatch(t.Context())
	delivery := <-rm.commitmentStream

	late := newRow(0)
	queue.rows = append([]*models.CertificationRequest{late}, queue.rows...)
	rm.releaseMongo(delivery)
	seen := make(map[primitive.ObjectID]int)
	for i := 2; i <= 21; i++ {
		queue.rows = append(queue.rows, newRow(i))
		rm.prefetchMongoBatch(t.Context())
		for len(rm.commitmentStream) > 0 {
			seen[(<-rm.commitmentStream).ID]++
		}
	}
	require.Equal(t, 1, seen[late.ID])
	require.Equal(t, 1, seen[first.ID])
	// The first 19 arrivals had a forward poll available within the bound.
	for _, row := range queue.rows[2:21] {
		require.Equal(t, 1, seen[row.ID])
	}
}

func TestPrefetchForwardProgressWithTrackedBacklog(t *testing.T) {
	rm := newStatusRM(t)
	rm.commitmentStream = make(chan *models.CertificationRequest, 550)
	queue := &waitingQueue{}
	rm.commitmentQueue = queue
	const pageSize = 500
	for range 20 * pageSize {
		queue.rows = append(queue.rows, &models.CertificationRequest{ID: primitive.NewObjectID()})
	}
	// Keep the backlog visible across several sweeps. Release a row from the
	// second page while the forward cursor still has more pages to collect.
	var released *models.CertificationRequest
	for poll := range 20 {
		if poll%3 == 0 {
			rm.sweepMongoDeliveries(t.Context(), rm.nextMongoSweep)
		}
		rm.prefetchMongoBatch(t.Context())
		if poll == 9 {
			require.Empty(t, rm.commitmentStream, "the first rescan skips tracked rows")
			rm.releaseMongo(released)
			continue
		}
		if poll == 19 {
			require.Len(t, rm.commitmentStream, 1)
			require.Equal(t, released.ID, (<-rm.commitmentStream).ID)
			break
		}
		page := poll - poll/10
		require.Len(t, rm.commitmentStream, pageSize)
		for _, row := range queue.rows[page*pageSize : (page+1)*pageSize] {
			delivery := <-rm.commitmentStream
			require.Equal(t, row.ID, delivery.ID)
			if row == queue.rows[pageSize] {
				released = delivery
			}
		}
	}
	require.Equal(t, queue.rows[18*pageSize-1].ID.Hex(), rm.lastFetchedID)
}
