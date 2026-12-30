package round

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson/primitive"

	"github.com/unicitynetwork/aggregator-go/internal/config"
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
