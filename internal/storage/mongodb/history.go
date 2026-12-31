package mongodb

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/unicitynetwork/bft-go-base/types"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"

	"github.com/unicitynetwork/aggregator-go/internal/models"
	"github.com/unicitynetwork/aggregator-go/pkg/api"
)

const historyHeader = "{\"format\":\"aggregator-history-v2\"}\n"

type historyBlock struct {
	Position    uint64      `json:"position"`
	Index       uint64      `json:"index"`
	Root        string      `json:"root"`
	Previous    string      `json:"previous"`
	Time        uint64      `json:"time"`
	Certificate string      `json:"certificate"`
	Leaves      [][2]string `json:"leaves"`
}

// HistorySummary covers the whole output, including any prefix from a prior run.
type HistorySummary struct {
	First    uint64 `json:"first"`
	Last     uint64 `json:"last"`
	Previous string `json:"previous"`
	Root     string `json:"root"`
	Blocks   uint64 `json:"blocks"`
	Changes  uint64 `json:"changes"`
	Leaves   uint64 `json:"leaves"`
	Skipped  uint64 `json:"skipped"`
}

func (s *HistorySummary) add(b historyBlock) error {
	if b.Position != s.Blocks || b.Index <= s.Last {
		return fmt.Errorf("block %d: unexpected position or index", b.Index)
	}
	prev, root := b.Previous, b.Root
	if s.Blocks == 0 {
		if prev == "" {
			prev = strings.Repeat("0", 64)
		}
		if root == "" {
			root = strings.Repeat("0", 64)
		}
		s.First, s.Previous = b.Index, prev
	} else {
		if prev != s.Root {
			return fmt.Errorf("block %d: previous root mismatch after block %d", b.Index, s.Last)
		}
		s.Skipped += b.Index - s.Last - 1
	}
	if (prev == root) != (len(b.Leaves) == 0) {
		return fmt.Errorf("block %d: root change and leaf count disagree", b.Index)
	}
	if prev != root {
		s.Changes++
	}
	s.Blocks++
	s.Last, s.Root = b.Index, root
	s.Leaves += uint64(len(b.Leaves))
	return nil
}

// The finalized block selects the winning proposal. The proposal and records
// are written before finalization, and abandoned attempts can share its index.
func historyRecords(ctx context.Context, db *mongo.Database, block models.BlockBSON, position uint64) (historyBlock, error) {
	index, err := strconv.ParseUint(block.Index.String(), 10, 64)
	if err != nil {
		return historyBlock{}, err
	}
	b := historyBlock{position, index, block.RootHash, block.PreviousBlockHash, block.ReferenceTime, block.UnicityCertificate, make([][2]string, 0)}
	if err := b.checkCertificate(); err != nil {
		return b, fmt.Errorf("block %d: %w", index, err)
	}
	// The tree is insert-only, so an unchanged root means an empty batch.
	if block.PreviousBlockHash == block.RootHash {
		return b, nil
	}
	filter := bson.M{"blockNumber": block.Index, "proposalId": block.ProposalID}
	if block.ProposalID == "" {
		filter["proposalId"] = bson.M{"$in": bson.A{"", nil}}
	}
	opts := options.Find().SetSort(bson.D{{Key: "leafIndex", Value: 1}}).SetAllowDiskUse(true).SetBatchSize(256).SetMaxTime(10 * time.Second).
		SetProjection(bson.M{"_id": 0, "leafIndex": 1, "stateId": 1, "certificationData.transactionHash": 1, "referenceTime": 1})
	cursor, err := db.Collection(aggregatorRecordCollection).Find(ctx, filter, opts)
	if err != nil {
		return b, err
	}
	defer cursor.Close(ctx)
	for cursor.Next(ctx) {
		if len(b.Leaves) == 1<<20 {
			return b, fmt.Errorf("block %d: too many leaves", index)
		}
		var r models.AggregatorRecordBSON
		if err := cursor.Decode(&r); err != nil {
			return b, err
		}
		tx := r.CertificationData.TransactionHash
		if r.LeafIndex.String() != strconv.Itoa(len(b.Leaves)) || r.ReferenceTime != b.Time || len(r.StateID) != 64 || len(tx) != 64 {
			return b, fmt.Errorf("block %d: invalid record at leaf %d", index, len(b.Leaves))
		}
		b.Leaves = append(b.Leaves, [2]string{r.StateID, tx})
	}
	return b, cursor.Err()
}

func (b historyBlock) checkCertificate() error {
	data, err := hex.DecodeString(b.Certificate)
	if err != nil {
		return err
	}
	var cert types.UnicityCertificate
	if err := types.Cbor.Unmarshal(data, &cert); err != nil {
		return fmt.Errorf("decode certificate: %w", err)
	}
	ir := cert.InputRecord
	if ir == nil || ir.RoundNumber != b.Index || ir.Timestamp != b.Time {
		return errors.New("certificate round or time mismatch")
	}
	matches := func(raw []byte, stored string) bool {
		if b.Position == 0 {
			if len(raw) == 0 {
				raw = make([]byte, 32)
			}
			if stored == "" {
				stored = strings.Repeat("0", 64)
			}
		}
		return len(raw) == 32 && hex.EncodeToString(raw) == stored
	}
	// The local stub has no previous hash. Its block still carries the link.
	stub := ir.PreviousHash == nil && cert.TRHash == nil && cert.UnicityTreeCertificate == nil
	if !matches(ir.Hash, b.Root) || (!stub && !matches(ir.PreviousHash, b.Previous)) {
		return errors.New("certificate root mismatch")
	}
	return nil
}

// Only the final incomplete line may be discarded, and only after the
// last complete block has been matched against the source.
func historyPrefix(f *os.File) (HistorySummary, []byte, int64, error) {
	var s HistorySummary
	reader := bufio.NewReader(f)
	header, err := reader.ReadSlice('\n')
	if errors.Is(err, io.EOF) && strings.HasPrefix(historyHeader, string(header)) {
		if len(header) == 0 {
			return s, nil, 0, nil
		}
		if err := f.Truncate(0); err != nil {
			return s, nil, 0, err
		}
		_, err := f.Seek(0, io.SeekStart)
		return s, nil, 0, err
	}
	if err != nil || string(header) != historyHeader {
		return s, nil, 0, errors.New("invalid history export header")
	}
	offset := int64(len(header))
	var last []byte
	for {
		line, err := reader.ReadBytes('\n')
		if errors.Is(err, io.EOF) {
			return s, last, offset, nil
		}
		if err != nil {
			return s, nil, 0, err
		}
		var b historyBlock
		if err := json.Unmarshal(line, &b); err != nil {
			return s, nil, 0, err
		}
		if err := s.add(b); err != nil {
			return s, nil, 0, err
		}
		last = line
		offset += int64(len(line))
	}
}

func historyIndex(n uint64) *api.BigInt {
	return api.NewBigInt(new(big.Int).SetUint64(n))
}

// ExportHistory reads finalized blocks from the inclusive lower bound. Through
// zero means the latest finalized block at startup. The caller owns the file.
func ExportHistory(ctx context.Context, db *mongo.Database, f *os.File, from, through uint64) (HistorySummary, error) {
	var s HistorySummary
	if from == 0 || (through != 0 && through < from) {
		return s, errors.New("invalid block range")
	}
	blocks := db.Collection(blockCollection)
	bounds := bson.M{"$gte": bigIntToDecimal128(historyIndex(from))}
	if through != 0 {
		bounds["$lte"] = bigIntToDecimal128(historyIndex(through))
	}
	filter := bson.M{"finalized": true, "index": bounds}
	var end models.BlockBSON
	err := blocks.FindOne(ctx, filter, options.FindOne().SetSort(bson.D{{Key: "index", Value: -1}}).SetProjection(bson.M{"index": 1})).Decode(&end)
	if err != nil {
		return s, fmt.Errorf("find last finalized block: %w", err)
	}
	bounds["$lte"] = end.Index
	s, last, offset, err := historyPrefix(f)
	if err != nil {
		return s, err
	}
	if last != nil {
		if (s.First < from && from != s.Last) || (through != 0 && s.Last > through) {
			return s, errors.New("existing export outside requested range")
		}
		bounds["$gte"] = bigIntToDecimal128(historyIndex(s.Last))
	}
	opts := options.Find().SetSort(bson.D{{Key: "index", Value: 1}}).SetBatchSize(64).
		SetProjection(bson.M{"_id": 0, "index": 1, "rootHash": 1, "previousBlockHash": 1, "referenceTime": 1, "unicityCertificate": 1, "proposalId": 1})
	cursor, err := blocks.Find(ctx, filter, opts)
	if err != nil {
		return s, err
	}
	defer cursor.Close(ctx)
	for cursor.Next(ctx) {
		var block models.BlockBSON
		if err := cursor.Decode(&block); err != nil {
			return s, err
		}
		position := s.Blocks
		if last != nil {
			position--
		}
		b, err := historyRecords(ctx, db, block, position)
		if err != nil {
			return s, err
		}
		data, err := json.Marshal(b)
		if err != nil {
			return s, err
		}
		data = append(data, '\n')
		if last != nil && !bytes.Equal(last, data) {
			return s, errors.New("last export record differs from database")
		}
		if last == nil {
			if err := s.add(b); err != nil {
				return s, err
			}
		}
		if offset != 0 {
			if err := f.Truncate(offset); err != nil {
				return s, err
			}
			if _, err := f.Seek(offset, io.SeekStart); err != nil {
				return s, err
			}
			offset = 0
		} else if position == 0 {
			if _, err := f.WriteString(historyHeader); err != nil {
				return s, err
			}
		}
		if last != nil {
			last = nil
			continue
		}
		if _, err := f.Write(data); err != nil {
			return s, err
		}
	}
	if err := cursor.Err(); err != nil {
		return s, err
	}
	if last != nil || strconv.FormatUint(s.Last, 10) != end.Index.String() {
		return s, errors.New("missing finalized export boundary")
	}
	return s, f.Sync()
}
