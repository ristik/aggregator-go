package bft

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/unicitynetwork/bft-core/core/trustbase/query"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/aggregator-go/internal/storage/interfaces"
	"github.com/unicitynetwork/aggregator-go/internal/trustbase/utb"
)

// UTBHistory is the signed trust-base history (record version 2) as the BFT client uses it; internal/trustbase/utb.History implements it. The client
// keeps no second store: it reads the entries the history holds and extends it only through Ingest and CatchUp.
type UTBHistory interface {
	Committee(epoch uint64) (*types.RootTrustBaseV2, error)
	Tip() (epoch uint64, id [types.TrustBaseV2IDLen]byte)
	Ingest(ctx context.Context, updates [][]byte) (added int, gap bool, err error)
	CatchUp(ctx context.Context, f gettrustbase.Fetcher, peers []peer.ID, to *uint64) (int, error)
	// NoteSeen records an epoch a certificate claimed that is not held (a readiness hint only); NoteFeed records the outcome of a catch-up against the roots.
	NoteSeen(epoch uint64)
	ClearSeen()
	NoteFeed(err error)
}

// utbHistoryProvider is implemented by the trust-base provider of a deployment with the signed trust-base history.
type utbHistoryProvider interface {
	UTBHistory() UTBHistory
}

// errNoV1: a deployment with the signed history has no version 1 trust bases; a runtime projection is never handed out as a trust entry.
var errNoV1 = errors.New("version 1 trust bases are not used with the signed trust-base history")

type utbProvider struct{ h UTBHistory }

// NewUTBProvider makes the history the BFT client's trust-base provider; the client then verifies every certificate from the signed entries only.
func NewUTBProvider(h UTBHistory) interfaces.TrustBaseProvider { return utbProvider{h} }

func (utbProvider) GetByEpoch(context.Context, uint64) (*types.RootTrustBaseV1, error) {
	return nil, errNoV1
}

func (p utbProvider) UTBHistory() UTBHistory { return p.h }

func (c *BFTClientImpl) utbTip() uint64 { e, _ := c.utb.Tip(); return e }

// ErrNextEpochNotFetched: the roots did not serve the entry after the held tip.
var ErrNextEpochNotFetched = errors.New("the next trust-base entry could not be fetched")

// utbAuthority makes the held history the authority source of the shared UC authenticator: local reads of held entries only.
type utbAuthority struct{ h UTBHistory }

func (a utbAuthority) GetAdmittedAuthority(_ context.Context, epoch uint64) (types.RootTrustBase, bool, error) {
	e, err := a.h.Committee(epoch)
	if errors.Is(err, utb.ErrUnknownEpoch) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return e, true, nil
}

// utbIntake is the intake view of the held history: the admitted root peer set derives from it and the single catch-up worker extends it, by peer
// GetTrustBase from the held tip, never by root HTTP and never from an epoch advertised by a message.
type utbIntake struct{ c *BFTClientImpl }

func (i utbIntake) GetByEpochLocal(_ context.Context, epoch uint64) (types.RootTrustBase, error) {
	e, err := i.c.utb.Committee(epoch)
	if errors.Is(err, utb.ErrUnknownEpoch) {
		return nil, interfaces.ErrTrustBaseNotFound
	}
	if err != nil {
		return nil, err
	}
	return e, nil
}

func (i utbIntake) Head(context.Context) (uint64, error) { return i.c.utbTip(), nil }

// AdmitNext fetches the entry after the held tip from the roots (newest held committee first), authenticated by the store from the tip.
func (i utbIntake) AdmitNext(ctx context.Context) (uint64, error) {
	c := i.c
	held, id := c.utb.Tip()
	next := held + 1
	fetcher, peers := c.utbFetcher(), c.utbPeers()
	if fetcher == nil || len(peers) == 0 {
		return 0, fmt.Errorf("%w: no peer to ask", ErrNextEpochNotFetched)
	}
	c.logger.WithContext(ctx).Info("trust-base catch-up started", "from", next, "peers", len(peers))
	pages := &loggingFetcher{f: fetcher, c: c, held: held, id: id}
	added, err := c.utb.CatchUp(ctx, pages, peers, &next)
	if errors.Is(ctx.Err(), context.Canceled) || errors.Is(err, context.Canceled) {
		return 0, context.Canceled
	}
	tip := c.utbTip()
	// Sync requires unanimity at the tip. Readiness only needs one matching
	// answer, provided no peer reported a different history or a missing entry.
	if pages.conflict != nil {
		err = errors.Join(err, pages.conflict)
	} else if tip < next && pages.offered && err == nil {
		err = fmt.Errorf("a root offered epoch %d but no entry was admitted", next)
	} else if tip < next && pages.current && !pages.offered &&
		(errors.Is(err, gettrustbase.ErrNoPeer) || errors.Is(err, context.DeadlineExceeded)) {
		err = nil
	}
	c.utb.NoteFeed(err)
	if err != nil {
		c.logger.WithContext(ctx).Warn("trust-base catch-up finished", "added", added, "tip", tip, "error", err.Error())
	} else {
		c.logger.WithContext(ctx).Info("trust-base catch-up finished", "added", added, "tip", tip)
	}
	if tip < next {
		if err == nil {
			// the roots answered coherently and have nothing newer: an unverified claim of a higher epoch was not backed by them
			c.utb.ClearSeen()
			err = errors.New("no root served it")
		}
		return 0, fmt.Errorf("%w: epoch %d: %w", ErrNextEpochNotFetched, next, err)
	}
	return next, nil
}

// utbFetcher is the GetTrustBase client on this node's libp2p peer (or the injected one).
func (c *BFTClientImpl) utbFetcher() gettrustbase.Fetcher {
	if c.trustBaseFetcher != nil {
		return c.trustBaseFetcher
	}
	c.mu.Lock()
	self := c.peer
	c.mu.Unlock()
	if self == nil {
		return nil
	}
	return &gettrustbase.Client{Peer: self}
}

// utbPeers are the roots of the newest held committee first, then of every older one.
func (c *BFTClientImpl) utbPeers() peer.IDSlice {
	var peers peer.IDSlice
	for epoch := c.utbTip(); ; epoch-- {
		e, err := c.utb.Committee(epoch)
		if err != nil {
			break
		}
		if ids, err := rootNodesIDSlice(e); err == nil {
			peers = mergePeerIDs(peers, ids)
		}
		if epoch == 0 {
			break
		}
	}
	return peers
}

// noteAdmitted records that the history now holds the epoch: the admitted head and the admitted root peer set follow it.
func (c *BFTClientImpl) noteAdmitted(ctx context.Context, epoch uint64) {
	for cur := c.admittedHead.Load(); epoch > cur && !c.admittedHead.CompareAndSwap(cur, epoch); cur = c.admittedHead.Load() {
	}
	c.refreshMembership(ctx)
}

// handleCombinedResponse appends the attached signed entries and then handles the response exactly as a legacy one: the entries are an authority update
// independent of the status, a valid entry never turns a rejection into an acceptance and an invalid one never affects the certificate. A gap only wakes
// the catch-up worker (coalesced); the message path never fetches.
func (c *BFTClientImpl) handleCombinedResponse(ctx context.Context, cr *certification.CertificationResponse, updates [][]byte) error {
	c.ensureIntake()
	if c.utb != nil && len(updates) > 0 {
		added, gap, err := c.utb.Ingest(ctx, updates)
		switch {
		case errors.Is(err, utb.ErrLocal), errors.Is(err, context.Canceled):
			// this process's store (or a cancelled caller), not a bad attachment
			c.logger.WithContext(ctx).Error("trust-base update not stored", "error", err.Error())
		case err != nil:
			c.logger.WithContext(ctx).Warn("dropping an invalid trust-base update", "error", err.Error())
		case gap:
			c.logger.WithContext(ctx).Info("trust-base gap in certification response", "added", added, "tip", c.utbTip())
			c.catchup.Signal()
		case added > 0:
			c.logger.WithContext(ctx).Info("trust-base entries appended from certification response", "added", added, "tip", c.utbTip())
		default:
			// every attached entry was already held (the catch-up worker, or an earlier response, got there first): the attachment was read and checked, and added nothing
			c.logger.WithContext(ctx).Debug("trust-base update already held", "attached", len(updates), "tip", c.utbTip())
		}
		if added > 0 {
			c.noteAdmitted(ctx, c.utbTip())
		}
	}
	return c.handleCertificationResponse(ctx, cr)
}

// handshakeAuthority is the committee a handshake is addressed to. With the signed history, a last certificate whose epoch is not held (a restart with a
// fresh store) greets the newest held committee instead of failing: a handshake is only routing and grants no authority.
func (c *BFTClientImpl) handshakeAuthority(ctx context.Context, rootEpoch uint64) (types.RootTrustBase, error) {
	tb, err := c.authn.trustBase(ctx, rootEpoch)
	if c.utb != nil && errors.Is(err, ErrEpochNotAdmitted) {
		tip := c.utbTip()
		c.logger.WithContext(ctx).Info("trust-base handshake to the newest held committee", "certificateEpoch", rootEpoch, "tip", tip)
		c.catchup.Signal()
		return c.authn.trustBase(ctx, tip)
	}
	return tb, err
}

// withNewestCommittee extends the selected root peers with the newest held committee's, when that epoch is newer than the certificate's: a held future
// entry does not mean that committee is already the one certifying, so it is added, never substituted.
func (c *BFTClientImpl) withNewestCommittee(ids peer.IDSlice, epoch uint64, pick func(types.RootTrustBase) (peer.IDSlice, error)) peer.IDSlice {
	if c.utb == nil {
		return ids
	}
	tip := c.utbTip()
	if tip <= epoch {
		return ids
	}
	e, err := c.utb.Committee(tip)
	if err != nil {
		return ids
	}
	more, err := pick(e)
	if err != nil {
		c.logger.Warn("selecting root nodes of the newest committee", "error", err.Error())
		return ids
	}
	return mergePeerIDs(ids, more)
}

// loggingFetcher records every GetTrustBase page: which root served what.
type loggingFetcher struct {
	f        gettrustbase.Fetcher
	c        *BFTClientImpl
	held     uint64
	id       [types.TrustBaseV2IDLen]byte
	current  bool
	offered  bool
	conflict error
}

func (l *loggingFetcher) Page(ctx context.Context, id peer.ID, req *gettrustbase.Request) (*types.TrustBaseResponse, [][]byte, error) {
	resp, entries, err := l.f.Page(ctx, id, req)
	if err != nil {
		if errors.Is(err, types.ErrTrustBaseResponse) || errors.Is(err, types.ErrTrustBaseResponseEncoding) {
			l.conflict = err
		}
		l.c.logger.WithContext(ctx).Debug("trust-base catch-up page failed", "peer", id.String(), "from", req.FromEpoch, "error", err.Error())
		return resp, entries, err
	}
	switch {
	case resp.Network != req.Network || resp.Status == types.TrustBaseStatusHistoryMismatch || resp.Status == types.TrustBaseStatusWrongNetwork:
		l.conflict = fmt.Errorf("root %s reported a different trust-base history", id)
	case resp.Status == types.TrustBaseStatusNotYetAvailable && resp.EffectiveEnd >= req.FromEpoch:
		l.conflict = fmt.Errorf("root %s reports a gap at epoch %d", id, req.FromEpoch)
	case resp.Status == types.TrustBaseStatusNotYetAvailable && resp.EffectiveEnd == l.held:
		if resp.FromEpoch != req.FromEpoch || !bytes.Equal(resp.EndEntryID, l.id[:]) {
			l.conflict = fmt.Errorf("root %s disagrees with the held trust-base tip at epoch %d", id, l.held)
		} else {
			l.current = true
		}
	case resp.Status == types.TrustBaseStatusOK:
		l.offered = true
	}
	next := uint64(0)
	if resp.NextEpoch != nil {
		next = *resp.NextEpoch
	}
	l.c.logger.WithContext(ctx).Info("trust-base catch-up page", "peer", id.String(), "from", req.FromEpoch, "status", resp.Status.String(),
		"entries", len(entries), "effectiveEnd", resp.EffectiveEnd, "nextEpoch", next)
	return resp, entries, err
}

func randomPicker(n int) func(types.RootTrustBase) (peer.IDSlice, error) {
	return func(tb types.RootTrustBase) (peer.IDSlice, error) { return randomNodeSelector(tb, n) }
}

func ucPicker(luc *types.UnicityCertificate, n int) func(types.RootTrustBase) (peer.IDSlice, error) {
	return func(tb types.RootTrustBase) (peer.IDSlice, error) { return rootNodesSelector(luc, tb, n) }
}

// Poll of the held tip: a quiet shard gets no attachments, so the worker is also woken on a timer. The poll only wakes the same coalesced catch-up
// worker (which probes from the held tip, newest committee first); it never fetches by itself.
const (
	DefaultUTBPollInterval = 30 * time.Second
	utbPollJitter          = 0.2 // +-20%
)

// pollDelay is the interval with its jitter applied; r is a uniform value in [0,1).
func pollDelay(interval time.Duration, r float64) time.Duration {
	return time.Duration(float64(interval) * (1 + utbPollJitter*(2*r-1)))
}

// runUTBPoll wakes the catch-up worker every interval (+-20%) until ctx ends.
func (c *BFTClientImpl) runUTBPoll(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = DefaultUTBPollInterval
	}
	for {
		t := time.NewTimer(pollDelay(interval, rand.Float64()))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
			c.catchup.Signal()
		}
	}
}

// noteSeen tells the history that a certificate claimed this epoch (readiness only; the certificate stays unverified).
func (c *BFTClientImpl) noteSeen(epoch uint64) {
	if c.utb != nil {
		c.utb.NoteSeen(epoch)
	}
}
