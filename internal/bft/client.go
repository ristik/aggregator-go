package bft

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/unicitynetwork/aggregator-go/internal/proofmaterial"
	"github.com/unicitynetwork/bft-core/core/trustbase/query"
	"math/big"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/network/protocol/handshake"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	cryptobft "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/aggregator-go/internal/bft/rest"
	"github.com/unicitynetwork/aggregator-go/internal/config"
	"github.com/unicitynetwork/aggregator-go/internal/events"
	"github.com/unicitynetwork/aggregator-go/internal/logger"
	"github.com/unicitynetwork/aggregator-go/internal/metrics"
	"github.com/unicitynetwork/aggregator-go/internal/models"
	"github.com/unicitynetwork/aggregator-go/pkg/api"
)

const (
	idle status = iota
	initializing
	normal
	stopping
)

var (
	ErrStaleCertificationRound = errors.New("stale certification round")
	ErrCertifiedRootMismatch   = errors.New("certified root does not match proposed block root")
	ErrInvalidUCSequence       = errors.New("invalid unicity certificate sequence")
	// ErrStaleUC marks an authentic certificate this client has already moved past (an older partition round, or the held one re-issued at an earlier root round): a
	// lagging root answers with it. The refusal is unchanged (it also satisfies ErrInvalidUCSequence), it is routine and not logged as a fault.
	ErrStaleUC                = errors.New("stale unicity certificate")
	ErrCertifiedStateMismatch = errors.New("local committed state does not match latest certified root")
	ErrBFTClientStopping      = errors.New("BFT client is stopping")
	ErrBFTFinalizationFailed  = errors.New("BFT processing stopped after fatal finalization failure")
)

// BFTClientImpl handles communication with the BFT root chain via P2P network
type (
	BFTClientImpl struct {
		conf        *config.BFTConfig
		status      atomic.Value
		partitionID types.PartitionID
		shardID     types.ShardID
		logger      *logger.Logger
		eventBus    *events.EventBus

		// Protects peer, network, and signer.
		mu      sync.Mutex
		peer    *network.Peer
		network *BftNetwork
		signer  cryptobft.Signer

		// Latest UC this node has seen. Can be ahead of the committed UC during recovery.
		luc                    atomic.Pointer[types.UnicityCertificate]
		roundManager           RoundManager
		proposedBlock          *models.Block
		resumedDurableProposal bool
		// Track the next round number expected by root chain
		nextExpectedRound atomic.Uint64
		// Track the next epoch expected by root chain technical record
		nextExpectedEpoch atomic.Uint64
		// Published only after authentication and sequence checks.
		proofConfig atomic.Pointer[types.PartitionDescriptionRecord]
		// Track the root round number to detect repeat UCs
		lastRootRound atomic.Uint64
		// Mutex to ensure sequential UC processing
		ucProcessingMutex sync.Mutex
		// Latched before reporting a fatal error to the asynchronous shutdown listener.
		finalizationFailed atomic.Bool

		msgLoopCancelFn context.CancelFunc
		msgLoopDone     chan struct{}
		stopDone        chan struct{}

		// timestamp when last UC was received
		lastCertResponseTime atomic.Int64
		// timestamp when last certification request was sent (unix nano)
		certRequestTime atomic.Int64
		// the signed request of the round in flight, kept to be re-submitted as it is (never re-signed or rebuilt); guarded by ucProcessingMutex
		pending *pendingRequest
		// deliver submits a signed request to the root nodes; nil means submitSigned (a seam for tests)
		deliver func(ctx context.Context, req *certification.BlockCertificationRequest, luc *types.UnicityCertificate) error
		// now is the clock of the re-submit pacing; nil means time.Now
		now func() time.Time

		trustBaseStore TrustBaseStore
		// utb is the signed trust-base history (record version 2); when set, certificates are authenticated from it and trustBaseStore is not used
		utb UTBHistory
		// trustBaseFetcher fetches GetTrustBase pages; nil means the libp2p client on this node's peer
		trustBaseFetcher gettrustbase.Fetcher

		// Trust base history for the certification intake (local reads only on the message path),
		// the admitted root peer set, and the single background catch-up worker.
		// last inactivity recovery attempt (unix milli), to pace handshakes while the root is stalled
		lastRecovery atomic.Int64
		intakeOnce   sync.Once
		history      IntakeTrustBases
		members      *Membership
		catchup      *catchUp
		// follow resolves and holds the shard's configurations across live changes (shardconf.go); reinject carries a certificate dropped while its
		// configuration was being resolved back to the message loop (each is registered with its lookup, shardconf.go)
		follow   *shardConfFollower
		reinject chan any
		// highest root round of an authenticated, sequence-checked UC; only an advance refreshes
		// lastCertResponseTime
		lastAuthRootRound atomic.Uint64
		// admitted trust base head as last seen, to decide whether an epoch is merely unknown
		admittedHead atomic.Uint64

		// Optional proof material (partition view sidecar) intake. Staged views are
		// keyed by complete UC digest and published only once that exact UC is accepted.
		proofStaging  *proofmaterial.Staging
		proofSink     atomic.Pointer[proofmaterial.Sink]
		proofTopology proofmaterial.TopologyProvider
		// lastResponseRound is the newest shard input record round seen in a certification response.
		lastResponseRound atomic.Uint64
		// authn is the boundary which authenticates received certificates
		authn         *ucAuthenticator
		publishedMu   sync.Mutex
		published     map[proofmaterial.Digest]bool // recent accepted UC digests -> partition view delivered to the sink
		publishedFIFO []proofmaterial.Digest
	}

	BFTClient interface {
		Start(ctx context.Context) error
		Stop()
		WaitForInitialized(ctx context.Context) error
		CertificationRequest(ctx context.Context, block *models.Block) error
	}

	RoundManager interface {
		FinalizeBlock(ctx context.Context, block *models.Block) error
		FinalizeBlockWithRetry(ctx context.Context, block *models.Block) error
		// StartNewRound and StartNextRoundFromPrecollector take the reference
		// time the new round must pin: the seal timestamp of the certificate
		// that ended the previous round. The round builds every leaf value from
		// it and reports it as the input record timestamp, so it cannot be
		// re-read later without risking disagreement with leaves already
		// inserted.
		StartNewRound(ctx context.Context, roundNumber *api.BigInt, referenceTime uint64) error
		StartNextRoundFromPrecollector(ctx context.Context, roundNumber *api.BigInt, referenceTime uint64) error
		CommittedRoot(ctx context.Context) ([]byte, *api.BigInt, error)
	}

	DurableProposalFinalizer interface {
		FinalizeCertifiedProposal(ctx context.Context, blockNumber *api.BigInt, rootHash api.HexBytes, unicityCertificate, partitionView api.HexBytes) (bool, error)
	}

	DurableProposalLoader interface {
		LoadDurableProposal(ctx context.Context, blockNumber *api.BigInt, includeFinalized bool) (*models.Block, bool, error)
	}

	DurableProposalValidator interface {
		ValidateDurableProposal(ctx context.Context, block *models.Block, baseRoot []byte, mode ProofMode) (bool, ConsistencyProof, error)
	}

	DurableProposalAbandoner interface {
		AbandonDurableProposal(ctx context.Context, block *models.Block) error
	}

	TrustBaseStore interface {
		GetByEpoch(ctx context.Context, epoch uint64) (*types.RootTrustBaseV1, error)
	}

	status int
)

func NewBFTClient(
	ctx context.Context,
	conf *config.BFTConfig,
	roundManager RoundManager,
	trustBaseStore TrustBaseStore,
	luc *types.UnicityCertificate,
	logger *logger.Logger,
	eventBus *events.EventBus,
) (*BFTClientImpl, error) {
	logger.Info("Creating BFT Client")
	bftClient := &BFTClientImpl{
		logger:         logger,
		partitionID:    conf.ShardConf.PartitionID,
		shardID:        conf.ShardConf.ShardID,
		roundManager:   roundManager,
		trustBaseStore: trustBaseStore,
		conf:           conf,
		eventBus:       eventBus,
		authn:          newUCAuthenticator(conf.ShardConf.NetworkID, trustBaseStore),
		proofStaging:   proofmaterial.NewStaging(proofmaterial.DefaultStagingEntries),
		published:      map[proofmaterial.Digest]bool{},
	}
	if p, ok := trustBaseStore.(utbHistoryProvider); ok && p.UTBHistory() != nil {
		bftClient.utb = p.UTBHistory()
		bftClient.authn = newHistoryAuthenticator(conf.ShardConf.NetworkID, utbAuthority{bftClient.utb})
		bftClient.admittedHead.Store(bftClient.utbTip())
	}
	confHash, err := conf.ShardConf.Hash(crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("hashing the shard configuration: %w", err)
	}
	bftClient.authn.withShardConfHash(confHash)
	topo, err := proofTopologyFromConfig(conf)
	if err != nil {
		return nil, fmt.Errorf("invalid consolidation topology: %w", err)
	}
	bftClient.proofTopology = topo
	if conf.RPCAddress != "" {
		// the shard's configuration changes live (validator-registry kinds 6 and 8): successors are fetched from the root and checked against
		// the hash its seal committed to
		bftClient.SetShardConfSource(rest.NewBFTRestClient(conf.RPCAddress))
	}
	pdr := conf.ShardConf
	source := "configuration"
	if bftClient.follow != nil && bftClient.follow.latest != pdr {
		pdr = bftClient.follow.latest
		source = "checkpoint"
	}
	if err := bftClient.setProofConfig(pdr, source); err != nil {
		return nil, err
	}
	bftClient.status.Store(idle)
	bftClient.luc.Store(luc)
	bftClient.lastCertResponseTime.Store(time.Now().UnixMilli())
	bftClient.lastAuthRootRound.Store(luc.GetRootRoundNumber())
	bftClient.ensureIntake()
	return bftClient, nil
}

func (c *BFTClientImpl) PartitionID() types.PartitionID {
	return c.partitionID
}

func (c *BFTClientImpl) ShardID() types.ShardID {
	return c.shardID
}

func (c *BFTClientImpl) Peer() *network.Peer {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.peer
}

// ensureIntake wires (once) the trust base history, the peer membership and the catch-up worker.
func (c *BFTClientImpl) ensureIntake() {
	c.intakeOnce.Do(c.initIntake)
}

func (c *BFTClientImpl) initIntake() {
	liveEpoch := c.luc.Load().GetRootEpoch()
	switch h := c.trustBaseStore.(type) {
	case nil:
		c.history = localHistory{c.trustBaseStore}
	default:
		if c.utb != nil {
			c.history = utbIntake{c}
		} else if i, ok := h.(IntakeTrustBases); ok {
			c.history = i
		} else {
			c.history = localHistory{c.trustBaseStore}
		}
	}
	c.members = newMembership(c.history, liveEpoch)
	c.members.headFallback = c.utb != nil
	c.catchup = newCatchUp(c.history, c.logger)
	c.catchup.onRun = func(ctx context.Context) {
		// retry a failed publication whatever the head and the live epoch are
		if c.members.Dirty() {
			c.refreshMembership(ctx)
		}
	}
	c.catchup.onAdmitted = func(ctx context.Context, epoch uint64) { c.noteAdmitted(ctx, epoch) }
	c.catchup.onHead = func(ctx context.Context, head uint64) bool {
		// the head moved without this worker (for example another HA node admitted an epoch)
		for {
			cur := c.admittedHead.Load()
			if head <= cur {
				return false
			}
			if c.admittedHead.CompareAndSwap(cur, head) {
				break
			}
		}
		c.refreshMembership(ctx)
		return true
	}
	c.catchup.onCaughtUp = func(ctx context.Context) {
		// the responses that triggered the catch-up were dropped; ask the root again through the
		// existing handshake path
		c.mu.Lock()
		n, id := c.network, ""
		if c.peer != nil {
			id = c.peer.ID().String()
		}
		c.mu.Unlock()
		if n == nil {
			return
		}
		if err := c.sendHandshake(ctx, n, id); err != nil {
			c.logger.WithContext(ctx).Warn("handshake after catch-up failed", "error", err.Error())
		}
	}
}

// refreshMembership republishes the admitted root peers. A failure keeps the previous set, leaves
// the membership dirty and schedules a retry by the catch-up worker, so a transient local error can
// not strand newly admitted roots.
func (c *BFTClientImpl) refreshMembership(ctx context.Context) {
	if err := c.members.Refresh(ctx); err != nil {
		c.logger.WithContext(ctx).Warn("failed to refresh the admitted root peers, will retry", "error", err.Error())
		c.catchup.RetryLater(time.Second)
	}
}

func (c *BFTClientImpl) IsValidator() bool {
	return true
}

func (c *BFTClientImpl) Start(ctx context.Context) error {
	c.logger.WithContext(ctx).Info("Starting BFT Client")
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.finalizationFailed.Load() {
		return ErrBFTFinalizationFailed
	}
	clientStatus := c.status.Load().(status)
	if clientStatus == stopping {
		return ErrBFTClientStopping
	}
	if clientStatus != idle {
		c.logger.WithContext(ctx).Warn("BFT Client is not idle, skipping start")
		return nil
	}
	c.ensureIntake()
	c.status.Store(initializing)
	started := false
	var self *network.Peer
	defer func() {
		if started {
			return
		}
		if self != nil {
			if err := self.Close(); err != nil {
				c.logger.WithContext(ctx).Error("Failed to close partially initialized peer", "error", err)
			}
		}
		c.peer = nil
		c.network = nil
		c.signer = nil
		c.status.Store(idle)
	}()

	peerConf, err := c.conf.PeerConf()
	if err != nil {
		return fmt.Errorf("failed to create peer configuration: %w", err)
	}
	self, err = network.NewPeer(ctx, peerConf, c.logger.Logger, nil)
	if err != nil {
		return err
	}
	signer, err := c.conf.KeyConf.Signer()
	if err != nil {
		return fmt.Errorf("failed to create signer: %w", err)
	}

	// Only admitted root peers may send certification responses. Fail closed: without a membership
	// the network is not started.
	if err := c.members.Refresh(ctx); err != nil {
		return fmt.Errorf("failed to determine the admitted root peers: %w", err)
	}
	if head, err := c.history.Head(ctx); err == nil {
		c.admittedHead.Store(head)
	}
	opts := DefaultNetworkOptions
	opts.AdmitPeer = c.members.Admit
	opts.RevalidatePeer = c.members.Contains
	networkP2P, err := NewLibP2PNetwork(ctx, self, c.logger, opts)
	if err != nil {
		return fmt.Errorf("failed to create libp2p network: %w", err)
	}

	if err := self.BootstrapConnect(ctx, c.logger.Logger); err != nil {
		return fmt.Errorf("failed to bootstrap peer: %w", err)
	}

	c.peer = self
	c.network = networkP2P
	c.signer = signer

	msgLoopCtx, cancelFn := context.WithCancel(ctx)
	c.msgLoopCancelFn = cancelFn
	msgLoopDone := make(chan struct{})
	c.msgLoopDone = msgLoopDone
	nodeID := self.ID().String()
	// startup recovery: extend the admitted history even if no traffic is admitted (a complete
	// root key replacement while this node was down must not deadlock behind the peer filter)
	c.catchup.Signal()
	go c.catchup.Run(msgLoopCtx)
	if c.utb != nil {
		go c.runUTBPoll(msgLoopCtx, c.conf.UTBPollInterval)
	}
	go func() {
		defer close(msgLoopDone)
		c.logger.WithContext(ctx).Info("BFT client event loop started")
		if err := c.loop(msgLoopCtx, networkP2P, nodeID); err != nil {
			c.logger.Error("BFT event loop thread exited with error", "error", err.Error())
		} else {
			c.logger.Info("BFT event loop thread finished")
		}
	}()
	started = true

	return nil
}

func (c *BFTClientImpl) Stop() {
	c.logger.Info("Stopping BFT Client")
	c.mu.Lock()

	clientStatus := c.status.Load().(status)
	if clientStatus == idle {
		c.mu.Unlock()
		c.logger.Warn("BFT Client is already idle, skipping stop")
		return
	}
	if clientStatus == stopping {
		stopDone := c.stopDone
		c.mu.Unlock()
		if stopDone != nil {
			<-stopDone
		}
		return
	}

	c.status.Store(stopping)
	stopDone := make(chan struct{})
	c.stopDone = stopDone
	if c.msgLoopCancelFn != nil {
		c.msgLoopCancelFn()
		c.msgLoopCancelFn = nil
	}
	c.mu.Unlock()

	// Cancel first so in-flight UC processing can unblock before Stop waits for it.
	c.ucProcessingMutex.Lock()
	c.mu.Lock()
	if c.peer != nil {
		if err := c.peer.Close(); err != nil {
			c.logger.Error("Failed to close peer host", "error", err)
		}
		c.peer = nil
		c.network = nil
		c.signer = nil
	}

	// Proposal state belongs to this BFT session. The durable proposal in
	// storage is the recovery source after a restart or HA reactivation.
	c.proposedBlock = nil
	c.resumedDurableProposal = false
	c.certRequestTime.Store(0)

	msgLoopDone := c.msgLoopDone
	c.msgLoopDone = nil
	c.mu.Unlock()
	c.ucProcessingMutex.Unlock()

	if msgLoopDone != nil {
		<-msgLoopDone
	}

	c.mu.Lock()
	c.status.Store(idle)
	c.stopDone = nil
	close(stopDone)
	c.mu.Unlock()
}

func (c *BFTClientImpl) sendHandshake(ctx context.Context, bftNetwork *BftNetwork, nodeID string) error {
	metrics.BFTHandshakesTotal.WithLabelValues(c.shardID.String()).Inc()
	c.logger.WithContext(ctx).Debug("sending handshake to root chain")
	if bftNetwork == nil {
		return errors.New("BFT network is not initialized")
	}

	// load trust base: the newest admitted epoch, so that after a catch-up the new roots are asked
	c.ensureIntake()
	rootEpoch := c.luc.Load().GetRootEpoch()
	if head := c.admittedHead.Load(); head > rootEpoch {
		rootEpoch = head
	}
	tb, err := c.handshakeAuthority(ctx, rootEpoch)
	if err != nil {
		return err
	}
	// select some random root nodes
	rootIDs, err := randomNodeSelector(tb, defaultHandshakeNodes)
	if err != nil {
		return fmt.Errorf("failed to select root nodes for handshake: %w", err)
	}
	rootIDs = c.withNewestCommittee(rootIDs, rootEpoch, randomPicker(defaultHandshakeNodes))
	// A newly admitted epoch may not be active yet: also ask some roots of the live epoch.
	if liveEpoch := c.luc.Load().GetRootEpoch(); liveEpoch != rootEpoch {
		if liveTB, lerr := c.authn.trustBase(ctx, liveEpoch); lerr == nil {
			if liveIDs, serr := randomNodeSelector(liveTB, defaultHandshakeNodes); serr == nil {
				rootIDs = mergePeerIDs(rootIDs, liveIDs)
			}
		}
	}
	if err = bftNetwork.Send(ctx,
		handshake.Handshake{
			PartitionID: c.PartitionID(),
			ShardID:     c.ShardID(),
			NodeID:      nodeID,
		},
		rootIDs...); err != nil {
		return fmt.Errorf("failed to send handshake: %w", err)
	}
	return nil
}

func (c *BFTClientImpl) loop(ctx context.Context, bftNetwork *BftNetwork, nodeID string) error {
	if bftNetwork == nil {
		return errors.New("BFT network is not initialized")
	}
	received := bftNetwork.ReceivedChannel()

	if err := c.sendHandshake(ctx, bftNetwork, nodeID); err != nil {
		return fmt.Errorf("failed to send initial handshake: %w", err)
	}

	heartbeat := time.NewTicker(c.conf.HeartbeatInterval)
	defer heartbeat.Stop()

	for !c.finalizationFailed.Load() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case m := <-c.reinject: // a nil channel (no shard configuration source) never selects
			c.handleMessage(ctx, m)
		case m, ok := <-received:
			if !ok {
				return errors.New("network received channel is closed")
			}
			c.logger.WithContext(ctx).Debug("received message", "type", fmt.Sprintf("%T", m))
			c.handleMessage(ctx, m)
		case <-heartbeat.C:
			if c.recoveryDue(time.Now()) {
				c.logger.Warn("BFT client inactivity timeout exceeded, sending new handshake")
				c.catchup.Signal()
				if err := c.sendHandshake(ctx, bftNetwork, nodeID); err != nil {
					c.logger.Error("failed to send handshake on inactivity timeout", "error", err.Error())
				}
			}
		}
	}
	return ErrBFTFinalizationFailed
}

// recoveryDue reports whether an inactivity recovery (handshake and catch-up wake) should run now:
// no authenticated advancing UC for InactivityTimeout, and the previous recovery attempt at least
// InactivityTimeout ago. A handshake reply that does not advance the root round does not refresh the
// timer, so without pacing a stalled root chain would see a handshake and a REST probe every
// heartbeat instead of one per InactivityTimeout.
func (c *BFTClientImpl) recoveryDue(now time.Time) bool {
	timeout := c.conf.InactivityTimeout
	if now.Sub(time.UnixMilli(c.lastCertResponseTime.Load())) <= timeout {
		return false
	}
	if last := c.lastRecovery.Load(); last != 0 && now.Sub(time.UnixMilli(last)) < timeout {
		return false
	}
	c.lastRecovery.Store(now.UnixMilli())
	return true
}

func (c *BFTClientImpl) handleMessage(ctx context.Context, msg any) {
	switch mt := msg.(type) {
	case *certification.CertificationResponse:
		c.logger.WithContext(ctx).Info("received CertificationResponse")
		if err := c.handleCertificationResponse(ctx, mt); err != nil {
			c.logResponseError(ctx, "CertificationResponse", err)
		}
	case *certification.CertificationResponseV2:
		c.logger.WithContext(ctx).Info("received CertificationResponseV2")
		// The envelope is already structurally valid (version, framing). The ordinary
		// response goes through the unchanged handler; the opaque view is optional.
		if err := c.handleCertificationResponse(ctx, mt.Legacy()); err != nil {
			c.logResponseError(ctx, "CertificationResponseV2", err)
		}
	default:
		if cr, updates, ok := combinedFrom(msg); ok {
			c.logger.WithContext(ctx).Info("received CertificationResponseV3", "trustBaseUpdates", len(updates))
			if err := c.handleCombinedResponse(ctx, cr, updates); err != nil {
				c.logResponseError(ctx, "CertificationResponseV3", err)
			}
			return
		}
		c.logger.WithContext(ctx).Info("received unknown message")
	}
}

// logResponseError reports a response that could not be processed. A stale certificate is routine:
// it is counted and logged at DEBUG. Anything else is logged as an error.
func (c *BFTClientImpl) logResponseError(ctx context.Context, kind string, err error) {
	if errors.Is(err, ErrStaleUC) {
		metrics.BFTStaleUCTotal.WithLabelValues(c.shardID.String()).Inc()
		c.logger.WithContext(ctx).Debug("ignoring a stale unicity certificate (a root that lags)", "message", kind, "reason", err.Error())
		return
	}
	if errors.Is(err, ErrShardConfBusy) {
		c.logger.WithContext(ctx).Warn("certificate refused: shard configuration lookups are at capacity; the root sends it again", "message", kind, "reason", err.Error())
		return
	}
	if errors.Is(err, ErrShardConfPending) {
		c.logger.WithContext(ctx).Info("certificate deferred until its shard configuration is resolved", "message", kind, "reason", err.Error())
		return
	}
	c.logger.WithContext(ctx).Error("error processing "+kind+" message", "error", err.Error())
}

func (c *BFTClientImpl) handleCertificationResponse(ctx context.Context, cr *certification.CertificationResponse) error {
	c.ensureIntake()
	// raw reception is counted, but it is not liveness and not progress: only an authenticated,
	// sequence-checked UC with an advancing root round refreshes the recovery timer (noteAuthenticated)
	metrics.BFTCertificationResponsesTotal.WithLabelValues(c.shardID.String()).Inc()

	// malformed nested shapes (null path elements) are rejected before anything evaluates them
	if err := validateUCShape(&cr.UC); err != nil {
		return fmt.Errorf("invalid CertificationResponse: malformed unicity certificate: %w", err)
	}
	if err := cr.IsValid(); err != nil {
		return fmt.Errorf("invalid CertificationResponse: %w", err)
	}
	if cr.Partition != c.PartitionID() || !cr.Shard.Equal(c.ShardID()) {
		return fmt.Errorf("got CertificationResponse for a wrong shard %s - %s", cr.Partition, cr.Shard)
	}
	if epoch, head := cr.UC.GetRootEpoch(), c.admittedHead.Load(); head > 0 && epoch > head {
		// beyond the admitted history: no store read, no REST; only wake the worker (coalesced).
		// "Not admitted yet" is not "invalid": nothing is accepted, nothing is cached as invalid.
		c.catchup.Signal()
		c.noteSeen(epoch)
		return fmt.Errorf("%w: epoch %d", ErrEpochNotAdmitted, epoch)
	}

	// verify UC: configured network, exact root epoch, epoch start and quorum; the partition
	// view of the same response is authenticated within the same operation (one resolution of
	// the authority and history, one judgment of the shared seal)
	op := c.authn.beginIntake(ctx)
	op.deferred = cr
	if cr.Technical.HashMatches(cr.UC.TRHash) == nil {
		op.confHints = []uint64{cr.Technical.Epoch} // the authenticated technical record names the shard epoch: resolve a new configuration there
	}
	if err := op.verifyUC(&cr.UC, c.partitionID, c.shardID); err != nil {
		if errors.Is(err, ErrEpochNotAdmitted) {
			c.catchup.Signal()
			c.noteSeen(cr.UC.GetRootEpoch())
		}
		return fmt.Errorf("failed to verify UC: %w", err)
	}

	if !cr.IsAccepted() {
		// the wrapped UC is the last-good certificate: it is handled as such below and never as the certification of the rejected request
		c.logger.WithContext(ctx).Warn("certification request rejected", "status", cr.Status, "message", cr.Message, "ucRound", cr.UC.GetRoundNumber())
	}
	c.logger.WithContext(ctx).Info(fmt.Sprintf("handleCertificationResponse: UC round %d, next round %d, next leader %s",
		cr.UC.GetRoundNumber(), cr.Technical.Round, cr.Technical.Leader))

	// Only the response's own UC is processed; the view's other leaves are never dispatched.
	staged := c.stagePartitionViewOp(ctx, op, cr)

	if err := c.handleUnicityCertificate(ctx, &cr.UC, &cr.Technical); err != nil {
		return err
	}
	if staged {
		// the sequence check accepted the certificate: only now does its view's configuration need become what a restart resumes with, and only
		// if the view is newer than the one persisted (a delayed replay of an older response never replaces it)
		c.noteViewConfigs(cr)
	}
	c.publishSidecarFill(ctx, &cr.UC)
	return nil
}

func (c *BFTClientImpl) handleUnicityCertificate(ctx context.Context, uc *types.UnicityCertificate, tr *certification.TechnicalRecord) error {
	// Ensure sequential processing of UCs to prevent race conditions
	c.ucProcessingMutex.Lock()
	defer c.ucProcessingMutex.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}

	if c.finalizationFailed.Load() {
		return ErrBFTFinalizationFailed
	}

	c.logger.WithContext(ctx).Debug("Acquired UC processing lock",
		"ucRound", uc.GetRoundNumber(),
		"rootRound", uc.GetRootRoundNumber())

	prevLUC := c.luc.Load()
	wasInitializing := c.status.Load() == initializing
	previousRootRound := c.lastRootRound.Load()
	previousExpectedRound := c.nextExpectedRound.Load()
	previousExpectedEpoch := c.nextExpectedEpoch.Load()
	restoreUCState := func() {
		c.luc.Store(prevLUC)
		c.lastRootRound.Store(previousRootRound)
		c.nextExpectedRound.Store(previousExpectedRound)
		c.nextExpectedEpoch.Store(previousExpectedEpoch)
	}
	rollbackInitialization := func() {
		if wasInitializing {
			restoreUCState()
		}
	}
	completeInitialization := func() {
		if wasInitializing {
			c.status.CompareAndSwap(initializing, normal)
		}
	}
	// A repeat can be the first certificate after restart. Its successor may
	// already be stored under this seal, just as for an ordinary first UC.
	startInitialRound := func() error {
		next := api.NewBigIntFromUint64(tr.Round)
		resumed, err := c.resumeDurableProposalLocked(ctx, next)
		if err != nil {
			c.proposedBlock = nil
			c.resumedDurableProposal = false
			c.certRequestTime.Store(0)
			rollbackInitialization()
			return err
		}
		if !resumed {
			if err := c.roundManager.StartNewRound(ctx, next, referenceTimeFromUC(uc)); err != nil {
				c.logger.WithContext(ctx).Error("Failed to start first round after initialization",
					"nextRoundNumber", next.String(), "error", err.Error())
				rollbackInitialization()
				return err
			}
		}
		completeInitialization()
		return nil
	}

	if prevLUC != nil {
		// as bft-core classifies it: an authentic certificate already moved past is ignored (nothing below runs, no state or liveness changes); faults stay faults
		if class, cerr := shardnode.ClassifyUC(prevLUC, uc); cerr == nil && class == shardnode.UCStale {
			return fmt.Errorf("%w: %w: partition round %d at root round %d, held partition round %d at root round %d", ErrStaleUC, ErrInvalidUCSequence,
				uc.GetRoundNumber(), uc.GetRootRoundNumber(), prevLUC.GetRoundNumber(), prevLUC.GetRootRoundNumber())
		}
		if err := types.CheckNonEquivocatingCertificates(prevLUC, uc); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidUCSequence, err)
		}
	}
	// as we can be connected to several root nodes, we can receive the same UC multiple times
	if uc.IsDuplicate(prevLUC) {
		if !wasInitializing {
			c.logger.WithContext(ctx).Debug(fmt.Sprintf("duplicate UC (same root round %d)", uc.GetRootRoundNumber()))
			c.resubmitPendingLocked(ctx, uc, prevLUC, tr)
			return nil
		}
		c.logger.WithContext(ctx).Info("Using retained UC to complete BFT client initialization",
			"partitionRound", uc.GetRoundNumber(),
			"rootRound", uc.GetRootRoundNumber())
	}

	isRepeat, err := uc.IsRepeat(prevLUC)
	if err != nil {
		return fmt.Errorf("failed to check repeat UC: %w", err)
	}
	c.noteAuthenticated(ctx, uc)
	if err := c.activateProofConfig(ctx, uc, tr); err != nil {
		return err
	}
	c.publishConf(uc)
	if isRepeat {
		c.logger.WithContext(ctx).Warn("Received repeat UC - root chain timed out waiting for certification",
			"partitionRound", uc.GetRoundNumber(),
			"prevRootRound", prevLUC.GetRootRoundNumber(),
			"newRootRound", uc.GetRootRoundNumber())

		recovered, err := c.reconcileRepeatedUC(ctx, uc)
		if err != nil {
			return err
		}

		if err := c.abandonProposedBlockLocked(ctx, "repeat UC"); err != nil {
			return err
		}

		// Store the repeat UC and update root round tracking after durable
		// cleanup succeeds, so a failed cleanup can be retried by the next UC.
		c.luc.Store(uc)
		c.lastRootRound.Store(uc.GetRootRoundNumber())
		if recovered {
			c.publishProofMaterial(ctx, uc, proofmaterial.KindFinalized, uc.GetRoundNumber(), true)
		} else {
			c.publishProofMaterial(ctx, uc, proofmaterial.KindRepeat, 0, false)
		}

		c.nextExpectedRound.Store(tr.Round)
		c.nextExpectedEpoch.Store(tr.Epoch)
		if wasInitializing {
			return startInitialRound()
		}

		nextRoundNumber := api.NewBigIntFromUint64(tr.Round)
		c.logger.WithContext(ctx).Info("Starting new round after repeat UC",
			"nextRoundNumber", nextRoundNumber.String())
		if err := c.roundManager.StartNewRound(ctx, nextRoundNumber, referenceTimeFromUC(uc)); err != nil {
			restoreUCState()
			return err
		}
		return nil
	}

	// Log both partition and root rounds for better tracking
	c.logger.WithContext(ctx).Info("Handling new unicity certificate",
		"partitionRound", uc.GetRoundNumber(),
		"rootRound", uc.GetRootRoundNumber(),
		"prevPartitionRound", func() uint64 {
			if prevLUC != nil {
				return prevLUC.GetRoundNumber()
			}
			return 0
		}(),
		"prevRootRound", c.lastRootRound.Load())

	c.luc.Store(uc)
	c.lastRootRound.Store(uc.GetRootRoundNumber())

	nextRoundNumber := big.NewInt(0)
	nextRoundNumber.SetUint64(tr.Round)

	// Store the next expected round number
	c.nextExpectedRound.Store(tr.Round)
	c.nextExpectedEpoch.Store(tr.Epoch)

	if wasInitializing {
		c.logger.WithContext(ctx).Info("BFT client initialization finished",
			"nextRoundNumber", nextRoundNumber.String())
		if len(uc.InputRecord.Hash) == 0 {
			// the genesis/empty certified state: a node without committed blocks serves
			// non-inclusion at it (the sink refuses it for any node with history)
			c.publishProofMaterial(ctx, uc, proofmaterial.KindInitial, 0, false)
		}

		recovered, err := c.finalizeCertifiedDurableProposalLocked(ctx, uc)
		if err != nil {
			rollbackInitialization()
			return err
		}
		if recovered {
			c.publishProofMaterial(ctx, uc, proofmaterial.KindFinalized, uc.GetRoundNumber(), true)
			c.logger.WithContext(ctx).Info("Durable proposal finalized from initialization UC",
				"ucRound", uc.GetRoundNumber(),
				"nextRoundNumber", nextRoundNumber.String())
		}
		return startInitialRound()
	}

	// Check if we have a proposed block that matches the UC round
	blockNum := "nil"
	expectedRound := uc.GetRoundNumber()
	if c.proposedBlock != nil {
		blockNum = c.proposedBlock.Index.String()
		proposedRound := c.proposedBlock.Index.Uint64()

		// If the UC is for a different round than our proposed block, we need to handle it
		if proposedRound != expectedRound {
			c.logger.WithContext(ctx).Warn("UC round does not match proposed block round",
				"ucRound", expectedRound,
				"proposedBlockRound", proposedRound,
				"nextRound", tr.Round)

			// If root chain has moved ahead, we need to skip to catch up
			if expectedRound < proposedRound {
				c.logger.WithContext(ctx).Warn("Root chain is behind our proposed round - likely timing issue",
					"ucRound", expectedRound,
					"ourProposedRound", proposedRound,
					"nextRoundRequired", tr.Round)
				if err := c.abandonProposedBlockLocked(ctx, "round mismatch"); err != nil {
					return err
				}

				// Start new round immediately with root chain's next round
				c.logger.WithContext(ctx).Info("Starting new round to sync with root chain",
					"nextRoundNumber", nextRoundNumber.String())
				err := c.roundManager.StartNewRound(ctx, api.NewBigInt(nextRoundNumber), referenceTimeFromUC(uc))
				if err != nil {
					c.logger.WithContext(ctx).Error("Failed to start new round for sync",
						"nextRoundNumber", nextRoundNumber.String(),
						"error", err.Error())
				}
				return err
			}

			c.logger.WithContext(ctx).Warn("UC is newer than proposed block, abandoning stale proposal",
				"ucRound", expectedRound,
				"proposedBlockRound", proposedRound,
				"nextRound", tr.Round)
			if err := c.abandonProposedBlockLocked(ctx, "newer UC"); err != nil {
				return err
			}
			blockNum = "nil"
		}
	}

	// Check if we have a proposed block to finalize
	if c.proposedBlock == nil {
		if uc != nil && uc.InputRecord != nil {
			ucCbor, err := types.Cbor.Marshal(uc)
			if err != nil {
				c.logger.WithContext(ctx).Error("Failed to encode unicity certificate",
					"error", err.Error())
				return fmt.Errorf("failed to encode unicity certificate: %w", err)
			}
			if finalizer, ok := c.roundManager.(DurableProposalFinalizer); ok {
				recovered, err := finalizer.FinalizeCertifiedProposal(ctx,
					api.NewBigInt(new(big.Int).SetUint64(expectedRound)),
					api.HexBytes(append([]byte(nil), uc.InputRecord.Hash...)),
					api.NewHexBytes(ucCbor), c.stagedPartitionView(ucCbor),
				)
				if err != nil {
					c.logger.WithContext(ctx).Error("Failed to finalize durable proposal",
						"ucRound", expectedRound,
						"error", err.Error())
					metrics.BFTErrorsTotal.Inc()
					c.publishFatalError(ctx, err)
					return fmt.Errorf("failed to finalize durable proposal: %w", err)
				}
				if recovered {
					c.publishProofMaterial(ctx, uc, proofmaterial.KindFinalized, expectedRound, true)
					c.logger.WithContext(ctx).Info("Durable proposal finalized from UC",
						"ucRound", expectedRound,
						"nextRoundNumber", nextRoundNumber.String())
					err := c.roundManager.StartNewRound(ctx, api.NewBigInt(nextRoundNumber), referenceTimeFromUC(uc))
					if err != nil {
						c.logger.WithContext(ctx).Error("Failed to start next round after durable proposal recovery",
							"nextRoundNumber", nextRoundNumber.String(),
							"error", err.Error())
					}
					return err
				}
			}
		}
		c.logger.WithContext(ctx).Warn("No proposed block to finalize, starting next round",
			"ucRound", expectedRound,
			"nextRoundNumber", nextRoundNumber.String())
		// This can happen if:
		// 1. We just started and haven't proposed a block yet
		// 2. We cleared the proposed block due to sync issues
		// 3. The root chain advanced without us sending a certification request

		// Start the next round directly
		err := c.roundManager.StartNewRound(ctx, api.NewBigInt(nextRoundNumber), referenceTimeFromUC(uc))
		if err != nil {
			c.logger.WithContext(ctx).Error("Failed to start next round",
				"nextRoundNumber", nextRoundNumber.String(),
				"error", err.Error())
		}
		return err
	}

	if uc == nil || uc.InputRecord == nil {
		return fmt.Errorf("cannot finalize block %s: UC input record is missing", c.proposedBlock.Index.String())
	}
	if !bytes.Equal(uc.InputRecord.Hash, c.proposedBlock.RootHash) {
		err := fmt.Errorf("%w: block %s root %s, UC root %s",
			ErrCertifiedRootMismatch,
			c.proposedBlock.Index.String(),
			c.proposedBlock.RootHash.String(),
			api.HexBytes(uc.InputRecord.Hash).String())
		c.logger.WithContext(ctx).Error("UC root does not match proposed block root",
			"blockNumber", c.proposedBlock.Index.String(),
			"blockRoot", c.proposedBlock.RootHash.String(),
			"ucRoot", api.HexBytes(uc.InputRecord.Hash).String())
		if abandonErr := c.abandonProposedBlockLocked(ctx, "certified root mismatch"); abandonErr != nil {
			c.logger.WithContext(ctx).Error("Failed to abandon proposed block after certified root mismatch",
				"error", abandonErr.Error())
		}
		metrics.BFTErrorsTotal.Inc()
		c.publishFatalError(ctx, err)
		return err
	}

	c.logger.WithContext(ctx).Info("Finalizing block with unicity certificate",
		"blockNumber", blockNum,
		"ucRound", expectedRound)

	if certStart := c.certRequestTime.Swap(0); certStart > 0 {
		metrics.BFTCertificationDuration.Observe(float64(time.Now().UnixNano()-certStart) / 1e9)
	}

	ucCbor, err := types.Cbor.Marshal(uc)
	if err != nil {
		c.logger.WithContext(ctx).Error("Failed to encode unicity certificate",
			"error", err.Error())
		rollbackInitialization()
		return fmt.Errorf("failed to encode unicity certificate: %w", err)
	}
	c.proposedBlock.UnicityCertificate = api.NewHexBytes(ucCbor)
	c.proposedBlock.PartitionView = c.stagedPartitionView(ucCbor)

	if c.resumedDurableProposal {
		finalizer, ok := c.roundManager.(DurableProposalFinalizer)
		if !ok {
			rollbackInitialization()
			return errors.New("round manager does not support durable proposal finalization")
		}
		recovered, err := finalizer.FinalizeCertifiedProposal(ctx,
			api.NewBigInt(new(big.Int).Set(c.proposedBlock.Index.Int)),
			api.HexBytes(append([]byte(nil), uc.InputRecord.Hash...)),
			api.NewHexBytes(ucCbor), c.proposedBlock.PartitionView,
		)
		if err != nil {
			c.logger.WithContext(ctx).Error("Failed to finalize resumed durable proposal",
				"blockNumber", c.proposedBlock.Index.String(),
				"error", err.Error())
			metrics.BFTErrorsTotal.Inc()
			c.publishFatalError(ctx, err)
			rollbackInitialization()
			return fmt.Errorf("failed to finalize resumed durable proposal: %w", err)
		}
		if !recovered {
			rollbackInitialization()
			return fmt.Errorf("resumed durable proposal %s was not finalized", c.proposedBlock.Index.String())
		}
		c.publishProofMaterial(ctx, uc, proofmaterial.KindFinalized, c.proposedBlock.Index.Uint64(), true)
		c.proposedBlock = nil
		c.resumedDurableProposal = false

		c.logger.WithContext(ctx).Info("Resumed durable proposal finalized, starting new round",
			"nextRoundNumber", nextRoundNumber.String())
		err = c.roundManager.StartNewRound(ctx, api.NewBigInt(nextRoundNumber), referenceTimeFromUC(uc))
		if err != nil {
			c.logger.WithContext(ctx).Error("Failed to start new round",
				"nextRoundNumber", nextRoundNumber.String(),
				"error", err.Error())
			rollbackInitialization()
			return err
		}
		completeInitialization()
		return nil
	}

	if err := c.roundManager.FinalizeBlockWithRetry(ctx, c.proposedBlock); err != nil {
		c.logger.WithContext(ctx).Error("Failed to finalize block after retries",
			"blockNumber", c.proposedBlock.Index.String(),
			"error", err.Error())
		metrics.BFTErrorsTotal.Inc()
		c.publishFatalError(ctx, err)
		return fmt.Errorf("failed to finalize block after retries: %w", err)
	}

	c.publishProofMaterial(ctx, uc, proofmaterial.KindFinalized, c.proposedBlock.Index.Uint64(), true)

	// Clear the proposed block after finalization
	c.proposedBlock = nil
	c.resumedDurableProposal = false

	c.logger.WithContext(ctx).Info("Block finalized, starting new round",
		"nextRoundNumber", nextRoundNumber.String())

	err = c.roundManager.StartNextRoundFromPrecollector(ctx, api.NewBigInt(nextRoundNumber), referenceTimeFromUC(uc))
	if err != nil {
		c.logger.WithContext(ctx).Error("Failed to start new round",
			"nextRoundNumber", nextRoundNumber.String(),
			"error", err.Error())
	}
	return err
}

// proofTopologyFromConfig derives the OPTIONAL independently pinned topology used to
// validate partition views more strictly (BFT_CONSOLIDATION_TOPOLOGY_FILE). Without it
// views are authenticated by the seal alone: the scheme and every configuration hash are
// the ones the root quorum signed. Returns nil when no pins are configured.
func proofTopologyFromConfig(conf *config.BFTConfig) (proofmaterial.TopologyProvider, error) {
	if conf == nil || conf.ShardConf == nil || len(conf.ConsolidationShards) == 0 {
		return nil, nil
	}
	scheme := make(types.ShardingScheme, 0, len(conf.ConsolidationShards))
	hashes := make(map[string][]byte, len(conf.ConsolidationShards))
	following := map[string]bool{}
	for _, sh := range conf.ConsolidationShards {
		if sh.Follow {
			following[sh.ShardID.Key()] = true
		}
		h, err := hex.DecodeString(strings.TrimPrefix(sh.ConfigHash, "0x"))
		if err != nil {
			return nil, fmt.Errorf("shard %q configuration hash: %w", sh.ShardID, err)
		}
		if _, dup := hashes[sh.ShardID.Key()]; dup {
			return nil, fmt.Errorf("duplicate shard %q", sh.ShardID)
		}
		scheme = append(scheme, sh.ShardID)
		hashes[sh.ShardID.Key()] = h
	}
	if len(scheme) == 1 && scheme[0].Length() == 0 {
		scheme = types.ShardingScheme{}
	}
	t, err := proofmaterial.NewStaticTopology(scheme, hashes)
	if err != nil {
		return nil, err
	}
	t.SetFollowing(following)
	return t, nil
}

// noteResponseRound counts responses which certify no new shard block: the shard input
// record round must advance beyond the newest one already received for the response to
// carry new work (new finalized block). Re-deliveries, timeout repeats and extra traffic
// with an advancing root round all count as non-progress. Only authenticated, sequence-checked
// certificates are counted (noteAuthenticated).
func (c *BFTClientImpl) noteResponseRound(uc *types.UnicityCertificate) {
	if uc == nil || uc.InputRecord == nil {
		return
	}
	round := uc.InputRecord.RoundNumber
	for {
		last := c.lastResponseRound.Load()
		if round > last {
			if c.lastResponseRound.CompareAndSwap(last, round) {
				return
			}
			continue
		}
		metrics.BFTCertificationResponseNonProgressTotal.WithLabelValues(c.shardID.String()).Inc()
		return
	}
}

// noteAuthenticated records that an authenticated, sequence-checked UC arrived. Only an advance of the
// authenticated root round refreshes the recovery timer, so an old valid UC replayed by a peer can not
// suppress recovery; legitimate timeout/repeat UCs advance the root round even when the shard round
// does not. A newer live epoch republishes the admitted peer set.
func (c *BFTClientImpl) noteAuthenticated(ctx context.Context, uc *types.UnicityCertificate) {
	c.ensureIntake()
	c.noteResponseRound(uc)
	r := uc.GetRootRoundNumber()
	for {
		cur := c.lastAuthRootRound.Load()
		if r <= cur {
			break
		}
		if c.lastAuthRootRound.CompareAndSwap(cur, r) {
			c.lastCertResponseTime.Store(time.Now().UnixMilli())
			break
		}
	}
	if err := c.members.Advance(ctx, uc.GetRootEpoch()); err != nil {
		c.logger.WithContext(ctx).Warn("failed to republish the admitted root peers, will retry", "error", err.Error())
		c.catchup.RetryLater(time.Second)
	}
}

// SetShardConfSource makes the client follow the shard's configuration across a live change (validator-registry kinds 6 and 8): a
// certificate that authenticates and commits to a configuration this client does not know is dropped, its hash is resolved off the message
// loop through the source (the answer must hash to the sealed value), and the certificate is re-admitted. The newest configuration an accepted
// certificate commits to is persisted (BFT_SHARD_CONF_CHECKPOINT_FILE) and resumed from at restart. Without a source the client keeps verifying
// against the configuration it started with. Call before Start.
func (c *BFTClientImpl) SetShardConfSource(src ShardConfSource) {
	c.setShardConfSource(src, true)
}

// setShardConfSource is SetShardConfSource; autostart runs the worker on the first lookup (every source installed through the public setter
// and the constructor), tests that step the worker themselves turn it off.
func (c *BFTClientImpl) setShardConfSource(src ShardConfSource, autostart bool) {
	if src == nil || c.conf == nil || c.conf.ShardConf == nil {
		return
	}
	f := newShardConfFollower(src, c.conf.ShardConf, c.authn.currentConfHash())
	f.autostart = autostart
	f.deliver = c.redeliver
	f.checkpoint = c.conf.ShardConfCheckpointFile
	c.authn.withShardConfFollower(f, c.authn.currentConfHash())
	c.follow = f
	c.reinject = make(chan any, 16)
	c.followTopology()
	if f.checkpoint != "" {
		f.restoreKnown(f.checkpoint)
		verify := func(uc *types.UnicityCertificate) error {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			return c.authn.beginIntake(ctx).verifyUCPinned(uc, c.partitionID, c.shardID, nil)
		}
		if err := f.restore(f.checkpoint, verify); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				c.logger.Warn("Ignoring the shard configuration checkpoint", "file", f.checkpoint, "error", err.Error())
			}
		} else if latest := f.latestHash(); latest != nil {
			c.authn.setPublishedConfHash(latest)
		}
	}
}

// redeliver hands a response that was deferred for its configuration back to the message loop, and reports whether it was taken: a full
// channel leaves it with the follower, which offers it again on its next pass (it is never dropped for a full channel).
func (c *BFTClientImpl) redeliver(m any) bool {
	if cb, ok := m.(*confCallback); ok {
		go cb.fn() // a resolution a consumer (the proof publisher at startup) waits for: it runs off the follower's mutex
		return true
	}
	select {
	case c.reinject <- m:
		return true
	default:
		return false
	}
}

// confCallback is a waiter that runs a function once its lookup resolves (not a response to replay).
type confCallback struct {
	fn          func()
	stillNeeded func() bool // catalog check only, called under the follower mutex at expiry
}

// PendingViewConfigs implements proofpub.ViewConfigs: the stored view of the durable finalized block is authenticated by its seal first (the
// pins aside), then every following shard whose leaf commits to a configuration this client has not resolved gets a lookup on the existing
// worker. It reports whether resolution was queued. While the view is still needed,
// whenResolved runs once after all the configurations have been resolved.
func (c *BFTClientImpl) PendingViewConfigs(view []byte, uc *types.UnicityCertificate, verifier types.SealVerifier, stillNeeded func() bool, whenResolved func()) bool {
	topo, static := c.proofTopology.(*proofmaterial.StaticTopology)
	if !static || c.follow == nil || verifier == nil {
		return false
	}
	if _, _, err := proofmaterial.ValidateView(view, uc, verifier, nil); err != nil {
		return false
	}
	decoded, err := types.DecodePartitionViewV1(view)
	if err != nil {
		return false
	}
	type need struct {
		shard types.ShardID
		hash  []byte
		hints []uint64
	}
	var needs []need
	for _, leaf := range decoded.Leaves {
		pin, ok := topo.Pin(leaf.ShardID)
		if !ok || !topo.Following(leaf.ShardID) || bytes.Equal(pin, leaf.ShardConfHash) || c.follow.isKnown(leaf.ShardID, leaf.ShardConfHash) {
			continue
		}
		n := need{shard: leaf.ShardID, hash: leaf.ShardConfHash}
		if leaf.InputRecord != nil {
			n.hints = []uint64{leaf.InputRecord.Epoch + 1, leaf.InputRecord.Epoch}
		}
		needs = append(needs, n)
	}
	if len(needs) == 0 {
		return false
	}
	var remaining atomic.Int32
	remaining.Store(int32(len(needs)))
	done := func() {
		if remaining.Add(-1) == 0 {
			whenResolved()
		}
	}
	// One callback per registration set lets a later refusal withdraw just
	// this view's waiters. A refused need never decrements remaining, so
	// callbacks already handed back cannot complete an abandoned set.
	cb := &confCallback{fn: done, stillNeeded: stillNeeded}
	queued := 0
	for _, n := range needs {
		switch c.follow.request(n.shard, n.hash, n.hints, cb) {
		case confQueued:
			queued++
		case confKnown:
			// resolved meanwhile. If it was the last outstanding need: with nothing queued there is nothing to defer (the caller revalidates); with
			// lookups queued whose callbacks already ran, this registration is what completes the set, so the callback runs now.
			if remaining.Add(-1) == 0 {
				if queued == 0 {
					return false
				}
				whenResolved()
				return true
			}
		case confRefused:
			if queued > 0 {
				c.follow.cancelCallback(cb)
			}
			c.logger.Warn("A stored partition view could not be deferred: shard configuration lookups are at capacity", "shard", n.shard.String())
			return false
		}
	}
	return queued > 0
}

// followTopology connects the pinned consolidation topology (when there is one) to the configurations this client resolved: its shards
// marked as following move with them, in live intake and in the stored views the publisher revalidates alike.
func (c *BFTClientImpl) followTopology() {
	if t, ok := c.proofTopology.(*proofmaterial.StaticTopology); ok && c.follow != nil {
		t.SetKnown(c.follow.isKnown)
	}
}

// ProofMode is pinned to the shard epoch that authorizes a proposal.
type ProofMode struct {
	Enabled bool
	Epoch   uint64
}

func (c *BFTClientImpl) ProofMode() ProofMode {
	pdr := c.proofConfig.Load()
	if pdr == nil {
		return ProofMode{}
	}
	enabled, _ := c.conf.ConsistencyProofs(pdr) // validated before publication
	return ProofMode{Enabled: enabled, Epoch: pdr.Epoch}
}

func (c *BFTClientImpl) setProofConfig(pdr *types.PartitionDescriptionRecord, source string) error {
	enabled, err := c.conf.ConsistencyProofs(pdr)
	if err != nil {
		return err
	}
	if enabled && pdr.PartitionParams["proof_type"] != "aggregator_rsmt_v1" {
		source = "local test override"
	}
	c.proofConfig.Store(pdr)
	c.logger.Info("Consistency proofs", "enabled", enabled, "source", source, "epoch", pdr.Epoch)
	return nil
}

func (c *BFTClientImpl) activateProofConfig(ctx context.Context, uc *types.UnicityCertificate, tr *certification.TechnicalRecord) error {
	current := c.proofConfig.Load()
	if current == nil {
		return nil
	}
	pdr := current
	if c.follow != nil {
		c.follow.mu.Lock()
		pdr = c.follow.known[c.follow.ours.Key()][string(uc.ShardConfHash)]
		c.follow.mu.Unlock()
	}
	if pdr == nil || pdr.Epoch != tr.Epoch {
		return fmt.Errorf("%w: no current authenticated configuration for shard %s epoch %d", ErrShardConfPending, c.shardID, tr.Epoch)
	}
	// The installed file can be one epoch ahead. The follower has verified
	// its predecessor against that file. Only the first live seal can select it.
	if pdr.Epoch < current.Epoch && (c.follow == nil || current != c.follow.start ||
		c.nextExpectedRound.Load() != 0 || current.Epoch-pdr.Epoch != 1) {
		return fmt.Errorf("%w: no current authenticated configuration for shard %s epoch %d", ErrShardConfPending, c.shardID, tr.Epoch)
	}
	if pdr != current && pdr.Epoch == current.Epoch {
		return fmt.Errorf("%w: conflicting shard configuration at epoch %d", ErrInvalidUCSequence, tr.Epoch)
	}
	if pdr != current {
		if err := c.setProofConfig(pdr, "certificate"); err != nil {
			c.publishFatalError(ctx, err)
			return err
		}
	}
	return nil
}

// publishConf makes the configuration an accepted certificate commits to the live configuration (and persists it).
func (c *BFTClientImpl) publishConf(uc *types.UnicityCertificate) {
	if c.follow == nil {
		return
	}
	if pdr, ok, err := c.follow.publish(uc); ok {
		c.authn.setPublishedConfHash(uc.ShardConfHash)
		if err != nil {
			c.logger.Warn("Could not persist the shard configuration checkpoint: a restart resolves the configuration again", "error", err.Error())
		}
		c.logger.Info("Shard configuration changed", "epoch", pdr.Epoch, "configHash", hex.EncodeToString(uc.ShardConfHash))
	}
}

// noteViewConfigs records which configurations the latest staged view needed (one per shard, replacing the previous view's), so the
// persisted set holds exactly what a restart needs to validate it again.
func (c *BFTClientImpl) noteViewConfigs(cr *certification.CertificationResponse) {
	topo, static := c.proofTopology.(*proofmaterial.StaticTopology)
	if !static || c.follow == nil {
		return
	}
	view, err := types.DecodePartitionViewV1(cr.PartitionView)
	if err != nil {
		return
	}
	needed := map[string][]byte{}
	for _, leaf := range view.Leaves {
		if pin, ok := topo.Pin(leaf.ShardID); ok && topo.Following(leaf.ShardID) && !bytes.Equal(pin, leaf.ShardConfHash) {
			needed[leaf.ShardID.Key()] = bytes.Clone(leaf.ShardConfHash)
		}
	}
	if len(needed) > 0 {
		c.follow.setNeeded(needed, cr.UC.GetRootRoundNumber())
	}
}

// deferViewForConfigs reports whether the view of a response must wait for configurations to be resolved: a leaf of a shard whose pin is
// marked as following and differs from the seal-authenticated hash the leaf commits to, which this client has not resolved yet. Its lookup is
// queued with the response registered, so the sidecar is handed back for another attempt once the configuration is known (the topology
// itself applies the same rule, in live intake and in the stored views the publisher revalidates).
func (c *BFTClientImpl) deferViewForConfigs(cr *certification.CertificationResponse, op *authOp) (deferred, refused bool) {
	topo, static := c.proofTopology.(*proofmaterial.StaticTopology)
	if !static || c.follow == nil {
		return false, false
	}
	if _, _, err := proofmaterial.ValidateView(cr.PartitionView, &cr.UC, op.sealVerifier(), nil); err != nil {
		return false, false // the ordinary validation reports why
	}
	view, err := types.DecodePartitionViewV1(cr.PartitionView)
	if err != nil {
		return false, false
	}
	pending, refusedAny := false, false
	for _, leaf := range view.Leaves {
		pin, ok := topo.Pin(leaf.ShardID)
		if !ok || !topo.Following(leaf.ShardID) || bytes.Equal(pin, leaf.ShardConfHash) || c.follow.isKnown(leaf.ShardID, leaf.ShardConfHash) {
			continue
		}
		var hints []uint64
		if leaf.InputRecord != nil {
			hints = []uint64{leaf.InputRecord.Epoch + 1, leaf.InputRecord.Epoch}
		}
		switch c.follow.request(leaf.ShardID, leaf.ShardConfHash, hints, cr) {
		case confRefused:
			c.logger.Warn("A partition view could not be deferred for a sibling shard configuration: lookups are at capacity", "shard", leaf.ShardID.String())
			refusedAny = true
		case confQueued:
			pending = true
		}
	}
	return pending, refusedAny
}

// ProofTopology returns the optional independently pinned topology (nil: none configured).
func (c *BFTClientImpl) ProofTopology() proofmaterial.TopologyProvider { return c.proofTopology }

// SealVerifier returns the client's trusted seal verifier (authority resolved from the
// admitted trust history) for re-authenticating stored material.
func (c *BFTClientImpl) SealVerifier(ctx context.Context) types.SealVerifier {
	return c.authn.sealVerifier(ctx)
}

// SetProofMaterialSink sets the consumer of published proof material (A4 wires the
// retained-view catalog here). Safe to call before or after Start; nil resets to discard.
func (c *BFTClientImpl) SetProofMaterialSink(sink proofmaterial.Sink) {
	if sink == nil {
		c.proofSink.Store(nil)
		return
	}
	c.proofSink.Store(&sink)
}

// SetProofTopologyProvider sets the optional trusted topology source used to validate
// partition views. Call before Start.
func (c *BFTClientImpl) SetProofTopologyProvider(p proofmaterial.TopologyProvider) {
	c.proofTopology = p
	c.followTopology()
}

// stagePartitionView validates the sidecar of an already authenticated UC and stages it.
// Every failure only means missing proof material (metric + bounded log).
func (c *BFTClientImpl) stagePartitionView(ctx context.Context, cr *certification.CertificationResponse) {
	if cr.PartitionView == nil {
		return // legacy v1 response, or v2 with null view
	}
	c.stagePartitionViewOp(ctx, c.authn.begin(ctx), cr)
}

// stagePartitionViewOp is stagePartitionView within the intake operation "op".
func (c *BFTClientImpl) stagePartitionViewOp(ctx context.Context, op *authOp, cr *certification.CertificationResponse) (staged bool) {
	if cr.PartitionView == nil {
		return false
	}
	if proofmaterial.IsUnshardedUC(&cr.UC) {
		// the UC of an unsharded partition is complete by itself: the sidecar of a one-leaf
		// partition is neither validated, staged, persisted nor served
		metrics.BFTPartitionViewTotal.WithLabelValues("unsharded_skipped").Inc()
		return false
	}
	if deferred, refused := c.deferViewForConfigs(cr, op); deferred || refused {
		// a view that no lookup retained is refused, not pending
		label := "config_pending"
		if refused && !deferred { // a lookup that holds the view hands it back; refused only when none does
			label = "config_refused"
		}
		metrics.BFTPartitionViewTotal.WithLabelValues(label).Inc()
		return false
	}
	result, view, err := proofmaterial.ValidateView(cr.PartitionView, &cr.UC, op.sealVerifier(), c.proofTopology)
	metrics.BFTPartitionViewTotal.WithLabelValues(result).Inc()
	if err != nil {
		c.logger.WithContext(ctx).Warn("Ignoring partition view sidecar",
			"result", result, "error", truncate(err.Error(), 200), "rootRound", cr.UC.GetRootRoundNumber())
		return false
	}
	digest, _, err := proofmaterial.DigestOfUC(&cr.UC)
	if err != nil {
		return false
	}
	c.proofStaging.Put(digest, view)
	return true
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

const maxPublishedTracked = 16

// publishProofMaterial hands the accepted UC (with its staged view, if any) to the sink.
// Sink failures never affect certification.
func (c *BFTClientImpl) publishProofMaterial(ctx context.Context, uc *types.UnicityCertificate, kind proofmaterial.Kind, blockNumber uint64, hasBlock bool) {
	digest, ucBytes, err := proofmaterial.DigestOfUC(uc)
	if err != nil {
		c.logger.WithContext(ctx).Warn("Not publishing proof material", "error", err.Error())
		return
	}
	view, _ := c.proofStaging.Get(digest)
	c.deliverProofMaterial(ctx, &proofmaterial.Material{
		Kind: kind, UC: uc, UCBytes: ucBytes, UCDigest: digest,
		PartitionView: view, BlockNumber: blockNumber, HasBlock: hasBlock,
	})
}

func (c *BFTClientImpl) deliverProofMaterial(ctx context.Context, m *proofmaterial.Material) {
	// The UC is tracked as accepted from now on; its view counts as delivered only once
	// the sink has accepted it, so a failed fill stays eligible for later duplicates.
	c.trackPublished(m.UCDigest, false)

	sink := c.proofSink.Load()
	if sink == nil {
		return
	}
	if err := (*sink).PublishProofMaterial(ctx, m); err != nil {
		c.logger.WithContext(ctx).Warn("Publishing proof material failed",
			"kind", m.Kind.String(), "error", err.Error())
		return
	}
	if len(m.PartitionView) > 0 {
		c.trackPublished(m.UCDigest, true)
	}
}

// trackPublished records an accepted UC; viewDelivered only ever moves to true.
func (c *BFTClientImpl) trackPublished(d proofmaterial.Digest, viewDelivered bool) {
	c.publishedMu.Lock()
	defer c.publishedMu.Unlock()
	if c.published == nil {
		c.published = map[proofmaterial.Digest]bool{}
	}
	prev, seen := c.published[d]
	if !seen {
		c.publishedFIFO = append(c.publishedFIFO, d)
		if len(c.publishedFIFO) > maxPublishedTracked {
			delete(c.published, c.publishedFIFO[0])
			c.publishedFIFO = c.publishedFIFO[1:]
		}
	}
	c.published[d] = prev || viewDelivered
}

// publishSidecarFill handles a duplicate delivery of an already published UC which
// carried a valid view the earlier publication lacked. The UC must be the one this
// client already accepted and published; nothing is re-executed.
func (c *BFTClientImpl) publishSidecarFill(ctx context.Context, uc *types.UnicityCertificate) {
	digest, ucBytes, err := proofmaterial.DigestOfUC(uc)
	if err != nil {
		return
	}
	view, ok := c.proofStaging.Get(digest)
	if !ok {
		return
	}
	c.publishedMu.Lock()
	hadView, seen := c.published[digest]
	c.publishedMu.Unlock()
	if !seen || hadView {
		return
	}
	c.deliverProofMaterial(ctx, &proofmaterial.Material{
		Kind: proofmaterial.KindSidecarFill, UC: uc, UCBytes: ucBytes, UCDigest: digest, PartitionView: view,
	})
}

func (c *BFTClientImpl) publishFatalError(ctx context.Context, err error) {
	if errors.Is(err, context.Canceled) && ctx.Err() != nil {
		c.logger.WithContext(ctx).Info("Ignoring finalization cancellation during BFT client shutdown")
		return
	}
	c.finalizationFailed.Store(true)
	if c.eventBus != nil {
		c.eventBus.Publish(events.TopicFatalError, events.FatalErrorEvent{
			Source: "bft",
			Error:  err.Error(),
		})
	}
}

func (c *BFTClientImpl) finalizeCertifiedDurableProposalLocked(ctx context.Context, uc *types.UnicityCertificate) (bool, error) {
	if uc == nil || uc.InputRecord == nil {
		return false, nil
	}
	if c.roundManager == nil {
		return false, errors.New("round manager is not initialized")
	}
	localRoot, localBlockNumber, err := c.roundManager.CommittedRoot(ctx)
	if err != nil {
		return false, fmt.Errorf("failed to read local committed SMT state: %w", err)
	}
	if uc.GetRoundNumber() == 0 && len(uc.InputRecord.Hash) == 0 && localBlockNumber == nil {
		return false, nil
	}
	if bytes.Equal(localRoot, uc.InputRecord.Hash) {
		// An unchanged root is an empty round. It is already committed when the local block is that round or later; otherwise it is finalized only
		// if the stored proposal is exactly the certified one: this round, this root.
		// Another leader may have finalized that proposal after our local sync.
		round := api.NewBigIntFromUint64(uc.GetRoundNumber())
		if localBlockNumber != nil && localBlockNumber.Cmp(round.Int) >= 0 {
			return false, nil
		}
		loader, ok := c.roundManager.(DurableProposalLoader)
		if !ok {
			return false, nil
		}
		block, found, err := loader.LoadDurableProposal(ctx, round, true)
		if err != nil {
			return false, fmt.Errorf("failed to load durable proposal for round %s: %w", round.String(), err)
		}
		if !found || block == nil || block.Index.Cmp(round.Int) != 0 || !bytes.Equal(block.RootHash, uc.InputRecord.Hash) {
			return false, nil
		}
	}
	return c.finalizeDurableProposalFromUC(ctx, uc)
}

// reconcileRepeatedUC ensures a returning leader has the state certified by
// this UC before it can abandon a proposal or start collecting at a newer time.
func (c *BFTClientImpl) reconcileRepeatedUC(ctx context.Context, uc *types.UnicityCertificate) (bool, error) {
	localRoot, localRound, err := c.roundManager.CommittedRoot(ctx)
	if err != nil {
		return false, fmt.Errorf("failed to read committed state for repeat UC: %w", err)
	}
	certifiedRound := api.NewBigIntFromUint64(uc.GetRoundNumber())
	if matchesCertifiedState(uc, certifiedRound, localRoot, localRound) {
		return false, nil
	}

	// Recover only forward. A conflicting root at the same or a newer
	// committed height cannot be repaired by replaying the certified leaves.
	if localRound == nil || localRound.Cmp(certifiedRound.Int) < 0 {
		recovered, err := c.finalizeDurableProposalFromUC(ctx, uc)
		if err != nil {
			return false, fmt.Errorf("failed to recover certified proposal on repeat UC: %w", err)
		}
		if recovered {
			// A session cancelled meanwhile (demotion) is not a fault of the local state.
			if err := ctx.Err(); err != nil {
				return false, err
			}
			localRoot, localRound, err = c.settledCommittedRoot(ctx)
			if err != nil {
				return false, fmt.Errorf("failed to read recovered committed state for repeat UC: %w", err)
			}
			if matchesCertifiedState(uc, certifiedRound, localRoot, localRound) {
				return true, nil
			}
			if err := ctx.Err(); err != nil {
				return false, err
			}
			if localRound == nil || localRound.Cmp(certifiedRound.Int) < 0 {
				// Storage holds the block as finalized, but the settled local state is still below it,
				// for example when the disk backend marked the block finalized and then failed to commit
				// the snapshot. FinalizeCertifiedProposal does not apply a finalized block again, so every
				// later repeat UC would end here. A restart replays finalized blocks into the SMT, except
				// on a single-active RocksDB node whose very first snapshot failed: startup refuses an empty
				// disk with finalized history, and the node must be seeded from a checkpoint or a synced peer.
				err = fmt.Errorf("%w: repeat UC round %s is finalized in storage, local state is round %v root %x; "+
					"a restart replays finalized blocks, but a single-active RocksDB node with no committed block "+
					"must first be seeded from a checkpoint or a synced peer",
					ErrCertifiedStateMismatch, certifiedRound, localRound, localRoot)
				c.logger.WithContext(ctx).Error("Recovered certified proposal did not reach the committed state",
					"ucRound", certifiedRound.String(),
					"error", err.Error())
				metrics.BFTErrorsTotal.Inc()
				c.publishFatalError(ctx, err)
				return false, err
			}
			// The local state moved past the certified round meanwhile: not a state left behind, so
			// it is reported as the mismatch below.
		} else if behindWithCertifiedRoot(uc, localRoot, localRound) {
			c.logBehindWithCertifiedRoot(ctx, uc, localRound)
			return false, nil
		}
	}

	return false, fmt.Errorf("%w: repeat UC certifies round %s root %x, local state is round %v root %x",
		ErrCertifiedStateMismatch, certifiedRound, uc.InputRecord.Hash, localRound, localRoot)
}

// finalizationLocker is implemented by a round manager whose finalizations commit the SMT under a lock.
type finalizationLocker interface {
	FinalizationReadLock() func()
}

// settledCommittedRoot reads the committed state once no finalization holds the round manager's
// finalization lock, so a commit that is still running is not taken for a state left behind.
func (c *BFTClientImpl) settledCommittedRoot(ctx context.Context) ([]byte, *api.BigInt, error) {
	if locker, ok := c.roundManager.(finalizationLocker); ok {
		unlock := locker.FinalizationReadLock()
		defer unlock()
	}
	return c.roundManager.CommittedRoot(ctx)
}

func matchesCertifiedState(uc *types.UnicityCertificate, certifiedRound *api.BigInt, localRoot []byte, localRound *api.BigInt) bool {
	if uc.GetRoundNumber() == 0 && len(uc.InputRecord.Hash) == 0 && localRound == nil {
		return true // BFT uses empty bytes for the genesis/no-state root
	}
	return localRound != nil && localRound.Cmp(certifiedRound.Int) == 0 && bytes.Equal(localRoot, uc.InputRecord.Hash)
}

// behindWithCertifiedRoot reports that the local tree is the certified one while the local height is
// below the certified round. The tree only grows, so the same root means the same leaves: the rounds
// in between added none, and this node can build on its state. This happens after a database is
// restored from a copy that is older only by empty rounds.
//
// The local height is not written here. The next certified block records it, and until then the
// committed height stays equal to a stored block, which disk startup and followers require.
func behindWithCertifiedRoot(uc *types.UnicityCertificate, localRoot []byte, localRound *api.BigInt) bool {
	return localRound != nil && localRound.Cmp(api.NewBigIntFromUint64(uc.GetRoundNumber()).Int) < 0 &&
		bytes.Equal(localRoot, uc.InputRecord.Hash)
}

func (c *BFTClientImpl) logBehindWithCertifiedRoot(ctx context.Context, uc *types.UnicityCertificate, localRound *api.BigInt) {
	c.logger.WithContext(ctx).Warn("Local state has the certified root at an earlier round; the rounds in between added no leaves, continuing",
		"localRound", localRound.String(), "certifiedRound", uc.GetRoundNumber(), "root", api.HexBytes(uc.InputRecord.Hash).String())
}

func (c *BFTClientImpl) finalizeDurableProposalFromUC(ctx context.Context, uc *types.UnicityCertificate) (bool, error) {
	finalizer, ok := c.roundManager.(DurableProposalFinalizer)
	if !ok {
		return false, nil
	}
	ucCbor, err := types.Cbor.Marshal(uc)
	if err != nil {
		c.logger.WithContext(ctx).Error("Failed to encode unicity certificate",
			"error", err.Error())
		return false, fmt.Errorf("failed to encode unicity certificate: %w", err)
	}
	recovered, err := finalizer.FinalizeCertifiedProposal(ctx,
		api.NewBigIntFromUint64(uc.GetRoundNumber()),
		api.HexBytes(append([]byte(nil), uc.InputRecord.Hash...)),
		api.NewHexBytes(ucCbor), c.stagedPartitionView(ucCbor),
	)
	if err != nil {
		return false, err
	}
	return recovered, nil
}

// Only a view staged for these exact encoded certificate bytes can accompany it.
func (c *BFTClientImpl) stagedPartitionView(uc []byte) api.HexBytes {
	view, _ := c.proofStaging.Get(sha256.Sum256(uc))
	return view
}

func (c *BFTClientImpl) abandonProposedBlockLocked(ctx context.Context, reason string) error {
	if c.proposedBlock == nil {
		return nil
	}
	block := c.proposedBlock
	c.logger.WithContext(ctx).Info("Abandoning proposed block",
		"blockNumber", block.Index.String(),
		"rootHash", block.RootHash.String(),
		"reason", reason)
	if abandoner, ok := c.roundManager.(DurableProposalAbandoner); ok {
		if err := abandoner.AbandonDurableProposal(ctx, block); err != nil {
			return fmt.Errorf("failed to abandon durable proposal %s: %w", block.Index.String(), err)
		}
	}
	c.proposedBlock = nil
	c.resumedDurableProposal = false
	c.pending = nil
	return nil
}

// pendingRequest is the signed request of the round in flight and the state of its re-submission.
type pendingRequest struct {
	round   uint64
	req     *certification.BlockCertificationRequest
	sentAt  time.Time // the last submission
	resends int
}

// The request of a round is pending from its submission until a UC of that round or later arrives. The root answers a handshake (and any delivery) with the UC it
// holds for this shard; when that is the very UC this node holds (the same partition round and the same root round) while a request is pending, the root has not
// taken the request (a handoff blackout, a restart of a root, a lost message) and nothing else will make it: the node would wait for the root's T2 timeout. The
// same signed bytes are submitted again: never re-signed or rebuilt, so the root sees a repeat of the request it may already have, never a second request.
const (
	ResubmitMinInterval = 5 * time.Second // between two submissions of the same request
	MaxResubmits        = 10              // re-sends of one request; counters start anew with every request
)

// resubmitPendingLocked is called with ucProcessingMutex held for a UC which is a duplicate of the held one, with the technical record tr. It reports whether it
// submitted.
func (c *BFTClientImpl) resubmitPendingLocked(ctx context.Context, uc *types.UnicityCertificate, luc *types.UnicityCertificate, tr *certification.TechnicalRecord) bool {
	p := c.pending
	if p == nil || c.proposedBlock == nil || tr == nil || luc == nil || p.req == nil {
		return false
	}
	if uc.GetRoundNumber() != luc.GetRoundNumber() || uc.GetRootRoundNumber() != luc.GetRootRoundNumber() {
		return false
	}
	if c.proposedBlock.Index == nil || c.proposedBlock.Index.Uint64() != p.round || p.round != tr.Round {
		return false
	}
	if c.proofConfig.Load() != nil {
		ir := p.req.InputRecord
		if ir.Epoch != tr.Epoch || ir.Timestamp != referenceTimeFromUC(luc) ||
			!bytes.Equal(ir.PreviousHash, luc.InputRecord.Hash) || (p.req.ZkProof != nil) != c.ProofMode().Enabled {
			return false
		}
	}
	now := c.clock()
	if now.Sub(p.sentAt) < ResubmitMinInterval || p.resends >= MaxResubmits {
		return false
	}
	p.resends++
	p.sentAt = now
	c.certRequestTime.Store(now.UnixNano())
	c.logger.WithContext(ctx).Info("Re-submitting the pending certification request: the root repeats the UC and still waits for this round",
		"round", p.round, "attempt", p.resends)
	if err := c.submit(ctx, p.req, luc); err != nil {
		metrics.BFTErrorsTotal.Inc()
		c.logger.WithContext(ctx).Warn("Re-submitting the pending certification request failed", "round", p.round, "error", err.Error())
		return false
	}
	return true
}

func (c *BFTClientImpl) resumeDurableProposalLocked(ctx context.Context, roundNumber *api.BigInt) (bool, error) {
	loader, ok := c.roundManager.(DurableProposalLoader)
	if !ok {
		return false, nil
	}
	block, found, err := loader.LoadDurableProposal(ctx, roundNumber, false)
	if err != nil {
		return false, fmt.Errorf("failed to load durable proposal for round %s: %w", roundNumber.String(), err)
	}
	if !found {
		return false, nil
	}
	if block == nil {
		return false, fmt.Errorf("durable proposal for round %s is nil", roundNumber.String())
	}
	if block.Index.Cmp(roundNumber.Int) != 0 {
		return false, fmt.Errorf("durable proposal round mismatch: expected %s, got %s", roundNumber.String(), block.Index.String())
	}

	luc := c.luc.Load()
	baseRoot, err := c.verifyLocalRootExtendsLatestUC(ctx, luc)
	if err != nil {
		// In HA a valid stored proposal may be waiting for this node's local
		// backend to catch up. Do not abandon it solely because we are behind.
		return false, err
	}
	valid := proposalExtendsCertifiedState(block, luc, baseRoot) && block.ReferenceTime == referenceTimeFromUC(luc)
	mode := c.ProofMode()
	var proof ConsistencyProof
	if valid && (mode.Enabled || len(block.ProposalBaseRoot) == 0) {
		validator, ok := c.roundManager.(DurableProposalValidator)
		if !ok {
			return false, errors.New("cannot validate durable proposal")
		}
		valid, proof, err = validator.ValidateDurableProposal(ctx, block, baseRoot, mode)
		if err != nil {
			return false, fmt.Errorf("failed to validate durable proposal %s: %w", block.Index.String(), err)
		}
	}
	if !valid {
		abandoner, ok := c.roundManager.(DurableProposalAbandoner)
		if !ok {
			return false, errors.New("cannot abandon obsolete durable proposal")
		}
		if err := abandoner.AbandonDurableProposal(ctx, block); err != nil {
			return false, fmt.Errorf("failed to abandon obsolete durable proposal %s: %w", block.Index.String(), err)
		}
		c.logger.WithContext(ctx).Warn("Abandoned durable proposal built on an obsolete certified state",
			"blockNumber", block.Index.String())
		return false, nil
	}

	c.logger.WithContext(ctx).Info("Resending durable proposal after BFT initialization",
		"blockNumber", block.Index.String(),
		"rootHash", block.RootHash.String())
	c.proposedBlock = block
	c.resumedDurableProposal = true
	c.certRequestTime.Store(time.Now().UnixNano())
	if err := c.sendCertificationRequest(ctx, block, proof); err != nil {
		metrics.BFTErrorsTotal.Inc()
		return true, fmt.Errorf("failed to resend durable proposal %s: %w", block.Index.String(), err)
	}
	return true, nil
}

// proposalExtendsCertifiedState binds the stored block link and, for new proposals,
// the actual snapshot base to the authenticated UC. Genesis uses an empty UC hash
// instead of the local SMT's empty-tree root.
func proposalExtendsCertifiedState(block *models.Block, luc *types.UnicityCertificate, baseRoot []byte) bool {
	parentMatches := bytes.Equal(block.PreviousBlockHash, luc.InputRecord.Hash)
	if luc.GetRoundNumber() == 0 && len(luc.InputRecord.Hash) == 0 {
		parentMatches = len(block.PreviousBlockHash) == 0 || bytes.Equal(block.PreviousBlockHash, baseRoot)
	}
	return parentMatches && (len(block.ProposalBaseRoot) == 0 || bytes.Equal(block.ProposalBaseRoot, baseRoot))
}

func (c *BFTClientImpl) sendCertificationRequest(ctx context.Context, block *models.Block, proof ConsistencyProof) error {
	luc, err := c.waitForLatestUC(ctx)
	if err != nil {
		return fmt.Errorf("failed to prepare certification request: %w", err)
	}

	roundNumber := block.Index.Uint64()
	inputRecord, err := c.buildCertificationInputRecord(luc, bytes.Clone(block.RootHash), roundNumber, block.ReferenceTime)
	if err != nil {
		return err
	}
	baseRoot, err := c.verifyLocalRootExtendsLatestUC(ctx, luc)
	if err != nil {
		return err
	}
	if !proposalExtendsCertifiedState(block, luc, baseRoot) {
		return fmt.Errorf("%w: proposal %s has parent %x and snapshot base %x, latest UC root %x",
			ErrCertifiedStateMismatch, block.Index.String(), block.PreviousBlockHash, block.ProposalBaseRoot, luc.InputRecord.Hash)
	}
	c.mu.Lock()
	bftNetwork := c.network
	peer := c.peer
	signer := c.signer
	c.mu.Unlock()
	if bftNetwork == nil || peer == nil || signer == nil {
		return errors.New("BFT client network is not initialized")
	}

	// Build the certification request.
	req := &certification.BlockCertificationRequest{
		PartitionID: c.PartitionID(),
		ShardID:     c.ShardID(),
		NodeID:      peer.ID().String(),
		InputRecord: inputRecord,
	}

	if pending := c.pending; pending != nil && pending.round == roundNumber &&
		pending.req.InputRecord.Epoch == inputRecord.Epoch &&
		pending.req.InputRecord.Timestamp == inputRecord.Timestamp &&
		bytes.Equal(pending.req.InputRecord.PreviousHash, inputRecord.PreviousHash) &&
		bytes.Equal(pending.req.InputRecord.Hash, inputRecord.Hash) &&
		bytes.Equal(pending.req.ZkProof, proof.Bytes) && pending.req.BlockSize == proof.Count {
		if err := c.checkProofMode(req, proof); err != nil {
			return err
		}
		return c.submit(ctx, pending.req, luc)
	}
	if err := c.signRequest(req, signer, proof); err != nil {
		return fmt.Errorf("failed to prepare signed certification request: %w", err)
	}
	c.logger.WithContext(ctx).Info(fmt.Sprintf("Round %d sending block certification request to root chain, IR hash %X",
		req.InputRecord.RoundNumber, req.InputRecord.Hash))

	c.pending = &pendingRequest{round: roundNumber, req: req, sentAt: c.clock()}
	return c.submit(ctx, req, luc)
}

// submit hands the signed request to the root nodes of the committee of luc.
func (c *BFTClientImpl) submit(ctx context.Context, req *certification.BlockCertificationRequest, luc *types.UnicityCertificate) error {
	start := time.Now()
	defer func() { metrics.BFTCertificationSendDuration.Observe(time.Since(start).Seconds()) }()
	deliver := c.deliver
	if deliver != nil {
		return deliver(ctx, req, luc)
	}
	return c.submitSigned(ctx, req, luc)
}

func (c *BFTClientImpl) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

func (c *BFTClientImpl) submitSigned(ctx context.Context, req *certification.BlockCertificationRequest, luc *types.UnicityCertificate) error {
	c.mu.Lock()
	bftNetwork := c.network
	c.mu.Unlock()
	if bftNetwork == nil {
		return errors.New("BFT client network is not initialized")
	}
	tb, err := c.authn.trustBase(ctx, luc.GetRootEpoch())
	if err != nil {
		return err
	}
	rootIDs, err := rootNodesSelector(luc, tb, defaultNofRootNodes)
	if err != nil {
		return fmt.Errorf("selecting root nodes: %w", err)
	}
	rootIDs = c.withNewestCommittee(rootIDs, luc.GetRootEpoch(), ucPicker(luc, defaultNofRootNodes))
	return bftNetwork.Send(ctx, req, rootIDs...)
}

// referenceTimeFromUC returns the reference time a round following uc must pin:
// the timestamp of the seal that certified the previous round.
func referenceTimeFromUC(uc *types.UnicityCertificate) uint64 {
	if uc == nil || uc.UnicitySeal == nil {
		return 0
	}
	return uc.UnicitySeal.Timestamp
}

func (c *BFTClientImpl) buildCertificationInputRecord(luc *types.UnicityCertificate, rootHashBytes []byte, roundNumber uint64, referenceTime uint64) (*types.InputRecord, error) {
	if luc == nil || luc.InputRecord == nil || luc.UnicitySeal == nil {
		return nil, errors.New("latest UC is incomplete")
	}
	// The round built its leaf values from referenceTime. Re-reading the latest
	// seal here instead would certify a root the leaves do not correspond to
	// whenever a repeat certificate arrived mid-round.
	if referenceTime != luc.UnicitySeal.Timestamp {
		return nil, fmt.Errorf("%w: round reference time %d does not match latest seal timestamp %d",
			ErrStaleCertificationRound,
			referenceTime, luc.UnicitySeal.Timestamp)
	}

	var blockHash []byte
	if !bytes.Equal(rootHashBytes, luc.InputRecord.Hash) {
		blockHash = rootHashBytes
	}

	epoch := luc.InputRecord.Epoch
	if expectedEpoch := c.nextExpectedEpoch.Load(); expectedEpoch > 0 {
		epoch = expectedEpoch
	}

	return &types.InputRecord{
		Version:         1,
		RoundNumber:     roundNumber,
		Epoch:           epoch,
		PreviousHash:    luc.InputRecord.Hash,
		Hash:            rootHashBytes,
		SummaryValue:    []byte{}, // cant be nil if RoundNumber > 0
		Timestamp:       referenceTime,
		BlockHash:       blockHash,
		SumOfEarnedFees: 0,
		ETHash:          nil, // can be nil, not validated
	}, nil
}

func (c *BFTClientImpl) verifyLocalRootExtendsLatestUC(ctx context.Context, luc *types.UnicityCertificate) ([]byte, error) {
	if luc == nil || luc.InputRecord == nil {
		return nil, errors.New("latest UC input record is missing")
	}
	if c.roundManager == nil {
		return nil, errors.New("round manager is not initialized")
	}
	localRoot, localBlockNumber, err := c.roundManager.CommittedRoot(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to read local committed SMT state: %w", err)
	}
	if behindWithCertifiedRoot(luc, localRoot, localBlockNumber) {
		c.logBehindWithCertifiedRoot(ctx, luc, localBlockNumber)
		return localRoot, nil
	}
	if !matchesCertifiedState(luc, api.NewBigIntFromUint64(luc.GetRoundNumber()), localRoot, localBlockNumber) {
		return nil, fmt.Errorf("%w: local block %v root %x, latest UC block %d root %x",
			ErrCertifiedStateMismatch, localBlockNumber, localRoot, luc.GetRoundNumber(), luc.InputRecord.Hash)
	}
	return localRoot, nil
}

func (c *BFTClientImpl) CertificationRequest(ctx context.Context, block *models.Block) error {
	return c.CertificationRequestWithProof(ctx, block, ConsistencyProof{})
}

func (c *BFTClientImpl) CertificationRequestWithProof(ctx context.Context, block *models.Block, proof ConsistencyProof) error {
	c.logger.WithContext(ctx).Info("CertificationRequest called",
		"blockNumber", block.Index.String(),
		"rootHash", block.RootHash.String(),
		"lastRootRound", c.lastRootRound.Load())

	if err := c.ensureInitialized(ctx); err != nil {
		return err
	}

	c.ucProcessingMutex.Lock()
	defer c.ucProcessingMutex.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}

	if c.finalizationFailed.Load() {
		return ErrBFTFinalizationFailed
	}

	// The block root is computed for its original block number. If BFT has
	// already moved to another round, this proposal is stale and must be dropped.
	expectedRound := c.nextExpectedRound.Load()
	if expectedRound > 0 {
		blockNumber := block.Index.Uint64()
		if expectedRound != blockNumber {
			c.logger.WithContext(ctx).Warn("Rejecting stale certification request",
				"blockNumber", blockNumber,
				"expectedRound", expectedRound,
				"difference", int64(expectedRound)-int64(blockNumber))
			return fmt.Errorf("%w: expected round %d, got %d", ErrStaleCertificationRound, expectedRound, blockNumber)
		}
		c.logger.WithContext(ctx).Debug("Block number matches root chain expectations",
			"blockNumber", expectedRound)
	} else {
		// No expected round yet - this might be the very first request
		c.logger.WithContext(ctx).Debug("No expected round number from root chain yet, using proposed block number",
			"blockNumber", block.Index.String())
		// If we have a last UC, we can infer the expected round
		if luc := c.luc.Load(); luc != nil {
			// The next round should be the UC round + 1
			inferredRound := luc.GetRoundNumber() + 1
			if inferredRound != block.Index.Uint64() {
				c.logger.WithContext(ctx).Warn("Rejecting stale certification request inferred from last UC",
					"lastUCRound", luc.GetRoundNumber(),
					"inferredRound", inferredRound,
					"proposedRound", block.Index.Uint64())
				return fmt.Errorf("%w: expected round %d, got %d", ErrStaleCertificationRound, inferredRound, block.Index.Uint64())
			}
		}
	}

	c.proposedBlock = block
	c.resumedDurableProposal = false
	c.certRequestTime.Store(time.Now().UnixNano())

	c.logger.WithContext(ctx).Debug("Sending certification request",
		"blockNumber", block.Index.String(),
		"roundNumber", block.Index.Uint64())

	if err := c.sendCertificationRequest(ctx, block, proof); err != nil {
		if errors.Is(err, ErrCertifiedStateMismatch) || errors.Is(err, ErrStaleCertificationRound) {
			// A preflight refusal did not submit this proposal. Its storage
			// owner will abandon it; do not retain it in the UC handler.
			c.proposedBlock = nil
			c.certRequestTime.Store(0)
		}
		c.logger.WithContext(ctx).Error("Failed to send certification request",
			"blockNumber", block.Index.String(),
			"error", err.Error())
		metrics.BFTErrorsTotal.Inc()
		return fmt.Errorf("failed to send certification request: %w", err)
	}

	c.logger.WithContext(ctx).Info("Certification request completed",
		"blockNumber", block.Index.String())
	return nil
}

func (c *BFTClientImpl) waitForLatestUC(ctx context.Context) (*types.UnicityCertificate, error) {
	if luc := c.luc.Load(); luc != nil {
		return luc, nil
	}
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
			if luc := c.luc.Load(); luc != nil {
				return luc, nil
			}
		}
	}
}

func (c *BFTClientImpl) ensureInitialized(ctx context.Context) error {
	if c.status.Load() == normal {
		return nil
	}

	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if c.status.Load() == normal {
				return nil
			}
		}
	}
}

// WaitForInitialized blocks until the BFT client has received its first UC and is ready.
// This should be called after Start() and before attempting any certification requests.
func (c *BFTClientImpl) WaitForInitialized(ctx context.Context) error {
	if c.status.Load() == normal {
		return nil
	}

	c.logger.WithContext(ctx).Info("Waiting for BFT client initialization (first UC from root chain)")

	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			if ctx.Err() == context.DeadlineExceeded {
				return fmt.Errorf("timeout waiting for BFT client initialization - no UC received from root chain within 30s")
			}
			return ctx.Err()
		case <-ticker.C:
			if c.status.Load() == normal {
				c.logger.WithContext(ctx).Info("BFT client initialized successfully")
				return nil
			}
		}
	}
}

// mergePeerIDs appends the IDs of b that are not in a.
func mergePeerIDs(a, b peer.IDSlice) peer.IDSlice {
	out := append(peer.IDSlice(nil), a...)
	for _, id := range b {
		if !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out
}
