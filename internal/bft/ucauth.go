package bft

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/unicitynetwork/aggregator-go/internal/storage/interfaces"

	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/aggregator-go/internal/proofmaterial"
)

// ucAuthenticator is the single boundary where unicity certificates received from
// the root chain become trusted. It binds what native UC.Verify does not:
//
//   - the configured network (the seal and the resolved trust base);
//   - the EXACT root epoch of the seal (the resolved trust base must be of the epoch the
//     seal names: a store/REST answer for another epoch is refused);
//   - a seal round at or after the start of that epoch;
//
// before the quorum signatures count, and rejects malformed nested shapes (null
// partition path elements) before any native path evaluation. Successful complete-seal
// authentications are memoized per (seal bytes, authority content) so the UC itself and
// its partition view share one quorum check.
type ucAuthenticator struct {
	network types.NetworkID
	store   TrustBaseStore
	// hist, when set, is the signed trust-base history (record version 2) and replaces store: authorities are its held entries and nothing is fetched
	// on the message path (the catch-up worker extends the history)
	hist AuthorityHistory
	// shardConfHash is the configuration hash this shard's certificates must commit to (nil:
	// unchecked, tests only): a certificate that commits to another configuration is not this
	// shard's.
	shardConfHash []byte
	// follow, when set, holds the configurations of the shard this authenticator knows (shardconf.go): a certificate that commits to any of
	// them is checked against the one that applied to it, and an authentic one that commits to an unknown hash queues its resolution.
	// shardConfHash is then the published (newest accepted) configuration. Both are guarded by confMu.
	confMu sync.RWMutex
	follow *shardConfFollower

	mu    sync.Mutex
	known map[[sha256.Size]byte]struct{}
	// authorities caches the admitted trust base of an epoch with its content digest. Admitted
	// trust bases are immutable (the store refuses to replace them), so a validated entry never
	// goes stale; only positive results are cached.
	authorities map[uint64]*authorityEntry
	// ends caches KNOWN epoch ends (epoch -> start round of the next epoch). A known boundary
	// never changes either. An unknown boundary is NEVER cached beyond one operation: history
	// may be admitted at any time (also by another node sharing the store), and the retirement
	// check must see it on the next certificate.
	ends map[uint64]uint64

	// counters of the work done, the hardware-independent metrics of the cost model
	authorityLoads atomic.Int64 // trust base store reads
	historyLookups atomic.Int64 // next-epoch history reads
	sealEncodes    atomic.Int64 // complete seal encodings + digests
	quorumChecks   atomic.Int64 // native seal verifications
}

type authorityEntry struct {
	tb     types.RootTrustBase
	digest [sha256.Size]byte
}

// AuthorityHistory is the local view of the signed trust-base history: the held entry of an epoch, never fetched. An unknown epoch is (nil, false, nil).
type AuthorityHistory interface {
	GetAdmittedAuthority(ctx context.Context, epoch uint64) (types.RootTrustBase, bool, error)
}

// authorityDigest identifies the authority content of a trust base for the memo of authenticated seals: the V1 hash, or the V2 EntryID (the hash of the
// unsigned entry, so another valid witness of the same entry is the same authority).
func authorityDigest(tb types.RootTrustBase) ([sha256.Size]byte, error) {
	var d [sha256.Size]byte
	switch t := tb.(type) {
	case *types.RootTrustBaseV1:
		h, err := t.Hash(crypto.SHA256)
		if err != nil {
			return d, err
		}
		copy(d[:], h)
	case *types.RootTrustBaseV2:
		id, err := t.EntryID()
		if err != nil {
			return d, err
		}
		d = id
	default:
		return d, fmt.Errorf("unsupported trust base type %T", tb)
	}
	return d, nil
}

const (
	maxAuthenticatedSeals = 256
	maxCachedEpochs       = 64
)

func newUCAuthenticator(network types.NetworkID, store TrustBaseStore) *ucAuthenticator {
	return &ucAuthenticator{
		network: network, store: store, known: map[[sha256.Size]byte]struct{}{},
		authorities: map[uint64]*authorityEntry{}, ends: map[uint64]uint64{},
	}
}

// withShardConfHash pins the configuration hash the certificates of this shard must commit to.
func (a *ucAuthenticator) withShardConfHash(h []byte) *ucAuthenticator {
	a.confMu.Lock()
	defer a.confMu.Unlock()
	a.shardConfHash = bytes.Clone(h)
	a.follow = nil
	return a
}

// currentConfHash is the published configuration hash (nil: unchecked).
func (a *ucAuthenticator) currentConfHash() []byte {
	a.confMu.RLock()
	defer a.confMu.RUnlock()
	return a.shardConfHash
}

// setPublishedConfHash moves the published configuration hash (the live configuration an accepted certificate commits to).
func (a *ucAuthenticator) setPublishedConfHash(h []byte) {
	a.confMu.Lock()
	a.shardConfHash = bytes.Clone(h)
	a.confMu.Unlock()
}

// knownConfHash reports whether h is a configuration hash this authenticator accepts for its shard.
func (a *ucAuthenticator) knownConfHash(h []byte) bool {
	if a.follow != nil {
		return a.follow.isKnown(a.follow.ours, h)
	}
	cur := a.currentConfHash()
	return cur != nil && bytes.Equal(cur, h)
}

// withShardConfFollower makes the authenticator follow the shard's configuration; h is the hash of the configuration it starts from.
func (a *ucAuthenticator) withShardConfFollower(f *shardConfFollower, h []byte) *ucAuthenticator {
	a.withShardConfHash(h)
	a.confMu.Lock()
	a.follow = f
	a.confMu.Unlock()
	return a
}

// newHistoryAuthenticator authenticates under the signed trust-base history.
func newHistoryAuthenticator(network types.NetworkID, hist AuthorityHistory) *ucAuthenticator {
	a := newUCAuthenticator(network, nil)
	a.hist = hist
	return a
}

// ErrEpochNotAdmitted: the epoch is not in the locally admitted trust base history (yet). It is not
// "invalid": the certificate is dropped and the single catch-up worker extends the history.
var ErrEpochNotAdmitted = errors.New("root epoch is not admitted yet")

// authority resolves the trust base of exactly the requested epoch of the configured network,
// from the cache once it has been validated. With localOnly the history is read from the local
// store only (never the BFT node): used on the per-message intake path.
func (a *ucAuthenticator) authority(ctx context.Context, epoch uint64, localOnly bool) (*authorityEntry, error) {
	a.mu.Lock()
	e := a.authorities[epoch]
	a.mu.Unlock()
	if e != nil {
		return e, nil
	}
	a.authorityLoads.Add(1)
	var tb types.RootTrustBase
	var err error
	if a.hist != nil {
		var known bool
		tb, known, err = a.hist.GetAdmittedAuthority(ctx, epoch)
		if err == nil && !known {
			return nil, fmt.Errorf("%w: epoch %d", ErrEpochNotAdmitted, epoch)
		}
	} else if h, ok := a.store.(AdmittedTrustBases); ok && localOnly {
		var v1 *types.RootTrustBaseV1
		var known bool
		v1, known, err = h.GetAdmitted(ctx, epoch)
		if err == nil && !known {
			return nil, fmt.Errorf("%w: epoch %d", ErrEpochNotAdmitted, epoch)
		}
		if v1 != nil {
			tb = v1
		}
	} else {
		var v1 *types.RootTrustBaseV1
		v1, err = a.store.GetByEpoch(ctx, epoch)
		if v1 != nil {
			tb = v1
		}
	}
	if err != nil {
		return nil, fmt.Errorf("failed to load trust base for epoch %d: %w", epoch, err)
	}
	if tb == nil {
		return nil, fmt.Errorf("no trust base for epoch %d", epoch)
	}
	if tb.GetEpoch() != epoch {
		return nil, fmt.Errorf("trust base of epoch %d returned for requested epoch %d", tb.GetEpoch(), epoch)
	}
	if tb.GetNetworkID() != a.network {
		return nil, fmt.Errorf("trust base of epoch %d is of network %d, configured network is %d", epoch, tb.GetNetworkID(), a.network)
	}
	digest, err := authorityDigest(tb)
	if err != nil {
		return nil, fmt.Errorf("hashing trust base: %w", err)
	}
	e = &authorityEntry{tb: tb, digest: digest}
	a.mu.Lock()
	if len(a.authorities) >= maxCachedEpochs {
		clear(a.authorities)
	}
	a.authorities[epoch] = e
	a.mu.Unlock()
	return e, nil
}

// trustBase resolves the trust base of exactly the requested epoch of the configured network.
func (a *ucAuthenticator) trustBase(ctx context.Context, epoch uint64) (types.RootTrustBase, error) {
	e, err := a.authority(ctx, epoch, false)
	if err != nil {
		return nil, err
	}
	return e.tb, nil
}

// authOp is the scope of one intake operation (one received response: its UC and its
// partition view). It holds a snapshot of the authority and history it resolved, so that
// the UC and the view do not resolve them (or encode the same seal) twice. It must not
// outlive the operation: the history snapshot is consistent only for it.
type authOp struct {
	a   *ucAuthenticator
	ctx context.Context
	// localOnly: authorities come from the local admitted history only (the intake path)
	localOnly bool
	epochs    map[uint64]*opEpoch
	seals     map[*types.UnicitySeal]error
	// confHints are shard epochs an authenticated record names for the shard's configuration (the technical record's epoch): where
	// the resolution of an unknown configuration hash looks first
	confHints []uint64
	// deferred is the response this operation verifies: when its configuration is unknown it is registered with the resolution and handed
	// back to the message loop once it resolves
	deferred any
}

type opEpoch struct {
	auth      *authorityEntry
	err       error
	nextKnown bool
	next      uint64
	histErr   error
}

// begin starts an intake operation.
func (a *ucAuthenticator) begin(ctx context.Context) *authOp {
	return &authOp{a: a, ctx: ctx, epochs: map[uint64]*opEpoch{}, seals: map[*types.UnicitySeal]error{}}
}

// beginIntake starts an intake operation for a received, still untrusted message: it never asks
// the BFT node for history.
func (a *ucAuthenticator) beginIntake(ctx context.Context) *authOp {
	op := a.begin(ctx)
	op.localOnly = true
	return op
}

// epoch resolves the authority and the known end of the epoch once per operation.
func (o *authOp) epoch(epoch uint64) *opEpoch {
	if e, ok := o.epochs[epoch]; ok {
		return e
	}
	e := &opEpoch{}
	o.epochs[epoch] = e
	e.auth, e.err = o.a.authority(o.ctx, epoch, o.localOnly)
	if e.err != nil {
		return e
	}
	e.next, e.nextKnown, e.histErr = o.a.epochEnd(o.ctx, epoch)
	return e
}

// validateUCShape rejects certificates with missing parts or null path elements, which the
// native verification would dereference.
func validateUCShape(uc *types.UnicityCertificate) error {
	switch {
	case uc == nil:
		return types.ErrUnicityCertificateIsNil
	case uc.InputRecord == nil:
		return types.ErrInputRecordIsNil
	case uc.UnicitySeal == nil:
		return types.ErrUnicitySealIsNil
	case uc.UnicityTreeCertificate == nil:
		return types.ErrUnicityTreeCertificateIsNil
	}
	for i, step := range uc.UnicityTreeCertificate.HashSteps {
		if step == nil {
			return fmt.Errorf("unicity tree certificate hash step %d is null", i)
		}
	}
	return nil
}

// verifyUC authenticates the certificate of the shard in a one-call operation.
func (a *ucAuthenticator) verifyUC(ctx context.Context, uc *types.UnicityCertificate, partition types.PartitionID, shard types.ShardID) error {
	return a.begin(ctx).verifyUC(uc, partition, shard)
}

// verifyUC authenticates the certificate of the shard.
func (o *authOp) verifyUC(uc *types.UnicityCertificate, partition types.PartitionID, shard types.ShardID) error {
	a := o.a
	if err := validateUCShape(uc); err != nil {
		return fmt.Errorf("malformed unicity certificate: %w", err)
	}
	// the configuration the certificate must commit to: a known one of the shard (the one that applied to it), else the published one; a
	// hash that is none of them is judged by the seal first and then queued for resolution, never accepted on its own say
	pin, unknown := a.currentConfHash(), false
	if a.follow != nil {
		if a.knownConfHash(uc.ShardConfHash) {
			pin = uc.ShardConfHash
		} else if pin != nil {
			pin, unknown = nil, true
		}
	}
	if err := o.verifyUCPinned(uc, partition, shard, pin); err != nil {
		return err
	}
	if unknown {
		hints := append([]uint64(nil), o.confHints...)
		if ir := uc.InputRecord; ir != nil {
			hints = append(hints, ir.Epoch+1, ir.Epoch)
		}
		deferred := o.deferredResponse()
		switch a.follow.request(a.follow.ours, uc.ShardConfHash, hints, deferred) {
		case confKnown:
			return nil // resolved in the meantime: the certificate verifies against the configuration it commits to
		case confRefused:
			return fmt.Errorf("%w: the certificate commits to configuration %X", ErrShardConfBusy, uc.ShardConfHash)
		}
		return fmt.Errorf("%w: the certificate commits to configuration %X", ErrShardConfPending, uc.ShardConfHash)
	}
	return nil
}

// verifyUCPinned authenticates the certificate of the shard; pin, when not nil, is the configuration hash it must commit to.
func (o *authOp) verifyUCPinned(uc *types.UnicityCertificate, partition types.PartitionID, shard types.ShardID, pin []byte) error {
	a := o.a
	if uc.UnicitySeal == nil {
		return errors.New("unicity certificate has no seal")
	}
	if uc.UnicitySeal.NetworkID != a.network {
		return fmt.Errorf("unicity seal is of network %d, configured network is %d", uc.UnicitySeal.NetworkID, a.network)
	}
	if err := uc.IsValid(partition, shard, pin); err != nil {
		return fmt.Errorf("invalid unicity certificate: %w", err)
	}
	shardRoot, err := uc.ShardTreeCertificate.ComputeCertificateHash(uc.InputRecord, uc.TRHash, uc.ShardConfHash, crypto.SHA256)
	if err != nil {
		return err
	}
	root, err := uc.UnicityTreeCertificate.EvalAuthPath(shardRoot, crypto.SHA256)
	if err != nil {
		return fmt.Errorf("evaluating unicity tree certificate: %w", err)
	}
	if string(root) != string(uc.UnicitySeal.Hash) {
		return fmt.Errorf("unicity seal hash %X does not match with the root hash of the unicity tree %X", uc.UnicitySeal.Hash, root)
	}
	return o.verifySeal(uc.UnicitySeal)
}

// deferredResponse is the response to register with a lookup: its optional sidecar is validated first (against the seal, pins aside) and left
// out when it does not validate, so the replay carries only a view that was usable.
func (o *authOp) deferredResponse() any {
	cr, ok := o.deferred.(*certification.CertificationResponse)
	if !ok || cr == nil || len(cr.PartitionView) == 0 {
		return o.deferred
	}
	if _, _, err := proofmaterial.ValidateView(cr.PartitionView, &cr.UC, o.sealVerifier(), nil); err == nil {
		return cr
	}
	plain := *cr
	plain.PartitionView = nil
	return &plain
}

// AdmittedTrustBases is the optional lookup of trust bases already admitted to the local
// history. It must never fetch: an unknown epoch is (nil, false, nil).
type AdmittedTrustBases interface {
	GetAdmitted(ctx context.Context, epoch uint64) (*types.RootTrustBaseV1, bool, error)
}

// epochEnd returns the start round of the epoch following "epoch" if that trust base
// is already admitted locally. Retired authority may not certify at or after it. An unknown
// future boundary is not an error (nothing proves freshness without it, as for ordinary UCs).
// Known boundaries are cached for good; unknown ones are looked up again by every operation.
func (a *ucAuthenticator) epochEnd(ctx context.Context, epoch uint64) (uint64, bool, error) {
	a.mu.Lock()
	next, ok := a.ends[epoch]
	a.mu.Unlock()
	if ok {
		return next, true, nil
	}
	next, known, err := a.nextEpochStart(ctx, epoch)
	if err != nil || !known {
		return 0, false, err
	}
	a.mu.Lock()
	if len(a.ends) >= maxCachedEpochs {
		clear(a.ends)
	}
	a.ends[epoch] = next
	a.mu.Unlock()
	return next, true, nil
}

func (a *ucAuthenticator) nextEpochStart(ctx context.Context, epoch uint64) (uint64, bool, error) {
	a.historyLookups.Add(1)
	var next types.RootTrustBase
	if a.hist != nil {
		tb, known, err := a.hist.GetAdmittedAuthority(ctx, epoch+1)
		if err != nil {
			return 0, false, err
		}
		if !known {
			return 0, false, nil
		}
		next = tb
	} else if h, ok := a.store.(AdmittedTrustBases); ok {
		tb, known, err := h.GetAdmitted(ctx, epoch+1)
		if err != nil {
			return 0, false, err
		}
		if !known {
			return 0, false, nil
		}
		if tb != nil {
			next = tb
		}
	} else {
		tb, err := a.store.GetByEpoch(ctx, epoch+1)
		if err != nil {
			if errors.Is(err, interfaces.ErrTrustBaseNotFound) {
				return 0, false, nil
			}
			return 0, false, fmt.Errorf("failed to load trust base for epoch %d: %w", epoch+1, err)
		}
		if tb != nil {
			next = tb
		}
	}
	if next == nil {
		return 0, false, nil
	}
	if next.GetEpoch() != epoch+1 || next.GetNetworkID() != a.network {
		return 0, false, fmt.Errorf("history entry for epoch %d is of epoch %d, network %d", epoch+1, next.GetEpoch(), next.GetNetworkID())
	}
	return next.GetEpochStart(), true, nil
}

// verifySeal authenticates the complete seal in a one-call operation.
func (a *ucAuthenticator) verifySeal(ctx context.Context, seal *types.UnicitySeal) error {
	return a.begin(ctx).verifySeal(seal)
}

// verifySeal authenticates the complete seal under the trust base of its own epoch, inside
// the interval of that epoch: the known end boundary is checked on EVERY authentication
// (against the operation's snapshot of the history), before any memoized verdict is used,
// so history learned later retires cached seals. The same seal object is judged once per
// operation.
func (o *authOp) verifySeal(seal *types.UnicitySeal) error {
	if seal == nil {
		return types.ErrUnicitySealIsNil
	}
	if err, ok := o.seals[seal]; ok {
		return err
	}
	err := o.verifySealUncached(seal)
	o.seals[seal] = err
	return err
}

func (o *authOp) verifySealUncached(seal *types.UnicitySeal) error {
	a := o.a
	ep := o.epoch(seal.Epoch)
	if ep.err != nil {
		return ep.err
	}
	if ep.histErr != nil {
		return ep.histErr
	}
	if ep.nextKnown && seal.RootChainRoundNumber >= ep.next {
		return fmt.Errorf("seal round %d is at or after the start of the next epoch %d (round %d): epoch %d authority has retired",
			seal.RootChainRoundNumber, seal.Epoch+1, ep.next, seal.Epoch)
	}
	a.sealEncodes.Add(1)
	sealBytes, err := seal.MarshalCBOR()
	if err != nil {
		return fmt.Errorf("encoding unicity seal: %w", err)
	}
	h := sha256.New()
	h.Write(ep.auth.digest[:])
	h.Write(sealBytes)
	var key [sha256.Size]byte
	copy(key[:], h.Sum(nil))
	a.mu.Lock()
	_, ok := a.known[key]
	a.mu.Unlock()
	if ok {
		return nil
	}
	// network, exact epoch, round >= epoch start, quorum
	a.quorumChecks.Add(1)
	if err := types.TrustBaseSealVerifier(ep.auth.tb).VerifySeal(seal); err != nil {
		return err
	}
	a.mu.Lock()
	if len(a.known) >= maxAuthenticatedSeals {
		clear(a.known)
	}
	a.known[key] = struct{}{}
	a.mu.Unlock()
	return nil
}

// sealVerifier is the types.SealVerifier of a one-call operation bound to a request context.
func (a *ucAuthenticator) sealVerifier(ctx context.Context) types.SealVerifier {
	return a.begin(ctx).sealVerifier()
}

// sealVerifier is the types.SealVerifier of the operation.
func (o *authOp) sealVerifier() types.SealVerifier {
	return sealVerifierFunc(o.verifySeal)
}

type sealVerifierFunc func(*types.UnicitySeal) error

func (f sealVerifierFunc) VerifySeal(s *types.UnicitySeal) error { return f(s) }

var errNoAuthenticator = errors.New("unicity certificate authenticator is not configured")
