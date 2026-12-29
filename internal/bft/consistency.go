package bft

import (
	"encoding/binary"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	cryptobft "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
)

// ConsistencyProof lives only with the proposal and its signed request.
type ConsistencyProof struct {
	Mode  ProofMode
	Bytes []byte
	Count uint64
}

// ProofLimit reserves the actual request headers and the secp256k1 signature.
// The empty byte string already contributes one byte to the encoded header.
func (c *BFTClientImpl) ProofLimit(round, referenceTime uint64, root []byte, count uint64) (int, error) {
	ir, err := c.buildCertificationInputRecord(c.luc.Load(), root, round, referenceTime)
	if err != nil {
		return 0, err
	}
	peer := c.Peer()
	if peer == nil {
		return 0, fmt.Errorf("BFT client network is not initialized")
	}
	req := certification.BlockCertificationRequest{
		PartitionID: c.partitionID, ShardID: c.shardID, NodeID: peer.ID().String(),
		InputRecord: ir, BlockSize: count, ZkProof: []byte{}, Signature: make([]byte, 65),
	}
	header, err := types.Cbor.Marshal(&req)
	if err != nil {
		return 0, err
	}
	// A byte string near the frame limit has a five-byte CBOR length.
	return certification.MaxBlockCertificationRequestFrame - len(header) - 4, nil
}

func (c *BFTClientImpl) checkProofMode(req *certification.BlockCertificationRequest, proof ConsistencyProof) error {
	mode := c.ProofMode()
	if mode.Enabled != (proof.Bytes != nil) || (mode.Enabled && (mode != proof.Mode || req.InputRecord.Epoch != mode.Epoch)) {
		return fmt.Errorf("%w: consistency proof mode changed", ErrStaleCertificationRound)
	}
	return nil
}

func (c *BFTClientImpl) signRequest(req *certification.BlockCertificationRequest, signer cryptobft.Signer, proof ConsistencyProof) error {
	if err := c.checkProofMode(req, proof); err != nil {
		return err
	}
	if proof.Bytes == nil {
		return req.Sign(signer)
	}
	if len(proof.Bytes) < 4 || uint64(binary.BigEndian.Uint32(proof.Bytes)) != proof.Count {
		return fmt.Errorf("invalid consistency proof batch size")
	}
	req.ZkProof = proof.Bytes
	req.BlockSize = proof.Count
	if err := req.Sign(signer); err != nil {
		return err
	}
	raw, err := types.Cbor.Marshal(req)
	if err != nil {
		return err
	}
	if len(raw) > certification.MaxBlockCertificationRequestFrame {
		return fmt.Errorf("signed certification request exceeds frame limit")
	}
	return nil
}
