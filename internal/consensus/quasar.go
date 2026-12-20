// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

// Package consensus provides a Quasar consensus adapter for pubsub.
//
// Quasar uses two independent cryptographic layers (BLS-12-381 + FIPS 204
// ML-DSA-65), each verified on every vote. All inter-node communication uses
// Pure-PQ mTLS ZAP (ML-KEM-1024 + ML-DSA-65) on port 9223.
package consensus

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"lux.network/consensus/protocol/quasar"
	"lux.network/crypto/bls"
	"lux.network/crypto/mldsa"
	"lux.network/zap"

	"hanzo.ai/pubsub/internal/store"
	"hanzo.ai/pubsub/quasarha"
)

// Type aliases to the upstream consensus quasar primitives.
type (
	QuasarConsensus = quasar.Quasar
	QuasarSignature = quasar.QuasarSig
)

// maxPendingOps caps the pending map size to prevent OOM from proposal spam.
const maxPendingOps = 65536

// ZAP opcodes for consensus P2P messages (0x20 range).
const (
	OpPropose     uint16 = 0x20 // broadcast pending op for signing
	OpVote        uint16 = 0x21 // QuasarSignature (BLS + ML-DSA-65) back to proposer
	OpFinalized   uint16 = 0x22 // announce PQ finality to all peers
	OpSyncReq     uint16 = 0x23 // request missed finalized ops
	OpSyncResp    uint16 = 0x24 // return finalized ops
	OpAnnounceKey uint16 = 0x25 // announce validator BLS + ML-DSA-65 public keys with PoP
)

// ZAP field offsets for consensus messages.
// Each text/bytes field occupies an 8-byte header slot (offset+len), uint64 occupies 8 bytes.
const (
	fldHash        = 0  // text: quantum hash
	fldOpJSON      = 8  // bytes: JSON-encoded Op / sync payload
	fldValidatorID = 16 // text: validator ID
	fldSigBLS      = 24 // bytes: BLS-12-381 signature
	fldSigMLDSA    = 32 // bytes: FIPS 204 ML-DSA-65 signature
	fldHeight      = 40 // uint64: finalized height
	fldSinceHeight = 48 // uint64: sync from height

	// OpAnnounceKey fields
	fldKeyValidatorID = 0  // text: validator ID
	fldKeyPubBLS      = 8  // bytes: compressed BLS-12-381 public key
	fldKeyPubMLDSA    = 16 // bytes: FIPS 204 ML-DSA-65 public key
	fldKeyPopBLS      = 24 // bytes: BLS PoP signature over popMessage(validatorID)
	fldKeyPopMLDSA    = 32 // bytes: ML-DSA-65 PoP signature over popMessage(validatorID)

	proposalSize = 24
	voteSize     = 48
	finalizedSz  = 56
	syncReqSz    = 56
	syncRespSz   = 16
	keyAnnounceS = 40
)

// Store key prefixes for consensus state persistence.
var (
	storeKeyHeight = []byte("quasar:height")
	storeKeyPrefix = []byte("quasar:finalized:")
)

// Op represents a stream operation submitted for PQ consensus.
type Op struct {
	Type      OpType `json:"type"`
	Stream    string `json:"stream"`
	Subject   string `json:"subject,omitempty"`
	Payload   []byte `json:"payload,omitempty"`
	Timestamp int64  `json:"ts"` // set automatically on submit
}

// OpType identifies the kind of stream operation.
type OpType uint8

const (
	OpStreamCreate OpType = iota + 1
	OpStreamDelete
	OpMessagePublish
	OpStreamCheckpoint
)

// FinalizedOp is an operation that achieved PQ finality.
type FinalizedOp struct {
	Hash        string `json:"hash"`
	Height      uint64 `json:"height"`
	FinalizedAt int64  `json:"finalized_at"`
}

// Status reports the current state of the Quasar consensus layer.
type Status struct {
	Enabled    bool     `json:"enabled"`
	Height     uint64   `json:"height"`
	Pending    int      `json:"pending"`
	Finalized  int      `json:"finalized"`
	Validators int      `json:"validators"`
	Threshold  int      `json:"threshold"`
	Peers      []string `json:"peers"`
	NodeID     string   `json:"node_id"`
	PQmTLS     bool     `json:"pq_mtls"`
	Crypto     string   `json:"crypto"`
}

// pendingOp tracks an operation awaiting threshold signatures.
type pendingOp struct {
	Op        Op
	Hash      string
	Height    uint64
	Sigs      map[string]*QuasarSignature
	CreatedAt time.Time
}

// Quasar wraps the Lux consensus signer for pubsub stream operations.
// All P2P communication uses ZAP (with Pure-PQ mTLS when configured).
type Quasar struct {
	mu     sync.RWMutex
	signer *QuasarConsensus
	ctx    context.Context
	cancel context.CancelFunc

	// ZAP transport for inter-node consensus
	node        *zap.Node
	validatorID string
	zapPort     int
	zapPeers    []string
	pqMTLS      bool
	localIPs    map[string]bool
	logger      *slog.Logger

	// Real BLS-12-381 + FIPS 204 ML-DSA-65 validator keypairs & peer pubkeys.
	localBLS     *bls.SecretKey
	localMLDSA   *mldsa.PrivateKey
	allowedVals  map[string]bool
	blsPubKeys   map[string]*bls.PublicKey
	mldsaPubKeys map[string]*mldsa.PublicKey

	// peerValidators maps ZAP peer node ID → validator ID (identity binding).
	peerValidators map[string]string

	// store persists consensus state across restarts. nil = in-memory only.
	store *store.Store

	pending   map[string]*pendingOp
	finalized map[string]*FinalizedOp
	height    uint64
	maxKeep   int
}

// Config configures the Quasar consensus adapter.
type Config struct {
	Threshold    int
	ValidatorIDs []string
	ValidatorID  string
	MaxFinalized int

	// ZAP transport
	ZAPPort     int
	ZAPAddr     string
	ZAPPeers    []string
	ZAPDiscover bool
	ZAPTLS      *tls.Config

	// Store enables consensus state persistence.
	Store *store.Store

	Logger *slog.Logger
}

// New creates a new Quasar consensus adapter with ZAP transport.
func New(cfg Config) (*Quasar, error) {
	if cfg.Threshold < 1 {
		return nil, fmt.Errorf("quasar: threshold must be >= 1")
	}
	if cfg.MaxFinalized <= 0 {
		cfg.MaxFinalized = 4096
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.ZAPPort < 0 {
		cfg.ZAPPort = 0
	}

	// Production BFT consensus requires threshold >= 2 (NewQuasar). A threshold
	// of 1 is a single-node/dev topology, which upstream exposes via NewTestQuasar.
	newSigner := quasar.NewQuasar
	if cfg.Threshold < 2 {
		newSigner = quasar.NewTestQuasar
	}
	signer, err := newSigner(cfg.Threshold)
	if err != nil {
		return nil, fmt.Errorf("quasar: init signer: %w", err)
	}

	allowedVals := make(map[string]bool, len(cfg.ValidatorIDs))
	for _, id := range cfg.ValidatorIDs {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, err := signer.AddValidator(id, 1); err != nil {
			return nil, fmt.Errorf("quasar: add validator %s: %w", id, err)
		}
		allowedVals[id] = true
	}

	validatorID := strings.TrimSpace(cfg.ValidatorID)
	if validatorID == "" {
		validatorID = fmt.Sprintf("validator-%d", time.Now().UnixNano()%100000)
	}
	if len(allowedVals) == 0 {
		if _, err := signer.AddValidator(validatorID, 1); err != nil {
			return nil, fmt.Errorf("quasar: add self validator %s: %w", validatorID, err)
		}
		allowedVals[validatorID] = true
	} else if !allowedVals[validatorID] {
		if _, err := signer.AddValidator(validatorID, 1); err != nil {
			return nil, fmt.Errorf("quasar: add self validator %s: %w", validatorID, err)
		}
		allowedVals[validatorID] = true
	}

	localBLS, localMLDSA, err := loadOrGenerateKeys(cfg.Store, validatorID)
	if err != nil {
		return nil, fmt.Errorf("quasar: init validator keys: %w", err)
	}

	zapTLS := cfg.ZAPTLS
	if zapTLS != nil {
		zapTLS = quasarha.PurePQTLSConfig(zapTLS)
	}

	node := zap.NewNode(zap.NodeConfig{
		NodeID:      "quasar-" + validatorID,
		ServiceType: "_pubsub-quasar._tcp",
		Port:        cfg.ZAPPort,
		Address:     cfg.ZAPAddr,
		Logger:      cfg.Logger,
		NoDiscovery: !cfg.ZAPDiscover,
		TLS:         zapTLS,
	})

	peersCopy := make([]string, 0, len(cfg.ZAPPeers))
	for _, p := range cfg.ZAPPeers {
		if p = strings.TrimSpace(p); p != "" {
			peersCopy = append(peersCopy, p)
		}
	}

	q := &Quasar{
		signer:         signer,
		node:           node,
		validatorID:    validatorID,
		zapPort:        cfg.ZAPPort,
		zapPeers:       peersCopy,
		pqMTLS:         cfg.ZAPTLS != nil,
		localIPs:       collectLocalIPs(),
		logger:         cfg.Logger,
		localBLS:       localBLS,
		localMLDSA:     localMLDSA,
		allowedVals:    allowedVals,
		blsPubKeys:     map[string]*bls.PublicKey{validatorID: localBLS.PublicKey()},
		mldsaPubKeys:   map[string]*mldsa.PublicKey{validatorID: localMLDSA.PublicKey},
		peerValidators: make(map[string]string),
		store:          cfg.Store,
		pending:        make(map[string]*pendingOp),
		finalized:      make(map[string]*FinalizedOp),
		maxKeep:        cfg.MaxFinalized,
	}

	node.Handle(OpPropose, q.handleProposal)
	node.Handle(OpVote, q.handleVote)
	node.Handle(OpFinalized, q.handleFinalized)
	node.Handle(OpSyncReq, q.handleSyncReq)
	node.Handle(OpSyncResp, q.handleSyncResp)
	node.Handle(OpAnnounceKey, q.handleAnnounceKey)

	// Restore persisted state if store is available
	q.restoreState()

	return q, nil
}

// Start begins the ZAP consensus transport and background routines.
func (q *Quasar) Start(ctx context.Context) error {
	q.mu.Lock()
	defer q.mu.Unlock()

	q.ctx, q.cancel = context.WithCancel(ctx)

	if err := q.node.Start(); err != nil {
		return fmt.Errorf("quasar: zap start: %w", err)
	}
	q.logger.Info("quasar ZAP consensus started",
		"node_id", q.node.NodeID(),
		"validator", q.validatorID,
		"port", q.zapPort,
		"pq_mtls", q.pqMTLS,
		"validators", q.signer.GetActiveValidatorCount(),
		"threshold", q.signer.GetThreshold())

	go q.evictionLoop(q.ctx)
	if len(q.zapPeers) > 0 {
		go q.peerMaintenanceLoop(q.ctx)
	}
	return nil
}

// ConnectPeer adds a static peer by address (host:port) and announces keys.
func (q *Quasar) ConnectPeer(addr string) error {
	peerID, err := q.node.ConnectDirectID(addr)
	if err != nil {
		return err
	}
	if peerID != "" && peerID != q.node.NodeID() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		q.announceKeyToPeer(ctx, peerID)
		q.requestSyncFromPeer(ctx, peerID)
	}
	return nil
}

// Stop shuts down the ZAP transport and persists state.
func (q *Quasar) Stop() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.persistState()
	if q.cancel != nil {
		q.cancel()
	}
	q.node.Stop()
}

// Submit submits a stream operation for PQ consensus.
func (q *Quasar) Submit(ctx context.Context, op Op) (string, error) {
	if op.Timestamp == 0 {
		op.Timestamp = time.Now().UnixNano()
	}
	data, err := json.Marshal(op)
	if err != nil {
		return "", fmt.Errorf("quasar: marshal op: %w", err)
	}

	hash := sha256.Sum256(data)
	hashHex := hex.EncodeToString(hash[:])

	q.mu.Lock()
	if _, ok := q.finalized[hashHex]; ok {
		q.mu.Unlock()
		return hashHex, nil
	}
	if _, ok := q.pending[hashHex]; ok {
		q.mu.Unlock()
		return hashHex, nil
	}
	if len(q.pending) >= maxPendingOps {
		q.mu.Unlock()
		return "", fmt.Errorf("quasar: pending queue full (%d)", maxPendingOps)
	}

	q.pending[hashHex] = &pendingOp{
		Op:        op,
		Hash:      hashHex,
		Height:    q.height + 1,
		Sigs:      make(map[string]*QuasarSignature),
		CreatedAt: time.Now(),
	}

	sig, signErr := q.signLocal(hash[:])
	if signErr == nil {
		q.addVoteLocked(hashHex, q.validatorID, sig)
	}
	q.mu.Unlock()

	q.broadcastProposal(ctx, hashHex, data)
	return hashHex, nil
}

// ReceiveVote records a validator's dual (BLS + ML-DSA-65) signature for a pending operation.
func (q *Quasar) ReceiveVote(hash string, validatorID string, sig *QuasarSignature) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.addVoteLocked(hash, validatorID, sig)
}

func (q *Quasar) addVoteLocked(hash string, validatorID string, sig *QuasarSignature) bool {
	if _, ok := q.finalized[hash]; ok {
		return false
	}
	p, ok := q.pending[hash]
	if !ok {
		return false
	}
	if sig == nil || validatorID == "" || !q.allowedVals[validatorID] {
		return false
	}

	hashBytes, err := hex.DecodeString(hash)
	if err != nil || len(hashBytes) == 0 {
		return false
	}
	if !q.verifyDualSigLocked(validatorID, hashBytes, sig) {
		return false
	}

	p.Sigs[validatorID] = sig

	if len(p.Sigs) >= q.signer.GetThreshold() {
		delete(q.pending, hash)
		q.height++
		fop := &FinalizedOp{
			Hash:        hash,
			Height:      q.height,
			FinalizedAt: time.Now().UnixNano(),
		}
		q.finalized[hash] = fop
		q.pruneFinalized()
		q.persistStateLocked()
		go q.broadcastFinalized(hash, q.height)
	}
	return true
}

// IsFinalized checks whether an operation has achieved PQ finality.
func (q *Quasar) IsFinalized(hash string) bool {
	q.mu.RLock()
	defer q.mu.RUnlock()
	_, ok := q.finalized[hash]
	return ok
}

// Status returns the current Quasar consensus status.
func (q *Quasar) Status() Status {
	q.mu.RLock()
	defer q.mu.RUnlock()
	peers := q.node.Peers()
	if peers == nil {
		peers = []string{}
	}
	return Status{
		Enabled:    true,
		Height:     q.height,
		Pending:    len(q.pending),
		Finalized:  len(q.finalized),
		Validators: q.signer.GetActiveValidatorCount(),
		Threshold:  q.signer.GetThreshold(),
		Peers:      peers,
		NodeID:     q.node.NodeID(),
		PQmTLS:     q.pqMTLS,
		Crypto:     "bls12381+mldsa65",
	}
}

// --- Dual BLS-12-381 + FIPS 204 ML-DSA-65 cryptography ---

func popMessage(validatorID string) []byte {
	return []byte("hanzo-pubsub-quasar-pop-v1:" + validatorID)
}

func (q *Quasar) signLocal(msg []byte) (*QuasarSignature, error) {
	blsSig, err := q.localBLS.Sign(msg)
	if err != nil {
		return nil, fmt.Errorf("bls sign: %w", err)
	}
	mldsaSig, err := q.localMLDSA.Sign(rand.Reader, msg, nil)
	if err != nil {
		return nil, fmt.Errorf("mldsa65 sign: %w", err)
	}
	return &QuasarSignature{
		BLS:         bls.SignatureToBytes(blsSig),
		MLDSA:       mldsaSig,
		ValidatorID: q.validatorID,
	}, nil
}

func (q *Quasar) verifyDualSigLocked(validatorID string, msg []byte, sig *QuasarSignature) bool {
	if len(sig.BLS) == 0 || len(sig.MLDSA) == 0 {
		return false
	}
	blsPK, ok := q.blsPubKeys[validatorID]
	if !ok || blsPK == nil {
		return false
	}
	mldsaPK, ok := q.mldsaPubKeys[validatorID]
	if !ok || mldsaPK == nil {
		return false
	}
	blsSig, err := bls.SignatureFromBytes(sig.BLS)
	if err != nil {
		return false
	}
	if !bls.Verify(blsPK, blsSig, msg) {
		return false
	}
	return mldsaPK.Verify(msg, sig.MLDSA, nil)
}

func loadOrGenerateKeys(st *store.Store, validatorID string) (*bls.SecretKey, *mldsa.PrivateKey, error) {
	blsKeyName := []byte("quasar:key:bls:" + validatorID)
	mldsaKeyName := []byte("quasar:key:mldsa:" + validatorID)

	if st != nil {
		bRaw, bErr := st.Get(blsKeyName)
		mRaw, mErr := st.Get(mldsaKeyName)
		if bErr == nil && mErr == nil {
			bSK, bParseErr := bls.SecretKeyFromBytes(bRaw)
			mSK, mParseErr := mldsa.PrivateKeyFromBytes(mldsa.MLDSA65, mRaw)
			if bParseErr == nil && mParseErr == nil {
				return bSK, mSK, nil
			}
		}
	}

	bSK, err := bls.NewSecretKey()
	if err != nil {
		return nil, nil, err
	}
	mSK, err := mldsa.GenerateKey(rand.Reader, mldsa.MLDSA65)
	if err != nil {
		return nil, nil, err
	}

	if st != nil {
		_ = st.Set(blsKeyName, bls.SecretKeyToBytes(bSK))
		_ = st.Set(mldsaKeyName, mSK.Bytes())
	}
	return bSK, mSK, nil
}

// --- State persistence ---

// persistState writes height to zapdb. Caller must hold q.mu or be in Stop().
func (q *Quasar) persistState() {
	if q.store == nil {
		return
	}
	q.persistStateLocked()
}

func (q *Quasar) persistStateLocked() {
	if q.store == nil {
		return
	}
	data, _ := json.Marshal(q.height)
	_ = q.store.Set(storeKeyHeight, data)
}

// restoreState loads persisted height from zapdb.
func (q *Quasar) restoreState() {
	if q.store == nil {
		return
	}
	data, err := q.store.Get(storeKeyHeight)
	if err != nil {
		return
	}
	var h uint64
	if json.Unmarshal(data, &h) == nil && h > q.height {
		q.height = h
		q.logger.Info("quasar: restored height from store", "height", h)
	}
}

// --- ZAP P2P transport ---

func (q *Quasar) buildAnnounceKeyMsg() (*zap.Message, error) {
	popMsg := popMessage(q.validatorID)
	popSig, err := q.signLocal(popMsg)
	if err != nil {
		return nil, err
	}
	blsPubBytes := bls.PublicKeyToCompressedBytes(q.localBLS.PublicKey())
	mldsaPubBytes := q.localMLDSA.PublicKey.Bytes()

	b := zap.NewBuilder(256 + len(blsPubBytes) + len(mldsaPubBytes) + len(popSig.BLS) + len(popSig.MLDSA))
	obj := b.StartObject(keyAnnounceS)
	obj.SetText(fldKeyValidatorID, q.validatorID)
	obj.SetBytes(fldKeyPubBLS, blsPubBytes)
	obj.SetBytes(fldKeyPubMLDSA, mldsaPubBytes)
	obj.SetBytes(fldKeyPopBLS, popSig.BLS)
	obj.SetBytes(fldKeyPopMLDSA, popSig.MLDSA)
	obj.FinishAsRoot()
	return zap.Parse(b.FinishWithFlags(OpAnnounceKey << 8))
}

func (q *Quasar) announceKeyToPeer(ctx context.Context, peerID string) {
	msg, err := q.buildAnnounceKeyMsg()
	if err != nil {
		return
	}
	if err := q.node.Send(ctx, peerID, msg); err != nil {
		q.logger.Debug("quasar: announce key failed", "peer", peerID, "error", err)
	}
}

func (q *Quasar) requestSyncFromPeer(ctx context.Context, peerID string) {
	q.mu.RLock()
	since := q.height
	q.mu.RUnlock()

	b := zap.NewBuilder(128)
	obj := b.StartObject(syncReqSz)
	obj.SetUint64(fldSinceHeight, since)
	obj.FinishAsRoot()
	msg, err := zap.Parse(b.FinishWithFlags(OpSyncReq << 8))
	if err != nil {
		return
	}
	_ = q.node.Send(ctx, peerID, msg)
}

func (q *Quasar) broadcastProposal(ctx context.Context, hash string, opJSON []byte) {
	b := zap.NewBuilder(256 + len(opJSON))
	obj := b.StartObject(proposalSize)
	obj.SetText(fldHash, hash)
	obj.SetBytes(fldOpJSON, opJSON)
	obj.FinishAsRoot()

	msg, err := zap.Parse(b.FinishWithFlags(OpPropose << 8))
	if err != nil {
		q.logger.Error("quasar: build proposal msg", "error", err)
		return
	}
	errs := q.node.Broadcast(ctx, msg)
	for peer, err := range errs {
		if err != nil {
			q.logger.Warn("quasar: proposal broadcast failed", "peer", peer, "error", err)
		}
	}
}

func (q *Quasar) broadcastFinalized(hash string, height uint64) {
	b := zap.NewBuilder(128)
	obj := b.StartObject(finalizedSz)
	obj.SetText(fldHash, hash)
	obj.SetUint64(fldHeight, height)
	obj.FinishAsRoot()

	msg, err := zap.Parse(b.FinishWithFlags(OpFinalized << 8))
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	q.node.Broadcast(ctx, msg)
}

func (q *Quasar) sendVote(ctx context.Context, peerID string, hash string, sig *QuasarSignature) {
	b := zap.NewBuilder(256 + len(sig.BLS) + len(sig.MLDSA))
	obj := b.StartObject(voteSize)
	obj.SetText(fldHash, hash)
	obj.SetText(fldValidatorID, q.validatorID)
	obj.SetBytes(fldSigBLS, sig.BLS)
	obj.SetBytes(fldSigMLDSA, sig.MLDSA)
	obj.FinishAsRoot()

	msg, err := zap.Parse(b.FinishWithFlags(OpVote << 8))
	if err != nil {
		return
	}
	if err := q.node.Send(ctx, peerID, msg); err != nil {
		q.logger.Warn("quasar: send vote failed", "peer", peerID, "error", err)
	}
}

// --- ZAP incoming handlers ---

// handleAnnounceKey registers a peer validator's BLS + ML-DSA-65 public keys
// after verifying both proof-of-possession signatures.
func (q *Quasar) handleAnnounceKey(ctx context.Context, from string, msg *zap.Message) (*zap.Message, error) {
	if from == q.node.NodeID() {
		return nil, nil
	}
	root := msg.Root()
	validatorID := strings.Clone(root.Text(fldKeyValidatorID))
	pubBLSBytes := bytes.Clone(root.Bytes(fldKeyPubBLS))
	pubMLDSABytes := bytes.Clone(root.Bytes(fldKeyPubMLDSA))
	popBLSBytes := bytes.Clone(root.Bytes(fldKeyPopBLS))
	popMLDSABytes := bytes.Clone(root.Bytes(fldKeyPopMLDSA))

	if validatorID == "" || len(pubBLSBytes) == 0 || len(pubMLDSABytes) == 0 {
		return nil, nil
	}
	if !q.allowedVals[validatorID] {
		q.logger.Warn("quasar: rejected key announcement for unknown validator", "peer", from, "validator", validatorID)
		return nil, nil
	}

	blsPK, err := bls.PublicKeyFromCompressedBytes(pubBLSBytes)
	if err != nil {
		q.logger.Warn("quasar: invalid peer BLS pubkey", "peer", from, "validator", validatorID, "error", err)
		return nil, nil
	}
	mldsaPK, err := mldsa.PublicKeyFromBytes(append([]byte(nil), pubMLDSABytes...), mldsa.MLDSA65)
	if err != nil {
		q.logger.Warn("quasar: invalid peer ML-DSA-65 pubkey", "peer", from, "validator", validatorID, "error", err)
		return nil, nil
	}
	blsPopSig, err := bls.SignatureFromBytes(popBLSBytes)
	if err != nil || !bls.Verify(blsPK, blsPopSig, popMessage(validatorID)) {
		q.logger.Warn("quasar: invalid peer BLS PoP", "peer", from, "validator", validatorID)
		return nil, nil
	}
	if !mldsaPK.Verify(popMessage(validatorID), popMLDSABytes, nil) {
		q.logger.Warn("quasar: invalid peer ML-DSA-65 PoP", "peer", from, "validator", validatorID)
		return nil, nil
	}

	replyNeeded := false
	q.mu.Lock()
	if bound, ok := q.peerValidators[from]; ok && bound != validatorID {
		q.mu.Unlock()
		q.logger.Warn("quasar: key announce identity mismatch", "peer", from, "claimed", validatorID, "bound", bound)
		return nil, nil
	}
	q.peerValidators[from] = validatorID
	if _, existed := q.blsPubKeys[validatorID]; !existed {
		replyNeeded = true
	}
	q.blsPubKeys[validatorID] = blsPK
	q.mldsaPubKeys[validatorID] = mldsaPK
	q.mu.Unlock()

	if replyNeeded {
		go func() {
			rctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			q.announceKeyToPeer(rctx, from)
		}()
	}
	return nil, nil
}

// handleProposal verifies hash binding, signs with local BLS + ML-DSA-65, and sends vote back.
func (q *Quasar) handleProposal(ctx context.Context, from string, msg *zap.Message) (*zap.Message, error) {
	if from == q.node.NodeID() {
		return nil, nil
	}
	root := msg.Root()
	hash := strings.Clone(root.Text(fldHash))
	opJSON := bytes.Clone(root.Bytes(fldOpJSON))

	if hash == "" || len(opJSON) == 0 {
		return nil, nil
	}

	// Verify hash matches payload (prevents signing wrong ops).
	computed := sha256.Sum256(opJSON)
	if hex.EncodeToString(computed[:]) != hash {
		q.logger.Warn("quasar: proposal hash mismatch", "claimed", hash)
		return nil, nil
	}

	var op Op
	if err := json.Unmarshal(opJSON, &op); err != nil {
		return nil, nil
	}

	q.mu.Lock()
	if _, ok := q.finalized[hash]; ok {
		q.mu.Unlock()
		return nil, nil
	}
	if _, exists := q.pending[hash]; !exists {
		if len(q.pending) >= maxPendingOps {
			q.mu.Unlock()
			return nil, nil
		}
		q.pending[hash] = &pendingOp{
			Op:        op,
			Hash:      hash,
			Height:    q.height + 1,
			Sigs:      make(map[string]*QuasarSignature),
			CreatedAt: time.Now(),
		}
	}
	q.mu.Unlock()

	hashBytes, _ := hex.DecodeString(hash)
	sig, err := q.signLocal(hashBytes)
	if err != nil {
		q.logger.Warn("quasar: sign proposal failed", "error", err)
		return nil, nil
	}

	q.ReceiveVote(hash, q.validatorID, sig)
	go func() {
		vctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		q.announceKeyToPeer(vctx, from)
		q.sendVote(vctx, from, hash, sig)
	}()

	return nil, nil
}

// handleVote enforces peer-to-validator identity binding and dual BLS + ML-DSA-65 verification.
func (q *Quasar) handleVote(_ context.Context, from string, msg *zap.Message) (*zap.Message, error) {
	if from == q.node.NodeID() {
		return nil, nil
	}
	root := msg.Root()
	hash := strings.Clone(root.Text(fldHash))
	validatorID := strings.Clone(root.Text(fldValidatorID))
	blsBytes := bytes.Clone(root.Bytes(fldSigBLS))
	mldsaBytes := bytes.Clone(root.Bytes(fldSigMLDSA))

	if hash == "" || validatorID == "" {
		return nil, nil
	}

	// Enforce peer identity binding — one peer = one validator.
	q.mu.Lock()
	if bound, ok := q.peerValidators[from]; ok {
		if bound != validatorID {
			q.mu.Unlock()
			q.logger.Warn("quasar: vote identity mismatch",
				"peer", from, "claimed", validatorID, "bound", bound)
			return nil, nil
		}
	} else {
		q.peerValidators[from] = validatorID
	}
	q.mu.Unlock()

	sig := &QuasarSignature{
		BLS:         append([]byte(nil), blsBytes...),
		MLDSA:       append([]byte(nil), mldsaBytes...),
		ValidatorID: validatorID,
	}

	q.ReceiveVote(hash, validatorID, sig)
	return nil, nil
}

// handleFinalized requires op in pending set with local verified vote.
func (q *Quasar) handleFinalized(_ context.Context, from string, msg *zap.Message) (*zap.Message, error) {
	if from == q.node.NodeID() {
		return nil, nil
	}
	root := msg.Root()
	hash := strings.Clone(root.Text(fldHash))
	height := root.Uint64(fldHeight)

	if hash == "" {
		return nil, nil
	}

	q.mu.Lock()
	defer q.mu.Unlock()

	if _, ok := q.finalized[hash]; ok {
		return nil, nil
	}

	p, known := q.pending[hash]
	if !known {
		q.logger.Warn("quasar: rejected finality for unknown op", "hash", hash)
		return nil, nil
	}
	if len(p.Sigs) == 0 {
		q.logger.Warn("quasar: rejected finality with no local votes", "hash", hash)
		return nil, nil
	}

	delete(q.pending, hash)
	if height > q.height {
		q.height = height
	}
	q.finalized[hash] = &FinalizedOp{
		Hash:        hash,
		Height:      height,
		FinalizedAt: time.Now().UnixNano(),
	}
	q.pruneFinalized()
	q.persistStateLocked()

	return nil, nil
}

// handleSyncReq returns finalized ops capped at 100.
func (q *Quasar) handleSyncReq(_ context.Context, from string, msg *zap.Message) (*zap.Message, error) {
	if from == q.node.NodeID() {
		return nil, nil
	}
	root := msg.Root()
	since := root.Uint64(fldSinceHeight)

	const maxSyncResponse = 100

	q.mu.RLock()
	var ops []FinalizedOp
	for _, f := range q.finalized {
		if f.Height > since {
			ops = append(ops, *f)
			if len(ops) >= maxSyncResponse {
				break
			}
		}
	}
	q.mu.RUnlock()

	if len(ops) == 0 {
		return nil, nil
	}

	data, err := json.Marshal(ops)
	if err != nil {
		return nil, nil
	}

	b := zap.NewBuilder(64 + len(data))
	obj := b.StartObject(syncRespSz)
	obj.SetBytes(fldOpJSON, data)
	obj.FinishAsRoot()
	return zap.Parse(b.FinishWithFlags(OpSyncResp << 8))
}

func (q *Quasar) handleSyncResp(_ context.Context, from string, msg *zap.Message) (*zap.Message, error) {
	if from == q.node.NodeID() {
		return nil, nil
	}
	data := bytes.Clone(msg.Root().Bytes(fldOpJSON))
	if len(data) == 0 {
		return nil, nil
	}
	var ops []FinalizedOp
	if err := json.Unmarshal(data, &ops); err != nil {
		return nil, nil
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	changed := false
	for _, f := range ops {
		if f.Hash == "" {
			continue
		}
		if _, ok := q.finalized[f.Hash]; !ok {
			fCopy := f
			q.finalized[f.Hash] = &fCopy
			changed = true
		}
		if f.Height > q.height {
			q.height = f.Height
			changed = true
		}
	}
	if changed {
		q.pruneFinalized()
		q.persistStateLocked()
	}
	return nil, nil
}

// --- Background routines ---

func (q *Quasar) peerMaintenanceLoop(ctx context.Context) {
	q.dialPeers(ctx)
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			q.dialPeers(ctx)
		}
	}
}

func (q *Quasar) dialPeers(ctx context.Context) {
	if want := len(q.allowedVals) - 1; want > 0 && len(q.node.Peers()) >= want {
		return
	}
	targets := q.resolvePeerTargets(ctx)
	for _, addr := range targets {
		if ctx.Err() != nil {
			return
		}
		if q.isSelfAddr(addr) {
			continue
		}
		peerID, err := q.node.ConnectDirectID(addr)
		if err != nil {
			continue
		}
		if peerID != "" && peerID != q.node.NodeID() {
			rctx, cancel := context.WithTimeout(ctx, 3*time.Second)
			q.announceKeyToPeer(rctx, peerID)
			q.requestSyncFromPeer(rctx, peerID)
			cancel()
		}
	}
}

func (q *Quasar) resolvePeerTargets(ctx context.Context) []string {
	var out []string
	seen := make(map[string]bool)
	for _, spec := range q.zapPeers {
		host, port, err := net.SplitHostPort(spec)
		if err != nil {
			continue
		}
		if net.ParseIP(host) != nil {
			if !seen[spec] {
				seen[spec] = true
				out = append(out, spec)
			}
			continue
		}
		rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		ips, err := net.DefaultResolver.LookupHost(rctx, host)
		cancel()
		if err != nil || len(ips) == 0 {
			if !seen[spec] {
				seen[spec] = true
				out = append(out, spec)
			}
			continue
		}
		for _, ip := range ips {
			target := net.JoinHostPort(ip, port)
			if !seen[target] {
				seen[target] = true
				out = append(out, target)
			}
		}
	}
	return out
}

func (q *Quasar) isSelfAddr(addr string) bool {
	if q.zapPort <= 0 {
		return false
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port != q.zapPort {
		return false
	}
	return q.localIPs[host]
}

func collectLocalIPs() map[string]bool {
	out := map[string]bool{"127.0.0.1": true, "::1": true, "localhost": true}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return out
	}
	for _, a := range addrs {
		if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil {
			out[ipNet.IP.String()] = true
		}
	}
	return out
}

func (q *Quasar) evictionLoop(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			q.mu.Lock()
			now := time.Now()
			for hash, p := range q.pending {
				if now.Sub(p.CreatedAt) > time.Minute {
					delete(q.pending, hash)
				}
			}
			q.mu.Unlock()
		}
	}
}

func (q *Quasar) pruneFinalized() {
	if len(q.finalized) <= q.maxKeep {
		return
	}
	var minHash string
	var minHeight uint64 = ^uint64(0)
	for h, f := range q.finalized {
		if f.Height < minHeight {
			minHeight = f.Height
			minHash = h
		}
	}
	if minHash != "" {
		delete(q.finalized, minHash)
	}
}
