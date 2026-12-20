// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package quasarha

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"hanzo.ai/ha"
	"hanzo.ai/ha/kine"
	"hanzo.ai/ha/lease"
	haquasar "hanzo.ai/ha/quasarha"
)

const (
	// DefaultLeaseKey is the canonical Quasar HA leader lease key for Hanzo PubSub.
	DefaultLeaseKey = "/hanzo/ha/pubsub/leader"

	// DefaultService is the canonical logical service name for Hanzo PubSub.
	DefaultService = "pubsub"

	// DomainPubSub is the Quasar authority identifier for Hanzo PubSub certificates.
	DomainPubSub haquasar.Domain = "data.pubsub"

	defaultLeaseTTL          = 15 * time.Second
	defaultRenewInterval     = 4 * time.Second
	defaultReconcileInterval = 1 * time.Second
	defaultKeepAliveTime     = 10 * time.Second
	defaultKeepAliveTimeout  = 2 * time.Second
)

var (
	// ErrNotPrimary is returned fail-closed when a write is attempted on a node
	// that does not currently hold the active, fenced primary lease.
	ErrNotPrimary = errors.New("quasarha: node is not the fenced primary (fail-closed)")

	// ErrStaleEpoch is returned when a write or fence check carries an epoch
	// lower than the monotonically admitted high-water epoch or mismatches the
	// active leader epoch.
	ErrStaleEpoch = errors.New("quasarha: stale or mismatched fencing epoch")
)

// Role describes the node's current Quasar HA leadership role.
type Role string

const (
	RoleUnknown Role = "unknown"
	RolePrimary Role = "primary"
	RoleReplica Role = "replica"
	RoleDemoted Role = "demoted"
)

// KineStoreConfig configures a hanzo.ai/ha/kine.Store with optional strict
// pure-PQ TLS 1.3 (ML-KEM-1024 + ML-DSA).
type KineStoreConfig struct {
	Endpoints    []string
	DialTimeout  time.Duration
	RPCTimeout   time.Duration
	TLSConfig    *tls.Config
	RequirePQ    bool
	StrictPurePQ bool
	Dial         func(endpoints []string, dialTimeout time.Duration) (kine.KVClient, error)
}

// NewKineStore constructs a hanzo.ai/ha/kine.Store enforcing PQ TLS policy.
// When StrictPurePQ is enabled and TLSConfig is non-nil (and Dial is nil), it
// dials kine/etcd endpoints using PurePQTLSConfig (TLS 1.3 + ML-KEM-1024 +
// ML-DSA). When RequirePQ is enabled without TLSConfig or custom Dial, it
// fails closed with kine.ErrPQConfigRequired.
func NewKineStore(cfg KineStoreConfig) (*kine.Store, error) {
	if cfg.RequirePQ && cfg.TLSConfig == nil && cfg.Dial == nil {
		return nil, kine.ErrPQConfigRequired
	}
	kineCfg := kine.Config{
		Endpoints:   cfg.Endpoints,
		DialTimeout: cfg.DialTimeout,
		RPCTimeout:  cfg.RPCTimeout,
		RequirePQ:   cfg.RequirePQ,
		Dial:        cfg.Dial,
	}
	if cfg.TLSConfig != nil {
		if cfg.StrictPurePQ {
			pureTLS := PurePQTLSConfig(cfg.TLSConfig)
			if kineCfg.Dial == nil {
				kineCfg.Dial = func(endpoints []string, dt time.Duration) (kine.KVClient, error) {
					return clientv3.New(clientv3.Config{
						Endpoints:            endpoints,
						DialTimeout:          dt,
						DialKeepAliveTime:    defaultKeepAliveTime,
						DialKeepAliveTimeout: defaultKeepAliveTimeout,
						PermitWithoutStream:  true,
						TLS:                  pureTLS.Clone(),
					})
				}
			}
		} else {
			kineCfg.TLSConfig = PQTLSConfig(cfg.TLSConfig)
		}
	}
	return kine.NewStore(kineCfg), nil
}

// Status is the concurrency-safe snapshot returned by Status() and the HTTP
// /primary, /replica, and /healthz probe endpoints.
type Status struct {
	NodeID          string    `json:"node_id"`
	NodeAddr        string    `json:"node_addr,omitempty"`
	LeaseKey        string    `json:"lease_key"`
	Role            Role      `json:"role"`
	IsPrimary       bool      `json:"is_primary"`
	WriteAuthorized bool      `json:"write_authorized"`
	QuorumDegraded  bool      `json:"quorum_degraded"`
	Epoch           uint64    `json:"epoch"`
	HighWaterEpoch  uint64    `json:"high_water_epoch"`
	LeaderID        string    `json:"leader_id,omitempty"`
	LeaderAddr      string    `json:"leader_addr,omitempty"`
	Source          string    `json:"source,omitempty"`
	UpdatedAt       time.Time `json:"updated_at"`
	LastError       string    `json:"last_error,omitempty"`
}

// SupervisorConfig configures a unified Quasar HA Supervisor for Hanzo PubSub.
type SupervisorConfig struct {
	// Store optionally supplies a lease.Store directly (e.g. *HanzodStore,
	// *kine.Store, *lease.QuorumStore, or *lease.MemoryStore). When nil,
	// HanzodEndpoints is preferred (native hanzod /v1/ha/leases); Endpoints
	// targeting :3690 or /v1/ha also route to HanzodStore, while legacy :2379
	// endpoints fall back to *kine.Store.
	Store           lease.Store
	HanzodEndpoints []string
	HanzodToken     string
	HanzodTokenFile string
	Endpoints       []string
	StoreTLS        *tls.Config
	RequireStorePQ  bool
	StrictPurePQ    bool

	// LeaseKey defaults to DefaultLeaseKey ("/hanzo/ha/pubsub/leader").
	LeaseKey string
	Self     ha.Member
	Peers    []ha.Member

	// Authority optionally binds every leader lease grant, renewal, and
	// takeover to a native Lux Quasar FIPS 204 ML-DSA-65 WeightedQuorumCert.
	Authority *haquasar.Authority

	LeaseTTL          time.Duration
	RenewInterval     time.Duration
	ReconcileInterval time.Duration
	TakeoverJitter    time.Duration

	ProbeHealth func(ctx context.Context, m ha.Member) bool
	Now         func() time.Time

	OnPromote func(l ha.Lease)
	OnDemote  func(reason string)
	Logger    *slog.Logger
}

// Supervisor coordinates fenced PubSub leadership over hanzo.ai/ha, enforcing
// monotonic epochs via ha.EpochFence, fail-closed demotion on quorum loss, and
// exposing HTTP /primary, /replica, and /healthz probes.
type Supervisor struct {
	elector           *lease.Elector
	store             lease.Store
	ownedKine         *kine.Store
	ownedHanzod       *HanzodStore
	leaseKey          string
	self              ha.Member
	reconcileInterval time.Duration
	now               func() time.Time
	onPromote         func(l ha.Lease)
	onDemote          func(reason string)
	logger            *slog.Logger

	fence *ha.EpochFence

	stepDownUntilUnixNano atomic.Int64

	mu     sync.RWMutex
	status Status
}

// NewSupervisor validates cfg and constructs a Quasar HA Supervisor.
func NewSupervisor(cfg SupervisorConfig) (*Supervisor, error) {
	if cfg.Self.ID == "" {
		return nil, fmt.Errorf("%w: self member ID is required", lease.ErrInvalidConfig)
	}
	leaseKey := strings.TrimSpace(cfg.LeaseKey)
	if leaseKey == "" {
		leaseKey = DefaultLeaseKey
	}

	store := cfg.Store
	var ownedKine *kine.Store
	var ownedHanzod *HanzodStore
	if store == nil {
		hanzodEps := cfg.HanzodEndpoints
		if len(hanzodEps) == 0 && len(cfg.Endpoints) > 0 && IsHanzodEndpoint(cfg.Endpoints[0]) {
			hanzodEps = cfg.Endpoints
		}
		if len(hanzodEps) > 0 {
			hs, err := NewHanzodStore(HanzodStoreConfig{
				Endpoints:    hanzodEps,
				Service:      DefaultService,
				Token:        cfg.HanzodToken,
				TokenFile:    cfg.HanzodTokenFile,
				TLSConfig:    cfg.StoreTLS,
				RequirePQ:    cfg.RequireStorePQ,
				StrictPurePQ: cfg.StrictPurePQ,
			})
			if err != nil {
				return nil, err
			}
			store = hs
			ownedHanzod = hs
		} else {
			if len(cfg.Endpoints) == 0 {
				return nil, fmt.Errorf("%w: store, hanzod endpoints, or kine endpoints are required", lease.ErrInvalidConfig)
			}
			ks, err := NewKineStore(KineStoreConfig{
				Endpoints:    cfg.Endpoints,
				TLSConfig:    cfg.StoreTLS,
				RequirePQ:    cfg.RequireStorePQ,
				StrictPurePQ: cfg.StrictPurePQ,
			})
			if err != nil {
				return nil, err
			}
			store = ks
			ownedKine = ks
		}
	}

	ttl := cfg.LeaseTTL
	if ttl <= 0 {
		ttl = defaultLeaseTTL
	}
	renew := cfg.RenewInterval
	if renew <= 0 {
		renew = defaultRenewInterval
	}
	reconcile := cfg.ReconcileInterval
	if reconcile <= 0 {
		reconcile = defaultReconcileInterval
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	sup := &Supervisor{
		store:             store,
		ownedKine:         ownedKine,
		ownedHanzod:       ownedHanzod,
		leaseKey:          leaseKey,
		self:              cfg.Self,
		reconcileInterval: reconcile,
		now:               nowFn,
		onPromote:         cfg.OnPromote,
		onDemote:          cfg.OnDemote,
		logger:            logger,
		fence:             ha.NewEpochFence(),
		status: Status{
			NodeID:   cfg.Self.ID,
			NodeAddr: cfg.Self.Addr,
			LeaseKey: leaseKey,
			Role:     RoleUnknown,
		},
	}

	userProbe := cfg.ProbeHealth
	wrappedProbe := func(ctx context.Context, m ha.Member) bool {
		if m.ID == cfg.Self.ID && sup.isSteppingDown() {
			return false
		}
		if userProbe != nil {
			return userProbe(ctx, m)
		}
		return true
	}

	elector, err := lease.NewElector(lease.ElectorConfig{
		Store:          store,
		Key:            leaseKey,
		Self:           cfg.Self,
		Peers:          cfg.Peers,
		LeaseTTL:       ttl,
		RenewInterval:  renew,
		TakeoverJitter: cfg.TakeoverJitter,
		Authority:      cfg.Authority,
		ProbeHealth:    wrappedProbe,
		Now:            nowFn,
	})
	if err != nil {
		if ownedKine != nil {
			ownedKine.Close()
		}
		if ownedHanzod != nil {
			ownedHanzod.Close()
		}
		return nil, err
	}
	sup.elector = elector

	return sup, nil
}

// Step performs one atomic, fail-closed leadership reconciliation step.
func (s *Supervisor) Step(ctx context.Context) (Status, error) {
	dec, err := s.elector.Reconcile(ctx)
	now := s.now().UTC()

	if err != nil {
		wasPrimary := s.applyDemotionLocked(now, dec.Source, err.Error())
		if wasPrimary && s.onDemote != nil {
			s.onDemote(err.Error())
		}
		return s.Status(), err
	}

	if dec.WriteAuthorized {
		haLease := dec.Lease.ToHaLease()
		if fenceErr := s.fence.Admit(haLease); fenceErr != nil {
			// Fence rejected a regressive or conflicting epoch: fail closed!
			wasPrimary := s.applyDemotionLocked(now, "fenced-epoch-rejected", fenceErr.Error())
			if wasPrimary && s.onDemote != nil {
				s.onDemote(fenceErr.Error())
			}
			return s.Status(), fmt.Errorf("%w: %v", ErrStaleEpoch, fenceErr)
		}

		s.mu.Lock()
		wasPrimary := s.status.IsPrimary
		prevEpoch := s.status.Epoch
		hw := s.highWaterEpoch()
		s.status = Status{
			NodeID:          s.self.ID,
			NodeAddr:        s.self.Addr,
			LeaseKey:        s.leaseKey,
			Role:            RolePrimary,
			IsPrimary:       true,
			WriteAuthorized: true,
			QuorumDegraded:  false,
			Epoch:           dec.Lease.Epoch,
			HighWaterEpoch:  hw,
			LeaderID:        dec.Lease.Node,
			LeaderAddr:      dec.Lease.Addr,
			Source:          dec.Source,
			UpdatedAt:       now,
		}
		snap := s.status
		s.mu.Unlock()

		if (!wasPrimary || dec.Lease.Epoch > prevEpoch) && s.onPromote != nil {
			s.onPromote(haLease)
		}
		return snap, nil
	}

	// Not write-authorized: advance our monotonic fence if a valid higher epoch
	// leader was observed so stale local writes can never pass later.
	if dec.Lease.Epoch > 0 && dec.Lease.Node != "" {
		_ = s.fence.Admit(dec.Lease.ToHaLease())
	}

	role := RoleReplica
	if dec.QuorumDegraded || dec.Lease.Node == "" {
		role = RoleDemoted
	}

	s.mu.Lock()
	wasPrimary := s.status.IsPrimary
	hw := s.highWaterEpoch()
	s.status = Status{
		NodeID:          s.self.ID,
		NodeAddr:        s.self.Addr,
		LeaseKey:        s.leaseKey,
		Role:            role,
		IsPrimary:       false,
		WriteAuthorized: false,
		QuorumDegraded:  dec.QuorumDegraded,
		Epoch:           dec.Lease.Epoch,
		HighWaterEpoch:  hw,
		LeaderID:        dec.Lease.Node,
		LeaderAddr:      dec.Lease.Addr,
		Source:          dec.Source,
		UpdatedAt:       now,
	}
	snap := s.status
	s.mu.Unlock()

	if wasPrimary && s.onDemote != nil {
		s.onDemote(dec.Source)
	}
	return snap, nil
}

func (s *Supervisor) applyDemotionLocked(now time.Time, source, reason string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	wasPrimary := s.status.IsPrimary
	hw := s.highWaterEpoch()
	if source == "" {
		source = "quorum-lost-fail-closed"
	}
	s.status = Status{
		NodeID:          s.self.ID,
		NodeAddr:        s.self.Addr,
		LeaseKey:        s.leaseKey,
		Role:            RoleDemoted,
		IsPrimary:       false,
		WriteAuthorized: false,
		QuorumDegraded:  true,
		Epoch:           0,
		HighWaterEpoch:  hw,
		LeaderID:        "",
		LeaderAddr:      "",
		Source:          source,
		UpdatedAt:       now,
		LastError:       reason,
	}
	return wasPrimary
}

// Demote immediately revokes local primary authority (fail-closed) and invokes
// OnDemote if this node transitioned from primary.
func (s *Supervisor) Demote(reason string) bool {
	wasPrimary := s.applyDemotionLocked(s.now().UTC(), "explicit-demote", reason)
	if wasPrimary && s.onDemote != nil {
		s.onDemote(reason)
	}
	return wasPrimary
}

func (s *Supervisor) isSteppingDown() bool {
	until := s.stepDownUntilUnixNano.Load()
	return until > 0 && s.now().UTC().UnixNano() < until
}

// StepDown performs a planned, graceful leadership handoff: enters a local
// cooldown so this node yields takeover, immediately expires our lease in the
// backing store via atomic ModRevision CAS so a warm standby acquires epoch+1
// on its next reconcile tick, and demotes locally.
func (s *Supervisor) StepDown(ctx context.Context, cooldown time.Duration) error {
	if cooldown <= 0 {
		cooldown = 20 * time.Second
	}
	now := s.now().UTC()
	s.stepDownUntilUnixNano.Store(now.Add(cooldown).UnixNano())

	var casErr error
	if s.store != nil {
		rec, err := s.store.Get(ctx, s.leaseKey)
		if err != nil {
			casErr = err
		} else if rec.Exists && rec.Lease.Node == s.self.ID {
			expired := rec.Lease
			expired.UpdatedAt = now
			expired.ExpiresAt = now.Add(-1 * time.Second)
			if _, _, err := s.store.CompareAndSwap(ctx, s.leaseKey, rec.ModRev, expired); err != nil {
				casErr = err
			}
		}
	}

	s.Demote("planned-stepdown")
	return casErr
}

// Run executes the reconciliation loop until ctx is canceled, failing closed
// on exit.
func (s *Supervisor) Run(ctx context.Context) {
	if _, err := s.Step(ctx); err != nil {
		s.logger.Warn("quasarha initial reconcile failed (fail-closed)", "error", err)
	}
	ticker := time.NewTicker(s.reconcileInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			s.Demote("context canceled")
			return
		case <-ticker.C:
			if _, err := s.Step(ctx); err != nil {
				s.logger.Warn("quasarha reconcile failed (fail-closed)", "error", err)
			}
		}
	}
}

// Close gracefully steps down if primary, demotes this node, and closes any
// kine.Store owned by the Supervisor.
func (s *Supervisor) Close() {
	if s.IsPrimary() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = s.StepDown(ctx, 30*time.Second)
		cancel()
	} else {
		s.Demote("supervisor closed")
	}
	if s.ownedKine != nil {
		s.ownedKine.Close()
	}
	if s.ownedHanzod != nil {
		s.ownedHanzod.Close()
	}
}

// Status returns a snapshot of the supervisor's current HA state.
func (s *Supervisor) Status() Status {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.status
}

// IsPrimary reports whether this node currently holds active, quorum-backed,
// fenced primary authority.
func (s *Supervisor) IsPrimary() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.status.IsPrimary && s.status.WriteAuthorized && !s.status.QuorumDegraded
}

// HighWaterEpoch returns the highest monotonically admitted epoch observed by
// this supervisor's epoch fence.
func (s *Supervisor) HighWaterEpoch() uint64 {
	return s.highWaterEpoch()
}

func (s *Supervisor) highWaterEpoch() uint64 {
	var hw uint64
	if l, ok := s.fence.HighWater(s.leaseKey); ok {
		hw = uint64(l.Round)
	}
	if e := s.elector.HighWaterEpoch(); e > hw {
		hw = e
	}
	return hw
}

// ValidateWriteEpoch validates a fenced write lease against this supervisor's
// monotonic ha.EpochFence, rejecting stale epochs and split-brain owners.
func (s *Supervisor) ValidateWriteEpoch(l ha.Lease) error {
	if l.Key == "" {
		l.Key = s.leaseKey
	}
	if err := s.fence.Admit(l); err != nil {
		return fmt.Errorf("%w: %v", ErrStaleEpoch, err)
	}
	return nil
}

// VerifyLocalWrite fails closed unless this node is currently the active
// primary at the exact fenced epoch (and epoch >= high-water mark).
func (s *Supervisor) VerifyLocalWrite(epoch uint64) error {
	st := s.Status()
	if !st.IsPrimary || !st.WriteAuthorized || st.QuorumDegraded {
		return fmt.Errorf("%w: role=%s degraded=%t", ErrNotPrimary, st.Role, st.QuorumDegraded)
	}
	if epoch == 0 || epoch < st.HighWaterEpoch || epoch != st.Epoch {
		return fmt.Errorf("%w: write epoch=%d active=%d high_water=%d",
			ErrStaleEpoch, epoch, st.Epoch, st.HighWaterEpoch)
	}
	return s.ValidateWriteEpoch(ha.Lease{
		Key:   s.leaseKey,
		Owner: s.self,
		Round: ha.Round(epoch),
	})
}

// Handler returns an HTTP handler exposing the canonical Quasar HA probes:
//   - /primary: 200 OK iff this node is the active fenced primary, else 503
//   - /replica: 200 OK iff this node is a healthy replica with a known leader, else 503
//   - /healthz: 200 OK iff quorum is healthy and role is primary or replica, else 503
func (s *Supervisor) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/primary", s.handlePrimary)
	mux.HandleFunc("/replica", s.handleReplica)
	mux.HandleFunc("/healthz", s.handleHealthz)
	mux.HandleFunc("/stepdown", s.handleStepDown)
	return mux
}

func (s *Supervisor) handleStepDown(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	cooldown := 20 * time.Second
	if raw := strings.TrimSpace(r.URL.Query().Get("cooldown")); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d > 0 {
			cooldown = d
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if err := s.StepDown(ctx, cooldown); err != nil {
		s.logger.Warn("quasarha planned stepdown CAS warning", "error", err)
	}
	writeProbeJSON(w, http.StatusOK, s.Status())
}

func (s *Supervisor) handlePrimary(w http.ResponseWriter, _ *http.Request) {
	st := s.Status()
	code := http.StatusServiceUnavailable
	if st.IsPrimary && st.WriteAuthorized && !st.QuorumDegraded {
		code = http.StatusOK
	}
	writeProbeJSON(w, code, st)
}

func (s *Supervisor) handleReplica(w http.ResponseWriter, _ *http.Request) {
	st := s.Status()
	code := http.StatusServiceUnavailable
	if !st.IsPrimary && !st.QuorumDegraded && st.Role == RoleReplica && st.LeaderID != "" {
		code = http.StatusOK
	}
	writeProbeJSON(w, code, st)
}

func (s *Supervisor) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	st := s.Status()
	code := http.StatusServiceUnavailable
	if !st.QuorumDegraded && (st.Role == RolePrimary || st.Role == RoleReplica) {
		code = http.StatusOK
	}
	writeProbeJSON(w, code, st)
}

func writeProbeJSON(w http.ResponseWriter, statusCode int, st Status) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(st)
}

// ServeProbes serves the HTTP /primary, /replica, and /healthz probes on ln
// until ctx is canceled. If tlsCfg is non-nil, ln is wrapped with strict
// PurePQTLSConfig (TLS 1.3 + ML-KEM-1024 + ML-DSA).
func (s *Supervisor) ServeProbes(ctx context.Context, ln net.Listener, tlsCfg *tls.Config) error {
	if ln == nil {
		return errors.New("quasarha: nil probe listener")
	}
	serveLn := ln
	if tlsCfg != nil {
		var err error
		serveLn, err = NewPurePQListener(ln, tlsCfg)
		if err != nil {
			return err
		}
	}
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		err := srv.Serve(serveLn)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()
	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = srv.Shutdown(shutCtx)
		cancel()
		return <-errCh
	case err := <-errCh:
		return err
	}
}

// ParsePeers parses a comma-separated peer specification ("id1=addr1,id2=addr2"
// or "id1,id2") into []ha.Member.
func ParsePeers(spec string) []ha.Member {
	var out []ha.Member
	for _, item := range strings.Split(spec, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if id, addr, ok := strings.Cut(item, "="); ok {
			id = strings.TrimSpace(id)
			addr = strings.TrimSpace(addr)
			if id != "" {
				out = append(out, ha.Member{ID: id, Addr: addr})
			}
		} else {
			out = append(out, ha.Member{ID: item})
		}
	}
	return out
}
