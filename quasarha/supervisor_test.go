// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package quasarha

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"hanzo.ai/ha"
	"hanzo.ai/ha/lease"
	haquasar "hanzo.ai/ha/quasarha"
	"hanzo.ai/ha/topology"
)

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func newTestClock(t0 time.Time) *testClock {
	return &testClock{now: t0}
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func newQuasarCFT3Cluster(t *testing.T) (*lease.QuorumStore, []*lease.MemoryStore, *haquasar.Authority, []*haquasar.LocalVoter) {
	t.Helper()
	p1 := lease.NewMemoryStore("store-1")
	p2 := lease.NewMemoryStore("store-2")
	p3 := lease.NewMemoryStore("store-3")
	qstore, err := lease.NewQuorumStore(topology.ProfileCFT3, p1, p2, p3)
	if err != nil {
		t.Fatalf("NewQuorumStore: %v", err)
	}

	v1, err := haquasar.GenerateVoter("voter-1", "az-a", 1)
	if err != nil {
		t.Fatalf("GenerateVoter 1: %v", err)
	}
	v2, err := haquasar.GenerateVoter("voter-2", "az-b", 1)
	if err != nil {
		t.Fatalf("GenerateVoter 2: %v", err)
	}
	v3, err := haquasar.GenerateVoter("voter-3", "az-c", 1)
	if err != nil {
		t.Fatalf("GenerateVoter 3: %v", err)
	}

	auth, err := haquasar.NewAuthority(haquasar.AuthorityConfig{
		Domain:  DomainPubSub,
		Profile: topology.ProfileCFT3,
		Voters:  []haquasar.VoterSigner{v1, v2, v3},
	})
	if err != nil {
		t.Fatalf("NewAuthority: %v", err)
	}
	return qstore, []*lease.MemoryStore{p1, p2, p3}, auth, []*haquasar.LocalVoter{v1, v2, v3}
}

func probeHTTP(t *testing.T, h http.Handler, path string) (int, Status) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var st Status
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("unmarshal probe %s body: %v (body=%q)", path, err, rec.Body.String())
	}
	return rec.Code, st
}

func TestSupervisorQuasarHALeaderElectionMonotonicEpochAndStaleRejection(t *testing.T) {
	ctx := context.Background()
	clk := newTestClock(time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC))
	qstore, _, auth, _ := newQuasarCFT3Cluster(t)

	peers := []ha.Member{
		{ID: "pubsub-1", Addr: "10.0.0.1:4222"},
		{ID: "pubsub-2", Addr: "10.0.0.2:4222"},
		{ID: "pubsub-3", Addr: "10.0.0.3:4222"},
	}

	var healthy [3]atomic.Bool
	for i := range healthy {
		healthy[i].Store(true)
	}

	sups := make([]*Supervisor, 3)
	for i := range peers {
		idx := i
		sup, err := NewSupervisor(SupervisorConfig{
			Store:          qstore,
			Self:           peers[idx],
			Peers:          peers,
			Authority:      auth,
			LeaseTTL:       10 * time.Second,
			RenewInterval:  3 * time.Second,
			TakeoverJitter: 0,
			Now:            clk.Now,
			ProbeHealth: func(_ context.Context, m ha.Member) bool {
				for j, p := range peers {
					if p.ID == m.ID {
						return healthy[j].Load()
					}
				}
				return false
			},
		})
		if err != nil {
			t.Fatalf("NewSupervisor[%d]: %v", i, err)
		}
		defer sup.Close()
		sups[i] = sup
	}

	// Step all 3 supervisors: exactly one primary must be elected at epoch 1 on /hanzo/ha/pubsub/leader.
	primaryIdx := -1
	for i, sup := range sups {
		st, err := sup.Step(ctx)
		if err != nil {
			t.Fatalf("sup[%d].Step: %v", i, err)
		}
		if st.LeaseKey != DefaultLeaseKey {
			t.Fatalf("unexpected lease key %q, want %q", st.LeaseKey, DefaultLeaseKey)
		}
		if st.IsPrimary {
			if primaryIdx != -1 {
				t.Fatalf("split-brain: both %d and %d claim primary", primaryIdx, i)
			}
			primaryIdx = i
		}
	}
	if primaryIdx == -1 {
		// Bootstrap picked a preferred node whose Step hadn't run yet or ran before; reconcile all again.
		for i, sup := range sups {
			st, err := sup.Step(ctx)
			if err != nil {
				t.Fatalf("sup[%d].Step(2): %v", i, err)
			}
			if st.IsPrimary {
				primaryIdx = i
			}
		}
	}
	if primaryIdx == -1 {
		t.Fatalf("expected exactly one primary elected")
	}

	primary := sups[primaryIdx]
	replicaIdx := (primaryIdx + 1) % 3
	replica := sups[replicaIdx]

	if got := primary.Status().Epoch; got != 1 {
		t.Fatalf("initial primary epoch = %d, want 1", got)
	}
	if err := primary.VerifyLocalWrite(1); err != nil {
		t.Fatalf("primary VerifyLocalWrite(1) failed: %v", err)
	}
	if err := replica.VerifyLocalWrite(1); !errors.Is(err, ErrNotPrimary) {
		t.Fatalf("replica VerifyLocalWrite(1) = %v, want ErrNotPrimary", err)
	}

	// Verify HTTP probes on primary vs replica.
	if code, _ := probeHTTP(t, primary.Handler(), "/primary"); code != http.StatusOK {
		t.Fatalf("primary /primary = %d, want 200", code)
	}
	if code, _ := probeHTTP(t, primary.Handler(), "/replica"); code != http.StatusServiceUnavailable {
		t.Fatalf("primary /replica = %d, want 503", code)
	}
	if code, _ := probeHTTP(t, primary.Handler(), "/healthz"); code != http.StatusOK {
		t.Fatalf("primary /healthz = %d, want 200", code)
	}
	if code, _ := probeHTTP(t, replica.Handler(), "/primary"); code != http.StatusServiceUnavailable {
		t.Fatalf("replica /primary = %d, want 503", code)
	}
	if code, _ := probeHTTP(t, replica.Handler(), "/replica"); code != http.StatusOK {
		t.Fatalf("replica /replica = %d, want 200", code)
	}
	if code, _ := probeHTTP(t, replica.Handler(), "/healthz"); code != http.StatusOK {
		t.Fatalf("replica /healthz = %d, want 200", code)
	}

	// Failover: primary becomes unhealthy, lease expires, replica takes over at strictly higher epoch 2.
	healthy[primaryIdx].Store(false)
	if st, err := primary.Step(ctx); err != nil {
		t.Fatalf("unhealthy primary Step: %v", err)
	} else if st.IsPrimary || st.WriteAuthorized {
		t.Fatalf("unhealthy primary must revoke write authorization immediately")
	}

	clk.Advance(11 * time.Second)

	newSt, err := replica.Step(ctx)
	if err != nil {
		t.Fatalf("replica failover Step: %v", err)
	}
	if !newSt.IsPrimary || !newSt.WriteAuthorized {
		t.Fatalf("expected replica to become primary on failover, got %+v", newSt)
	}
	if newSt.Epoch != 2 || replica.HighWaterEpoch() != 2 {
		t.Fatalf("expected strictly monotonic epoch 2, got epoch=%d high_water=%d", newSt.Epoch, replica.HighWaterEpoch())
	}
	if err := replica.VerifyLocalWrite(2); err != nil {
		t.Fatalf("new primary VerifyLocalWrite(2) failed: %v", err)
	}

	// Stale-epoch rejection: epoch 1 from deposed primary is rejected everywhere!
	staleLease := ha.Lease{
		Key:   DefaultLeaseKey,
		Owner: peers[primaryIdx],
		Round: 1,
	}
	if err := replica.ValidateWriteEpoch(staleLease); !errors.Is(err, ErrStaleEpoch) {
		t.Fatalf("expected ValidateWriteEpoch(epoch 1) to fail with ErrStaleEpoch, got %v", err)
	}
	if err := replica.VerifyLocalWrite(1); !errors.Is(err, ErrStaleEpoch) {
		t.Fatalf("expected VerifyLocalWrite(1) on epoch-2 primary to fail with ErrStaleEpoch, got %v", err)
	}
	// Conflicting owner at epoch 2 is also rejected by the monotonic epoch fence.
	conflictLease := ha.Lease{
		Key:   DefaultLeaseKey,
		Owner: peers[primaryIdx],
		Round: 2,
	}
	if err := replica.ValidateWriteEpoch(conflictLease); !errors.Is(err, ErrStaleEpoch) {
		t.Fatalf("expected split-brain owner at epoch 2 to be rejected, got %v", err)
	}
}

func TestSupervisorFailClosedDemotionOnQuorumLoss(t *testing.T) {
	ctx := context.Background()
	clk := newTestClock(time.Date(2026, 12, 17, 13, 0, 0, 0, time.UTC))
	qstore, memPeers, auth, voters := newQuasarCFT3Cluster(t)

	self := ha.Member{ID: "pubsub-1", Addr: "10.0.0.1:4222"}
	var demoteCount atomic.Int32
	var promoteCount atomic.Int32

	sup, err := NewSupervisor(SupervisorConfig{
		Store:         qstore,
		Self:          self,
		Peers:         []ha.Member{self},
		Authority:     auth,
		LeaseTTL:      10 * time.Second,
		RenewInterval: 3 * time.Second,
		Now:           clk.Now,
		OnPromote: func(ha.Lease) {
			promoteCount.Add(1)
		},
		OnDemote: func(string) {
			demoteCount.Add(1)
		},
	})
	if err != nil {
		t.Fatalf("NewSupervisor: %v", err)
	}
	defer sup.Close()

	st, err := sup.Step(ctx)
	if err != nil {
		t.Fatalf("initial Step: %v", err)
	}
	if !st.IsPrimary || st.Epoch != 1 {
		t.Fatalf("expected primary at epoch 1, got %+v", st)
	}
	if promoteCount.Load() != 1 {
		t.Fatalf("expected OnPromote count 1, got %d", promoteCount.Load())
	}

	// Simulate quorum loss: 2 of 3 store peers and 2 of 3 Quasar voters become unreachable.
	memPeers[1].SetAvailable(false)
	memPeers[2].SetAvailable(false)
	voters[1].SetOnline(false)
	voters[2].SetOnline(false)

	st, err = sup.Step(ctx)
	if !errors.Is(err, lease.ErrQuorumLost) {
		t.Fatalf("expected lease.ErrQuorumLost on quorum loss, got %v", err)
	}
	if st.IsPrimary || st.WriteAuthorized || !st.QuorumDegraded || st.Role != RoleDemoted {
		t.Fatalf("expected fail-closed demotion state, got %+v", st)
	}
	if sup.IsPrimary() {
		t.Fatalf("sup.IsPrimary() must be false after quorum loss")
	}
	if demoteCount.Load() != 1 {
		t.Fatalf("expected OnDemote callback to fire once, got %d", demoteCount.Load())
	}
	if err := sup.VerifyLocalWrite(1); !errors.Is(err, ErrNotPrimary) {
		t.Fatalf("expected VerifyLocalWrite(1) to fail closed with ErrNotPrimary, got %v", err)
	}

	// All three HTTP probes MUST return 503 Service Unavailable during quorum loss.
	for _, path := range []string{"/primary", "/replica", "/healthz"} {
		if code, _ := probeHTTP(t, sup.Handler(), path); code != http.StatusServiceUnavailable {
			t.Fatalf("probe %s during quorum loss = %d, want 503", path, code)
		}
	}

	// Restore quorum, advance clock past expired lease, verify monotonic recovery.
	memPeers[1].SetAvailable(true)
	memPeers[2].SetAvailable(true)
	voters[1].SetOnline(true)
	voters[2].SetOnline(true)
	clk.Advance(11 * time.Second)

	st, err = sup.Step(ctx)
	if err != nil {
		t.Fatalf("recovery Step: %v", err)
	}
	if !st.IsPrimary || !st.WriteAuthorized || st.QuorumDegraded {
		t.Fatalf("expected clean primary recovery, got %+v", st)
	}
	if st.Epoch < 2 {
		t.Fatalf("expected monotonic epoch >= 2 after recovery, got %d", st.Epoch)
	}
	if code, _ := probeHTTP(t, sup.Handler(), "/primary"); code != http.StatusOK {
		t.Fatalf("recovered /primary = %d, want 200", code)
	}
}

func TestSupervisorZAPEndpointsRequirePQFailClosed(t *testing.T) {
	// Bare/ZAP endpoints without Pure-PQ TLS MUST fail closed with ErrPQConfigRequired.
	for _, ep := range []string{"zap+pq://127.0.0.1:9182", "127.0.0.1:9182", "127.0.0.1:2379"} {
		_, err := NewSupervisor(SupervisorConfig{
			Endpoints:      []string{ep},
			Self:           ha.Member{ID: "pubsub-1", Addr: "127.0.0.1:4222"},
			RequireStorePQ: true,
			StrictPurePQ:   true,
		})
		if !errors.Is(err, ErrPQConfigRequired) {
			t.Fatalf("endpoint %q: expected ErrPQConfigRequired when StoreTLS=nil, got %v", ep, err)
		}
	}

	// Non-nil Pure-PQ TLSConfig succeeds cleanly and routes over native binary ZAP (:9182).
	pki := newMLDSA65PKI(t)
	sup, err := NewSupervisor(SupervisorConfig{
		Endpoints: []string{"127.0.0.1:9182"},
		Self:      ha.Member{ID: "pubsub-1", Addr: "127.0.0.1:4222"},
		StoreTLS: &tls.Config{
			Certificates: []tls.Certificate{pki.clientCert},
			RootCAs:      pki.caPool,
			ServerName:   "localhost",
		},
		RequireStorePQ: true,
		StrictPurePQ:   true,
	})
	if err != nil {
		t.Fatalf("NewSupervisor with Pure-PQ ZAP TLS failed: %v", err)
	}
	if sup.ownedHanzod == nil || !sup.ownedHanzod.useZAP {
		t.Fatalf("expected Supervisor to own a native Pure-PQ binary ZAP HanzodStore")
	}
	sup.Close()
}

func TestSupervisorServeProbesOverPurePQTLS(t *testing.T) {
	pki := newMLDSA65PKI(t)
	mem := lease.NewMemoryStore("mem-1")
	sup, err := NewSupervisor(SupervisorConfig{
		Store: mem,
		Self:  ha.Member{ID: "pubsub-1", Addr: "127.0.0.1:4222"},
	})
	if err != nil {
		t.Fatalf("NewSupervisor: %v", err)
	}
	defer sup.Close()
	if _, err := sup.Step(context.Background()); err != nil {
		t.Fatalf("Step: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- sup.ServeProbes(ctx, ln, &tls.Config{
			Certificates: []tls.Certificate{pki.serverCert},
			ClientCAs:    pki.caPool,
			ClientAuth:   tls.RequireAndVerifyClientCert,
		})
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("ServeProbes exit error: %v", err)
		}
	}()

	// Pure-PQ mTLS HTTP client succeeds on /primary.
	pqClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: PurePQTLSConfig(&tls.Config{
				Certificates: []tls.Certificate{pki.clientCert},
				RootCAs:      pki.caPool,
				ServerName:   "localhost",
			}),
		},
	}
	resp, err := pqClient.Get("https://" + ln.Addr().String() + "/primary")
	if err != nil {
		t.Fatalf("Pure-PQ HTTPS /primary failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("HTTPS /primary status = %d, want 200", resp.StatusCode)
	}
	if resp.TLS == nil || resp.TLS.CurveID != tls.MLKEM1024 || resp.TLS.Version != tls.VersionTLS13 {
		t.Fatalf("unexpected probe TLS state: %+v", resp.TLS)
	}

	// Classical P-256 KEM HTTP client is rejected at TLS handshake.
	classicalClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tls.CurveP256},
				Certificates:     []tls.Certificate{pki.clientCert},
				RootCAs:          pki.caPool,
				ServerName:       "localhost",
			},
		},
	}
	if r, err := classicalClient.Get("https://" + ln.Addr().String() + "/primary"); err == nil {
		_ = r.Body.Close()
		t.Fatalf("expected P-256 KEM client to be rejected on Pure-PQ probe endpoint")
	}
}

func TestSupervisorConcurrentRace(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	qstore, memPeers, auth, _ := newQuasarCFT3Cluster(t)
	sup, err := NewSupervisor(SupervisorConfig{
		Store:             qstore,
		Self:              ha.Member{ID: "pubsub-1", Addr: "10.0.0.1:4222"},
		Peers:             []ha.Member{{ID: "pubsub-1", Addr: "10.0.0.1:4222"}},
		Authority:         auth,
		LeaseTTL:          2 * time.Second,
		RenewInterval:     500 * time.Millisecond,
		ReconcileInterval: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewSupervisor: %v", err)
	}
	defer sup.Close()

	h := sup.Handler()
	var wg sync.WaitGroup

	// Concurrent reconcilers.
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 15 {
				_, _ = sup.Step(ctx)
			}
		}()
	}

	// Concurrent readers, fence checks, and HTTP probes.
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 25 {
				st := sup.Status()
				_ = sup.IsPrimary()
				_ = sup.HighWaterEpoch()
				_ = sup.VerifyLocalWrite(st.Epoch)
				for _, path := range []string{"/primary", "/replica", "/healthz"} {
					req := httptest.NewRequest(http.MethodGet, path, nil)
					rec := httptest.NewRecorder()
					h.ServeHTTP(rec, req)
				}
			}
		}()
	}

	// Concurrent fault injection (quorum drop & restore).
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range 10 {
			avail := i%2 == 0
			memPeers[1].SetAvailable(avail)
			memPeers[2].SetAvailable(avail)
			time.Sleep(time.Millisecond)
		}
		memPeers[1].SetAvailable(true)
		memPeers[2].SetAvailable(true)
	}()

	wg.Wait()
}
