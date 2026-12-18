// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package quasarha

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
)

func TestSupervisorProjectsLiveMetadata(t *testing.T) {
	var current Status
	reads := 0
	s := NewSupervisor(func() Status {
		reads++
		return current
	})
	h := s.Handler()
	for _, tc := range []struct {
		name             string
		status           Status
		primary, replica bool
	}{
		{"initializing", Status{}, false, false},
		{"primary", Status{Enabled: true, Healthy: true, Primary: true, Epoch: 1, Leader: "a"}, true, false},
		{"quorum lost", Status{Enabled: true, Primary: true, Epoch: 1, Leader: "a"}, false, false},
		{"new owner", Status{Enabled: true, Healthy: true, Epoch: 2, Leader: "b"}, false, true},
		{"no leader", Status{Enabled: true, Healthy: true, Epoch: 2}, false, false},
		{"blank leader", Status{Enabled: true, Healthy: true, Primary: true, Epoch: 2, Leader: " "}, false, false},
		{"disabled", Status{Healthy: true, Primary: true, Epoch: 2, Leader: "b"}, false, false},
		{"promoted again", Status{Enabled: true, Healthy: true, Primary: true, Epoch: 3, Leader: "a"}, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			current = tc.status
			current.Backend = "quasar"
			if s.IsPrimary() != tc.primary {
				t.Fatal("wrong proxy gate")
			}
			for path, ok := range map[string]bool{"/primary": tc.primary, "/replica": tc.replica, "/healthz": tc.primary || tc.replica} {
				start := reads
				w := httptest.NewRecorder()
				h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
				wantCode := http.StatusServiceUnavailable
				if ok {
					wantCode = http.StatusOK
				}
				if reads != start+1 || w.Code != wantCode || w.Header().Get("Cache-Control") != "no-store" {
					t.Fatalf("%s reads=%d status=%d cache=%q", path, reads-start, w.Code, w.Header().Get("Cache-Control"))
				}
				want := current
				want.Healthy, want.Primary = tc.primary || tc.replica, tc.primary
				var status Status
				if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil || status != want {
					t.Fatalf("%s status=%+v want=%+v err=%v", path, status, want, err)
				}
			}
		})
	}
}

func TestSupervisorNoSource(t *testing.T) {
	for _, s := range []*Supervisor{nil, NewSupervisor(nil)} {
		h := s.Handler()
		if s.IsPrimary() {
			t.Fatal("nil reader became primary")
		}
		for _, path := range []string{"/healthz", "/primary", "/replica"} {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
			if w.Code != http.StatusServiceUnavailable {
				t.Fatalf("%s: %d", path, w.Code)
			}
		}
	}
}

func TestSupervisorConcurrentReads(t *testing.T) {
	var epoch atomic.Uint64
	s := NewSupervisor(func() Status {
		e := epoch.Load()
		return Status{Enabled: true, Healthy: e%2 == 1, Primary: true, Leader: "a", Epoch: e}
	})
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 1000 {
				epoch.Add(1)
				if st := s.Status(); st.Primary != (st.Epoch%2 == 1) || st.Primary != st.Healthy {
					t.Errorf("mixed status snapshots: %+v", st)
					return
				}
			}
		})
	}
	wg.Wait()
}

func TestSupervisorServeProbesOverPurePQTLS(t *testing.T) {
	pki := newMLDSA65PKI(t)
	sup := NewSupervisor(func() Status {
		return Status{Enabled: true, Primary: true, Healthy: true, Leader: "pubsub-1", Epoch: 1, Backend: "quasar"}
	})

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
