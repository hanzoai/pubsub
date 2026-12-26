// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package quasarha

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"hanzo.ai/ha"
	"hanzo.ai/ha/lease"
)

type fakeHanzodServer struct {
	mu      sync.Mutex
	rev     int64
	records map[string]struct {
		modRev int64
		val    json.RawMessage
		epoch  uint64
	}
	wantToken string
	down      bool
	services  []string
}

func newFakeHanzodServer(wantToken string) (*fakeHanzodServer, *httptest.Server) {
	f := &fakeHanzodServer{
		records: make(map[string]struct {
			modRev int64
			val    json.RawMessage
			epoch  uint64
		}),
		wantToken: wantToken,
	}
	srv := httptest.NewServer(http.HandlerFunc(f.handle))
	return f, srv
}

func (f *fakeHanzodServer) handle(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		http.Error(w, "quorum lost", http.StatusServiceUnavailable)
		return
	}
	if r.Method == http.MethodPost && f.wantToken != "" {
		if r.Header.Get("Authorization") != "Bearer "+f.wantToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/v1/ha/leases":
		key := r.URL.Query().Get("key")
		rec, ok := f.records[key]
		if !ok {
			_ = json.NewEncoder(w).Encode(map[string]any{"exists": false, "mod_rev": 0, "key": key})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"exists": true, "mod_rev": rec.modRev, "key": key, "value": rec.val})
	case r.Method == http.MethodPost && r.URL.Path == "/v1/ha/leases/create":
		var body struct {
			Key     string          `json:"key"`
			Service string          `json:"service"`
			Value   json.RawMessage `json:"value"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if cur, exists := f.records[body.Key]; exists {
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "exists": true, "mod_rev": cur.modRev, "key": body.Key, "value": cur.val})
			return
		}
		var wl lease.WriterLease
		_ = json.Unmarshal(body.Value, &wl)
		f.rev++
		f.records[body.Key] = struct {
			modRev int64
			val    json.RawMessage
			epoch  uint64
		}{modRev: f.rev, val: body.Value, epoch: wl.Epoch}
		f.services = append(f.services, body.Service)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "exists": true, "mod_rev": f.rev, "key": body.Key, "value": body.Value})
	case r.Method == http.MethodPost && r.URL.Path == "/v1/ha/leases/cas":
		var body struct {
			Key            string          `json:"key"`
			Service        string          `json:"service"`
			ExpectedModRev int64           `json:"expected_mod_rev"`
			Value          json.RawMessage `json:"value"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		cur, exists := f.records[body.Key]
		var wl lease.WriterLease
		_ = json.Unmarshal(body.Value, &wl)
		if !exists || cur.modRev != body.ExpectedModRev || wl.Epoch < cur.epoch {
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "exists": exists, "mod_rev": cur.modRev, "key": body.Key, "value": cur.val})
			return
		}
		f.rev++
		f.records[body.Key] = struct {
			modRev int64
			val    json.RawMessage
			epoch  uint64
		}{modRev: f.rev, val: body.Value, epoch: wl.Epoch}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "exists": true, "mod_rev": f.rev, "key": body.Key, "value": body.Value})
	default:
		http.NotFound(w, r)
	}
}

func TestIsHanzodEndpoint(t *testing.T) {
	if !IsHanzodEndpoint("http://127.0.0.1:3690") {
		t.Fatal("expected :3690 to be detected as hanzod endpoint")
	}
	if !IsHanzodEndpoint("https://192.0.2.10:8443/v1/ha") {
		t.Fatal("expected /v1/ha path to be detected as hanzod endpoint")
	}
	if IsHanzodEndpoint("http://127.0.0.1:2379") {
		t.Fatal("did not expect plain http://...:2379 to be detected as hanzod HTTP endpoint")
	}
	if !IsHanzodEndpoint("127.0.0.1:2379") || normalizeZAPEndpoint("127.0.0.1:2379") != "127.0.0.1:9182" {
		t.Fatal("expected bare legacy :2379 endpoint to normalize to native ZAP :9182")
	}
}

func TestHanzodStoreRequirePQFailClosed(t *testing.T) {
	_, err := NewHanzodStore(HanzodStoreConfig{
		Endpoints: []string{"https://127.0.0.1:3690"},
		RequirePQ: true,
	})
	if !errors.Is(err, ErrPQConfigRequired) {
		t.Fatalf("got err=%v, want %v", err, ErrPQConfigRequired)
	}
}

func TestHanzodStoreSupervisorElectionFailoverAndQuorumLoss(t *testing.T) {
	tokFile := filepath.Join(t.TempDir(), "ha.token")
	if err := os.WriteFile(tokFile, []byte("lease-secret-tok\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	deadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer deadSrv.Close()

	fake, liveSrv := newFakeHanzodServer("lease-secret-tok")
	defer liveSrv.Close()

	now := time.Date(2026, 12, 20, 4, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	makeSup := func(id, addr string) *Supervisor {
		sup, err := NewSupervisor(SupervisorConfig{
			HanzodEndpoints: []string{deadSrv.URL, liveSrv.URL},
			HanzodTokenFile: tokFile,
			LeaseKey:        DefaultLeaseKey,
			Self:            ha.Member{ID: id, Addr: addr},
			LeaseTTL:        10 * time.Second,
			RenewInterval:   3 * time.Second,
			Now:             nowFn,
		})
		if err != nil {
			t.Fatalf("NewSupervisor(%s): %v", id, err)
		}
		return sup
	}

	supA := makeSup("pubsub-a", "192.0.2.10:4222")
	defer supA.Close()
	supB := makeSup("pubsub-b", "192.0.2.11:4222")
	defer supB.Close()

	ctx := context.Background()
	stA, err := supA.Step(ctx)
	if err != nil {
		t.Fatalf("supA step: %v", err)
	}
	if !stA.IsPrimary || stA.Epoch != 1 {
		t.Fatalf("expected supA primary at epoch 1, got %+v", stA)
	}
	fake.mu.Lock()
	if len(fake.services) != 1 || fake.services[0] != "pubsub" {
		t.Fatalf("expected create service=pubsub, got %v", fake.services)
	}
	fake.mu.Unlock()

	stB, err := supB.Step(ctx)
	if err != nil {
		t.Fatalf("supB step: %v", err)
	}
	if stB.IsPrimary || stB.LeaderID != "pubsub-a" || stB.Epoch != 1 {
		t.Fatalf("expected supB replica following pubsub-a epoch 1, got %+v", stB)
	}

	// Expire lease -> supB takes over at epoch 2.
	advance(12 * time.Second)
	stB2, err := supB.Step(ctx)
	if err != nil {
		t.Fatalf("supB takeover: %v", err)
	}
	if !stB2.IsPrimary || stB2.Epoch != 2 {
		t.Fatalf("expected supB takeover at epoch 2, got %+v", stB2)
	}

	// Quorum loss -> fail-closed demotion.
	fake.mu.Lock()
	fake.down = true
	fake.mu.Unlock()

	stB3, err := supB.Step(ctx)
	if err == nil {
		t.Fatalf("expected quorum loss error, got nil (status=%+v)", stB3)
	}
	if stB3.IsPrimary || stB3.WriteAuthorized {
		t.Fatalf("expected fail-closed demotion on quorum loss, got %+v", stB3)
	}
}
