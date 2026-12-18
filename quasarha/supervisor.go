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
	"strings"
	"time"
)

// Status describes the local broker's view of the Quasar metadata group.
// Primary is a routing hint. Each write is fenced by the group head CAS.
type Status struct {
	Enabled bool   `json:"enabled"`
	Primary bool   `json:"primary"`
	Healthy bool   `json:"healthy"`
	Epoch   uint64 `json:"epoch"`
	Leader  string `json:"leader"`
	Backend string `json:"backend"`
}

// Supervisor projects the broker's existing Quasar authority onto HA probes.
// It owns no election, timer, lease, or cached permission to serve.
type Supervisor struct {
	read func() Status
}

// NewSupervisor binds the probes to a concurrency-safe live status reader.
func NewSupervisor(read func() Status) *Supervisor {
	return &Supervisor{read: read}
}

// Status samples the metadata group once and fails closed if it has no leader.
func (s *Supervisor) Status() Status {
	if s == nil || s.read == nil {
		return Status{}
	}
	st := s.read()
	if !st.Enabled || !st.Healthy || strings.TrimSpace(st.Leader) == "" {
		st.Healthy = false
		st.Primary = false
	}
	return st
}

func (s *Supervisor) IsPrimary() bool { return s.Status().Primary }

// Handler reports the live metadata role, with no state changes or cache.
func (s *Supervisor) Handler() http.Handler {
	mux := http.NewServeMux()
	probe := func(accept func(Status) bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			st := s.Status()
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			if !st.Healthy || !accept(st) {
				w.WriteHeader(http.StatusServiceUnavailable)
			}
			_ = json.NewEncoder(w).Encode(st)
		}
	}
	mux.HandleFunc("GET /primary", probe(func(st Status) bool { return st.Primary }))
	mux.HandleFunc("GET /replica", probe(func(st Status) bool { return !st.Primary }))
	mux.HandleFunc("GET /healthz", probe(func(st Status) bool { return st.Healthy }))
	return mux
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
