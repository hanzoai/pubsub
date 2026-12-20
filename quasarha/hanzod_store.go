// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package quasarha

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"hanzo.ai/ha/kine"
	"hanzo.ai/ha/lease"
)

const (
	defaultHanzodRPCTimeout = 3 * time.Second
	maxHanzodRespBytes      = 256 * 1024
)

// HanzodStoreConfig configures a native hanzod Quasar HA lease.Store backed by
// hanzod's `/v1/ha/leases` API (zero etcd/kine :2379 side-channel).
type HanzodStoreConfig struct {
	Endpoints    []string
	Domain       string
	Token        string
	TokenFile    string
	TLSConfig    *tls.Config
	RequirePQ    bool
	StrictPurePQ bool
	RPCTimeout   time.Duration
	HTTPClient   *http.Client
}

// HanzodStore implements hanzo.ai/ha/lease.Store directly against hanzod's
// Quasar HA `/v1/ha/leases` endpoints, so leader transitions commit to hanzod's
// StateLedger (`ha.domains.pubsub`) without touching kine :2379.
type HanzodStore struct {
	endpoints []string
	domain    string
	token     string
	tokenFile string
	timeout   time.Duration
	client    *http.Client

	mu  sync.Mutex
	idx int
}

// IsHanzodEndpoint reports whether ep targets hanzod's native HTTP HA API
// (`:3690` or a `/v1/ha` path) rather than a legacy kine/etcd `:2379` endpoint.
func IsHanzodEndpoint(ep string) bool {
	trimmed := strings.TrimSpace(ep)
	if trimmed == "" {
		return false
	}
	if !strings.Contains(trimmed, "://") {
		trimmed = "http://" + trimmed
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return false
	}
	if u.Port() == "3690" {
		return true
	}
	return strings.HasPrefix(u.Path, "/v1/ha")
}

// NewHanzodStore constructs a HanzodStore enforcing PQ TLS policy when required.
func NewHanzodStore(cfg HanzodStoreConfig) (*HanzodStore, error) {
	var eps []string
	for _, raw := range cfg.Endpoints {
		ep := strings.TrimSpace(raw)
		if ep == "" {
			continue
		}
		if !strings.Contains(ep, "://") {
			ep = "http://" + ep
		}
		ep = strings.TrimRight(ep, "/")
		ep = strings.TrimSuffix(ep, "/v1/ha/leases")
		ep = strings.TrimSuffix(ep, "/v1/ha")
		eps = append(eps, ep)
	}
	if len(eps) == 0 {
		return nil, fmt.Errorf("%w: hanzod endpoints are required", lease.ErrInvalidConfig)
	}
	if cfg.RequirePQ && cfg.TLSConfig == nil && cfg.HTTPClient == nil {
		return nil, kine.ErrPQConfigRequired
	}
	timeout := cfg.RPCTimeout
	if timeout <= 0 {
		timeout = defaultHanzodRPCTimeout
	}
	client := cfg.HTTPClient
	if client == nil {
		tr := &http.Transport{
			MaxIdleConns:        8,
			MaxIdleConnsPerHost: 4,
			IdleConnTimeout:     60 * time.Second,
		}
		if cfg.TLSConfig != nil {
			if cfg.StrictPurePQ {
				tr.TLSClientConfig = PurePQTLSConfig(cfg.TLSConfig)
			} else {
				tr.TLSClientConfig = PQTLSConfig(cfg.TLSConfig)
			}
		}
		client = &http.Client{
			Transport: tr,
			Timeout:   timeout,
		}
	}
	domain := strings.TrimSpace(cfg.Domain)
	if domain == "" {
		domain = string(DomainPubSub)
	}
	return &HanzodStore{
		endpoints: eps,
		domain:    domain,
		token:     strings.TrimSpace(cfg.Token),
		tokenFile: strings.TrimSpace(cfg.TokenFile),
		timeout:   timeout,
		client:    client,
	}, nil
}

// Close releases idle HTTP connections held by the store.
func (s *HanzodStore) Close() {
	if s.client != nil {
		s.client.CloseIdleConnections()
	}
}

func (s *HanzodStore) bearer() (string, error) {
	if s.tokenFile != "" {
		raw, err := os.ReadFile(s.tokenFile)
		if err != nil {
			return "", fmt.Errorf("hanzod store token file: %w", err)
		}
		return strings.TrimSpace(string(raw)), nil
	}
	return s.token, nil
}

func (s *HanzodStore) orderedEndpoints() []string {
	s.mu.Lock()
	start := s.idx % len(s.endpoints)
	s.mu.Unlock()
	out := make([]string, len(s.endpoints))
	for i := range s.endpoints {
		out[i] = s.endpoints[(start+i)%len(s.endpoints)]
	}
	return out
}

func (s *HanzodStore) advanceEndpoint() {
	s.mu.Lock()
	s.idx = (s.idx + 1) % len(s.endpoints)
	s.mu.Unlock()
}

type hanzodLeaseResponse struct {
	OK     bool              `json:"ok"`
	Exists bool              `json:"exists"`
	ModRev int64             `json:"mod_rev"`
	Key    string            `json:"key"`
	Value  json.RawMessage   `json:"value,omitempty"`
	Error  string            `json:"error,omitempty"`
}

func decodeHanzodRecord(resp hanzodLeaseResponse) (lease.Record, error) {
	if !resp.Exists || len(resp.Value) == 0 || string(resp.Value) == "null" {
		return lease.Record{Exists: false, ModRev: resp.ModRev}, nil
	}
	var wl lease.WriterLease
	if err := json.Unmarshal(resp.Value, &wl); err != nil {
		return lease.Record{}, fmt.Errorf("hanzod lease decode: %w", err)
	}
	return lease.Record{
		Lease:  wl,
		ModRev: resp.ModRev,
		Exists: true,
	}, nil
}

func (s *HanzodStore) doJSON(ctx context.Context, method, path string, payload any) (int, hanzodLeaseResponse, error) {
	var bodyBytes []byte
	if payload != nil {
		var err error
		bodyBytes, err = json.Marshal(payload)
		if err != nil {
			return 0, hanzodLeaseResponse{}, err
		}
	}
	tok, err := s.bearer()
	if err != nil {
		return 0, hanzodLeaseResponse{}, err
	}

	var lastErr error
	for _, ep := range s.orderedEndpoints() {
		if ctx.Err() != nil {
			return 0, hanzodLeaseResponse{}, ctx.Err()
		}
		rctx, cancel := context.WithTimeout(ctx, s.timeout)
		var body io.Reader
		if bodyBytes != nil {
			body = bytes.NewReader(bodyBytes)
		}
		req, err := http.NewRequestWithContext(rctx, method, ep+path, body)
		if err != nil {
			cancel()
			return 0, hanzodLeaseResponse{}, err
		}
		if bodyBytes != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := s.client.Do(req)
		if err != nil {
			cancel()
			lastErr = err
			s.advanceEndpoint()
			continue
		}
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, maxHanzodRespBytes))
		_ = resp.Body.Close()
		cancel()
		if readErr != nil {
			lastErr = readErr
			s.advanceEndpoint()
			continue
		}
		if resp.StatusCode >= 500 {
			lastErr = fmt.Errorf("hanzod %s %s: status %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(raw)))
			s.advanceEndpoint()
			continue
		}
		var parsed hanzodLeaseResponse
		if len(raw) > 0 {
			_ = json.Unmarshal(raw, &parsed)
		}
		if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusConflict {
			return resp.StatusCode, parsed, nil
		}
		return resp.StatusCode, parsed, fmt.Errorf("hanzod %s %s: status %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if lastErr == nil {
		lastErr = lease.ErrQuorumLost
	}
	return 0, hanzodLeaseResponse{}, fmt.Errorf("%w: %v", lease.ErrQuorumLost, lastErr)
}

// Get reads the current lease record from hanzod's Quasar backend.
func (s *HanzodStore) Get(ctx context.Context, key string) (lease.Record, error) {
	_, parsed, err := s.doJSON(ctx, http.MethodGet, "/v1/ha/leases?key="+url.QueryEscape(key), nil)
	if err != nil {
		return lease.Record{}, err
	}
	return decodeHanzodRecord(parsed)
}

// Create atomically creates key in hanzod's Quasar backend if absent.
func (s *HanzodStore) Create(ctx context.Context, key string, next lease.WriterLease) (bool, lease.Record, error) {
	status, parsed, err := s.doJSON(ctx, http.MethodPost, "/v1/ha/leases/create", map[string]any{
		"key":    key,
		"domain": s.domain,
		"value":  next,
	})
	if err != nil {
		return false, lease.Record{}, err
	}
	rec, derr := decodeHanzodRecord(parsed)
	if derr != nil {
		return false, lease.Record{}, derr
	}
	if status == http.StatusOK && parsed.OK {
		return true, rec, nil
	}
	return false, rec, nil
}

// CompareAndSwap atomically updates key in hanzod's Quasar backend when ModRev matches.
func (s *HanzodStore) CompareAndSwap(ctx context.Context, key string, expectedModRev int64, next lease.WriterLease) (bool, lease.Record, error) {
	status, parsed, err := s.doJSON(ctx, http.MethodPost, "/v1/ha/leases/cas", map[string]any{
		"key":              key,
		"domain":           s.domain,
		"expected_mod_rev": expectedModRev,
		"value":            next,
	})
	if err != nil {
		return false, lease.Record{}, err
	}
	rec, derr := decodeHanzodRecord(parsed)
	if derr != nil {
		return false, lease.Record{}, derr
	}
	if status == http.StatusOK && parsed.OK {
		return true, rec, nil
	}
	return false, rec, nil
}
