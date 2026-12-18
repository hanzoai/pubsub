// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"hanzo.ai/pubsub/quasarha"
)

// hanzod exposes Quasar's MVCC store through the Kine v3 wire protocol.
// All endpoints must front the same quorum, with a dedicated CA and client
// identity. A plaintext Kine listener needs an isolated mTLS frontend.
type quasarStore struct {
	client *clientv3.Client
}

// TLS clients normally accept a peer that never asks for their certificate.
// Check the completed handshake before letting gRPC send any requests.
type quasarMTLS struct {
	credentials.TransportCredentials
}

func (c quasarMTLS) Clone() credentials.TransportCredentials {
	return quasarMTLS{c.TransportCredentials.Clone()}
}

func (c quasarMTLS) ClientHandshake(ctx context.Context, authority string, raw net.Conn) (net.Conn, credentials.AuthInfo, error) {
	conn, info, err := c.TransportCredentials.ClientHandshake(ctx, authority, raw)
	if err != nil {
		return nil, nil, err
	}
	peer, ok := info.(credentials.TLSInfo)
	if !ok || len(peer.State.VerifiedChains) == 0 || len(peer.State.LocalCertificate) == 0 || peer.State.NegotiatedProtocol != "h2" {
		conn.Close()
		return nil, nil, errors.New("quasar: expected verified mutual TLS over HTTP/2")
	}
	return conn, info, nil
}

func quasarStoreConfig() (clientv3.Config, error) {
	var cfg clientv3.Config
	for _, ep := range strings.Split(os.Getenv("PUBSUB_HA_ENDPOINTS"), ",") {
		// The v3 client drops TLS credentials for http://. Accept only TCP
		// endpoints and normalize every address to an explicit TLS URL.
		addr := strings.TrimPrefix(strings.TrimSpace(ep), "https://")
		host, port, err := net.SplitHostPort(addr)
		n, portErr := strconv.ParseUint(port, 10, 16)
		if err != nil || host == "" || strings.ContainsAny(host, "/?#@ \\%") || portErr != nil || n == 0 {
			return cfg, errors.New("quasar: PUBSUB_HA_ENDPOINTS requires comma-separated host:port or https://host:port entries")
		}
		cfg.Endpoints = append(cfg.Endpoints, "https://"+addr)
	}
	for _, name := range []string{"PUBSUB_PQ_TLS_STRICT", "PUBSUB_HA_STORE_REQUIRE_PQ"} {
		if value := strings.TrimSpace(os.Getenv(name)); value != "" {
			if enabled, err := strconv.ParseBool(value); err != nil || !enabled {
				return cfg, fmt.Errorf("quasar: %s must be true for the native store", name)
			}
		}
	}
	files := quasarha.TLSFiles{
		CertFile:          os.Getenv("PUBSUB_HA_STORE_TLS_CERT"),
		KeyFile:           os.Getenv("PUBSUB_HA_STORE_TLS_KEY"),
		CAFile:            os.Getenv("PUBSUB_HA_STORE_TLS_CA"),
		StrictPurePQ:      true,
		RequireClientCert: true,
	}
	if files.CertFile == "" || files.KeyFile == "" || files.CAFile == "" {
		return cfg, errors.New("quasar: PUBSUB_HA_STORE_TLS_CERT, PUBSUB_HA_STORE_TLS_KEY and PUBSUB_HA_STORE_TLS_CA are required")
	}
	tc, err := quasarha.LoadPQTLSConfig(files)
	if err != nil {
		return cfg, fmt.Errorf("quasar: store TLS: %w", err)
	}
	cfg.TLS = tc
	cfg.DialOptions = []grpc.DialOption{
		grpc.WithTransportCredentials(quasarMTLS{credentials.NewTLS(tc)}),
		grpc.WithBlock(),
		grpc.WithReturnConnectionError(),
	}
	cfg.DialTimeout = 5 * time.Second
	cfg.MaxUnaryRetries = 1          // Never retry an ambiguous transaction.
	cfg.MaxCallSendMsgSize = 4 << 20 // hanzod tonic frame limit, including protobuf overhead.
	cfg.MaxCallRecvMsgSize = 4 << 20
	return cfg, nil
}

func newQuasarStore() (QuasarKV, error) {
	cfg, err := quasarStoreConfig()
	if err != nil {
		return nil, err
	}
	client, err := clientv3.New(cfg)
	if err != nil {
		return nil, fmt.Errorf("quasar: connect to hanzod: %w", err)
	}
	return &quasarStore{client: client}, nil
}

func (s *quasarStore) Close() error { return s.client.Close() }

// Revision zero means a fresh quorum read in hanzod. Only absence returns
// nil, even when protobuf decodes a stored zero-length value as a nil slice.
func (s *quasarStore) read(ctx context.Context, key string) ([]byte, int64, error) {
	r, err := s.client.Get(ctx, key)
	if err != nil {
		return nil, 0, err
	}
	if r == nil || r.Header == nil || r.More || len(r.Kvs) > 1 || r.Count != int64(len(r.Kvs)) {
		return nil, 0, errors.New("quasar: invalid single-key range response")
	}
	if len(r.Kvs) == 0 {
		return nil, 0, nil
	}
	kv := r.Kvs[0]
	if kv == nil || string(kv.Key) != key || kv.ModRevision <= 0 || kv.ModRevision > r.Header.Revision || kv.Lease != 0 {
		return nil, 0, errors.New("quasar: invalid or leased store record")
	}
	if kv.Value == nil {
		return []byte{}, kv.ModRevision, nil
	}
	return kv.Value, kv.ModRevision, nil
}

func (s *quasarStore) Get(ctx context.Context, key string) ([]byte, error) {
	if key == "" || !utf8.ValidString(key) {
		return nil, errors.New("quasar: invalid store key")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	value, _, err := s.read(ctx, key)
	return value, err
}

func (s *quasarStore) CAS(ctx context.Context, key string, old, next []byte) (bool, error) {
	if key == "" || !utf8.ValidString(key) {
		return false, errors.New("quasar: invalid store key")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// Kine accepts MOD comparisons only. Branch on nil explicitly because
	// bytes.Equal treats an empty value and a missing key as identical.
	var rev int64
	if old != nil {
		value, mod, err := s.read(ctx, key)
		if err != nil {
			return false, err
		}
		if mod == 0 || !bytes.Equal(value, old) {
			return false, nil
		}
		rev = mod
	}
	// These exact transaction shapes select hanzod's atomic create/update
	// handlers. Never fall back to an unconditional Put on unsupported RPCs.
	tx := s.client.Txn(ctx).
		If(clientv3.Compare(clientv3.ModRevision(key), "=", rev)).
		Then(clientv3.OpPut(key, string(next)))
	if rev != 0 {
		tx = tx.Else(clientv3.OpGet(key))
	}
	r, err := tx.Commit()
	if err != nil {
		return false, err
	}
	if r == nil || r.Header == nil {
		return false, errors.New("quasar: missing transaction response")
	}
	if !r.Succeeded {
		return false, nil
	}
	if r.Header.Revision <= rev || len(r.Responses) != 1 || r.Responses[0] == nil || r.Responses[0].GetResponsePut() == nil {
		return false, errors.New("quasar: invalid transaction acknowledgement")
	}
	return true, nil
}

// Every group uses the same transport and quorum. Closing a consumer must
// never disconnect the stream or the metadata controller.
type quasarStorePool struct {
	mu    sync.Mutex
	store QuasarKV
	refs  int
}

type quasarStoreRef struct {
	QuasarKV
	pool *quasarStorePool
	once sync.Once
	err  error
}

func (p *quasarStorePool) acquire(open func() (QuasarKV, error)) (QuasarKV, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.refs == 0 {
		store, err := open()
		if err != nil {
			return nil, err
		}
		if store == nil {
			return nil, errors.New("quasar: no store supplied")
		}
		p.store = store
	}
	p.refs++
	return &quasarStoreRef{QuasarKV: p.store, pool: p}, nil
}

func (r *quasarStoreRef) Close() error {
	r.once.Do(func() {
		p := r.pool
		p.mu.Lock()
		p.refs--
		last := p.refs == 0
		if last {
			p.store = nil
		}
		p.mu.Unlock()
		if last {
			r.err = r.QuasarKV.Close()
		}
	})
	return r.err
}
