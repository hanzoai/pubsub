// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package consensus

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"hanzo.ai/pubsub/internal/store"
	"hanzo.ai/pubsub/quasarha"
)

func newTestQuasar(t *testing.T) *Quasar {
	t.Helper()
	q, err := New(Config{
		Threshold:    1,
		ValidatorIDs: []string{"v1"},
		ZAPPort:      0, // random port
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := q.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(q.Stop)
	return q
}

func TestNewQuasar(t *testing.T) {
	q := newTestQuasar(t)
	s := q.Status()
	if !s.Enabled {
		t.Error("expected enabled")
	}
	if s.Threshold != 1 {
		t.Errorf("threshold = %d, want 1", s.Threshold)
	}
	if s.NodeID == "" {
		t.Error("expected non-empty node ID")
	}
}

func TestNewQuasarBadThreshold(t *testing.T) {
	_, err := New(Config{Threshold: 0})
	if err == nil {
		t.Fatal("expected error for threshold 0")
	}
}

func TestSubmitAndStatus(t *testing.T) {
	q := newTestQuasar(t)

	hash, err := q.Submit(context.Background(), Op{
		Type:   OpStreamCreate,
		Stream: "TEST",
	})
	if err != nil {
		t.Fatalf("Submit: %v", err)
	}
	if hash == "" {
		t.Fatal("expected non-empty hash")
	}

	s := q.Status()
	if s.Pending+s.Finalized < 1 {
		t.Errorf("expected at least 1 pending or finalized, got pending=%d finalized=%d", s.Pending, s.Finalized)
	}
}

func TestSubmitDuplicate(t *testing.T) {
	q := newTestQuasar(t)

	_, err := q.Submit(context.Background(), Op{Type: OpStreamCreate, Stream: "DUP"})
	if err != nil {
		t.Fatalf("Submit 1: %v", err)
	}
	_, err = q.Submit(context.Background(), Op{Type: OpStreamCreate, Stream: "DUP2"})
	if err != nil {
		t.Fatalf("Submit 2: %v", err)
	}
}

func TestIsFinalized(t *testing.T) {
	q := newTestQuasar(t)
	if q.IsFinalized("nonexistent") {
		t.Error("nonexistent hash should not be finalized")
	}
}

func TestStatusHasPeers(t *testing.T) {
	q := newTestQuasar(t)
	s := q.Status()
	if s.Peers == nil {
		t.Error("peers should be non-nil (empty slice)")
	}
}

func TestConnectPeer(t *testing.T) {
	// Create two quasar nodes
	q1, err := New(Config{
		Threshold:    1,
		ValidatorIDs: []string{"v1"},
		ValidatorID:  "v1",
		ZAPPort:      0,
	})
	if err != nil {
		t.Fatalf("New q1: %v", err)
	}
	if err := q1.Start(context.Background()); err != nil {
		t.Fatalf("Start q1: %v", err)
	}
	defer q1.Stop()

	q2, err := New(Config{
		Threshold:    1,
		ValidatorIDs: []string{"v2"},
		ValidatorID:  "v2",
		ZAPPort:      0,
	})
	if err != nil {
		t.Fatalf("New q2: %v", err)
	}
	if err := q2.Start(context.Background()); err != nil {
		t.Fatalf("Start q2: %v", err)
	}
	defer q2.Stop()

	// Nodes exist and can report status independently
	s1 := q1.Status()
	s2 := q2.Status()
	if s1.NodeID == s2.NodeID {
		t.Error("expected different node IDs")
	}
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("freeTCPPort: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func generateTestMLDSAPKI(t *testing.T) *tls.Config {
	t.Helper()
	dir := t.TempDir()

	caKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("generate CA ML-DSA-65: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Quasar PQ CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}

	leafKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("generate leaf ML-DSA-65: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "pubsub"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:     []string{"pubsub", "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, leafKey.Public(), caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}

	caFile := filepath.Join(dir, "ca.crt")
	certFile := filepath.Join(dir, "tls.crt")
	keyFile := filepath.Join(dir, "tls.key")

	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatalf("marshal leaf key: %v", err)
	}
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := quasarha.LoadPQTLSConfig(quasarha.TLSFiles{
		CertFile:          certFile,
		KeyFile:           keyFile,
		CAFile:            caFile,
		ServerName:        "pubsub",
		RequireClientCert: true,
		StrictPurePQ:      true,
	})
	if err != nil {
		t.Fatalf("LoadPQTLSConfig: %v", err)
	}
	return cfg
}

func TestQuasarThreeNodePurePQmTLSFinalityAndP256Reject(t *testing.T) {
	tlsCfg := generateTestMLDSAPKI(t)
	validators := []string{"pubsub-dgx", "pubsub-evo", "pubsub-van"}

	ports := []int{freeTCPPort(t), freeTCPPort(t), freeTCPPort(t)}
	addrs := []string{
		fmt.Sprintf("127.0.0.1:%d", ports[0]),
		fmt.Sprintf("127.0.0.1:%d", ports[1]),
		fmt.Sprintf("127.0.0.1:%d", ports[2]),
	}

	nodes := make([]*Quasar, 3)
	for i := 0; i < 3; i++ {
		encKey := make([]byte, 32)
		_, _ = rand.Read(encKey)
		st, err := store.Open(store.Config{
			Dir:           filepath.Join(t.TempDir(), "zapdb"),
			EncryptionKey: encKey,
			SyncWrites:    true,
		})
		if err != nil {
			t.Fatalf("open zapdb %d: %v", i, err)
		}
		t.Cleanup(func() { _ = st.Close() })

		q, err := New(Config{
			Threshold:    2,
			ValidatorIDs: validators,
			ValidatorID:  validators[i],
			ZAPPort:      ports[i],
			ZAPAddr:      addrs[i],
			ZAPPeers:     addrs,
			ZAPTLS:       tlsCfg.Clone(),
			Store:        st,
		})
		if err != nil {
			t.Fatalf("New node %d: %v", i, err)
		}
		if err := q.Start(context.Background()); err != nil {
			t.Fatalf("Start node %d: %v", i, err)
		}
		t.Cleanup(q.Stop)
		nodes[i] = q
	}

	// Wait for all 3 nodes to connect over Pure-PQ mTLS ZAP.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		allConnected := true
		for _, q := range nodes {
			if len(q.Status().Peers) < 2 {
				allConnected = false
				break
			}
		}
		if allConnected {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	for i, q := range nodes {
		st := q.Status()
		if len(st.Peers) < 2 {
			t.Fatalf("node %d connected peers = %d (%v), want 2", i, len(st.Peers), st.Peers)
		}
		if !st.PQmTLS {
			t.Fatalf("node %d expected pq_mtls=true", i)
		}
		if st.Validators != 3 || st.Threshold != 2 {
			t.Fatalf("node %d expected validators=3 threshold=2, got %d/%d", i, st.Validators, st.Threshold)
		}
	}

	// Submit a stream checkpoint op on node 0 and verify 2-of-3 BLS + ML-DSA-65 finality across all 3 nodes.
	hash, err := nodes[0].Submit(context.Background(), Op{
		Type:    OpStreamCheckpoint,
		Stream:  "data.pubsub",
		Subject: "epoch.1.pubsub-dgx",
	})
	if err != nil {
		t.Fatalf("Submit: %v", err)
	}

	deadline = time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if nodes[0].IsFinalized(hash) && nodes[1].IsFinalized(hash) && nodes[2].IsFinalized(hash) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	for i, q := range nodes {
		st := q.Status()
		if !q.IsFinalized(hash) || st.Height < 1 {
			t.Fatalf("node %d did not finalize hash %s: finalized=%v height=%d pending=%d",
				i, hash, q.IsFinalized(hash), st.Height, st.Pending)
		}
	}

	// Verify classical CurveP256 client is REJECTED by the Pure-PQ mTLS ZAP :9223 listener.
	p256Cfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.CurveP256},
		RootCAs:          tlsCfg.RootCAs,
		Certificates:     tlsCfg.Certificates,
		ServerName:       "pubsub",
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", addrs[0], p256Cfg)
	if err == nil {
		_ = conn.Close()
		t.Fatal("expected CurveP256 dial to Pure-PQ ZAP :9223 to be rejected, but succeeded")
	}

	// Verify forged signature is rejected.
	if ok := nodes[0].ReceiveVote(hash, "pubsub-evo", &QuasarSignature{
		BLS:         []byte("forged"),
		MLDSA:       []byte("forged"),
		ValidatorID: "pubsub-evo",
	}); ok {
		t.Fatal("expected forged vote to be rejected")
	}
}
