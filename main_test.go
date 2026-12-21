// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package main

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"hanzo.ai/pubsub/quasarha"
	"hanzo.ai/pubsub/server"
)

func TestHardenServerPQTLS(t *testing.T) {
	newOpts := func() *server.Options {
		classical := func() *tls.Config {
			return &tls.Config{
				MinVersion:       tls.VersionTLS12,
				CurvePreferences: []tls.CurveID{tls.CurveP256, tls.X25519},
			}
		}
		return &server.Options{
			TLSConfig:                classical(),
			AccountResolverTLSConfig: classical(),
			Cluster:                  server.ClusterOpts{TLSConfig: classical()},
			Gateway:                  server.GatewayOpts{TLSConfig: classical()},
			LeafNode:                 server.LeafNodeOpts{TLSConfig: classical()},
			Websocket:                server.WebsocketOpts{TLSConfig: classical()},
			MQTT:                     server.MQTTOpts{TLSConfig: classical()},
		}
	}

	t.Run("strict_pure_pq", func(t *testing.T) {
		opts := newOpts()
		hardenServerPQTLS(opts, true)
		configs := map[string]*tls.Config{
			"client":           opts.TLSConfig,
			"cluster":          opts.Cluster.TLSConfig,
			"gateway":          opts.Gateway.TLSConfig,
			"leafnode":         opts.LeafNode.TLSConfig,
			"websocket":        opts.Websocket.TLSConfig,
			"mqtt":             opts.MQTT.TLSConfig,
			"account_resolver": opts.AccountResolverTLSConfig,
		}
		for name, cfg := range configs {
			if cfg.MinVersion != tls.VersionTLS13 || cfg.MaxVersion != tls.VersionTLS13 {
				t.Fatalf("%s: expected TLS 1.3 only, got min=%x max=%x", name, cfg.MinVersion, cfg.MaxVersion)
			}
			if len(cfg.CurvePreferences) != 1 || cfg.CurvePreferences[0] != tls.MLKEM1024 {
				t.Fatalf("%s: expected [MLKEM1024], got %v", name, cfg.CurvePreferences)
			}
			if cfg.VerifyConnection == nil {
				t.Fatalf("%s: expected VerifyConnection enforcement hook", name)
			}
		}
	})

	t.Run("non_strict_arg_still_enforces_pure_pq", func(t *testing.T) {
		opts := newOpts()
		hardenServerPQTLS(opts, false)
		got := opts.Cluster.TLSConfig.CurvePreferences
		if len(got) != 1 || got[0] != tls.MLKEM1024 {
			t.Fatalf("cluster curves = %v, want [MLKEM1024] unconditionally", got)
		}
	})
}

func TestPureBrokerRequiresClientAndRouteTLS(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, ClientCAs: x509.NewCertPool(), RootCAs: x509.NewCertPool()}
	for name, o := range map[string]*server.Options{
		"no_client_tls":        {},
		"no_route_tls":         {TLSConfig: cfg, Cluster: server.ClusterOpts{Port: 6222}},
		"outbound_routes_only": {TLSConfig: cfg, RoutesStr: "nats://peer:6222"},
		"plaintext":            {TLSConfig: cfg, AllowNonTLS: true},
		"mqtt":                 {TLSConfig: cfg, MQTT: server.MQTTOpts{Port: 1883}},
		"skip_verify":          {TLSConfig: &tls.Config{Certificates: cfg.Certificates, ClientCAs: cfg.ClientCAs, InsecureSkipVerify: true}},
		"missing_CA":           {TLSConfig: &tls.Config{Certificates: cfg.Certificates}},
	} {
		if o.SetTLSPolicy(requirePureBrokerTLS) == nil {
			t.Errorf("accepted %s", name)
		}
	}
	o := &server.Options{TLSConfig: cfg, Cluster: server.ClusterOpts{Port: 6222, TLSConfig: cfg}}
	if err := o.SetTLSPolicy(requirePureBrokerTLS); err != nil {
		t.Fatal(err)
	}
	if o.TLSHandshakeFirstFallback != defaultTLSHandshakeFirstFallback {
		t.Fatalf("TLSHandshakeFirstFallback = %v, want %v", o.TLSHandshakeFirstFallback, defaultTLSHandshakeFirstFallback)
	}
	for _, tc := range []*tls.Config{o.TLSConfig, o.Cluster.TLSConfig} {
		if tc.ClientAuth != tls.RequireAndVerifyClientCert || !o.TLSHandshakeFirst || tc.VerifyConnection == nil || len(tc.CurvePreferences) != 1 || tc.CurvePreferences[0] != tls.MLKEM1024 {
			t.Fatal("did not require pure mTLS before protocol exchange")
		}
	}
}

func TestApplyBrokerPurePQPolicy_AutoLoadAndIgnoreLegacyEnv(t *testing.T) {
	dir := t.TempDir()
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Add(-time.Minute)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-pubsub-ca"},
		NotBefore:             now,
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "hanzo-pq-zap.internal"},
		DNSNames:     []string{"hanzo-pq-zap.internal"},
		NotBefore:    now,
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, leafKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafKeyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ca.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tls.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tls.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: leafKeyDER}), 0o600); err != nil {
		t.Fatal(err)
	}

	// Leftover legacy PQ toggle env vars must never crash or weaken Pure-PQ mTLS 1.3.
	t.Setenv("PUBSUB_PQ_TLS", "false")
	t.Setenv("PUBSUB_PQ_TLS_STRICT", "false")
	t.Setenv("HANZO_PQ_CRYPTO_SUITE", "invalid")

	opts := &server.Options{}
	if err := applyBrokerPurePQPolicy(opts, dir); err != nil {
		t.Fatalf("applyBrokerPurePQPolicy: %v", err)
	}
	if opts.TLSConfig == nil || opts.TLSConfig.ClientAuth != tls.RequireAndVerifyClientCert ||
		len(opts.TLSConfig.CurvePreferences) != 1 || opts.TLSConfig.CurvePreferences[0] != tls.MLKEM1024 {
		t.Fatalf("expected auto-loaded unconditional Pure-PQ mTLS 1.3 config, got %+v", opts.TLSConfig)
	}

	// Default dir resolves to /etc/hanzo/pq-zap-tls when HANZO_PQ_TLS_DIR is unset.
	t.Setenv("HANZO_PQ_TLS_DIR", "")
	if got := pqTLSDir(); got != defaultPQTLSPath {
		t.Fatalf("pqTLSDir() = %q, want %q", got, defaultPQTLSPath)
	}

	// Store encryption key falls back to pqTLSDir()/tls.key.
	t.Setenv("PUBSUB_STORE_KEY", "")
	t.Setenv("PUBSUB_STORE_KEY_FILE", "")
	t.Setenv("HANZO_PQ_TLS_DIR", dir)
	if key := loadStoreEncryptionKey(); len(key) != 32 {
		t.Fatalf("loadStoreEncryptionKey len = %d, want 32", len(key))
	}
}

func TestPureBrokerDualModeSTARTTLSAndTLSFirst(t *testing.T) {
	dir := t.TempDir()
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Add(-time.Minute)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-pubsub-ca"},
		NotBefore:             now,
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    now,
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, leafKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafKeyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	for name, blk := range map[string]*pem.Block{
		"ca.crt":  {Type: "CERTIFICATE", Bytes: caDER},
		"tls.crt": {Type: "CERTIFICATE", Bytes: leafDER},
		"tls.key": {Type: "PRIVATE KEY", Bytes: leafKeyDER},
	} {
		if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(blk), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	opts := &server.Options{Host: "127.0.0.1", Port: -1}
	if err := applyBrokerPurePQPolicy(opts, dir); err != nil {
		t.Fatalf("applyBrokerPurePQPolicy: %v", err)
	}
	srv, err := server.NewServer(opts)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	go srv.Start()
	defer srv.Shutdown()
	if !srv.ReadyForConnections(5 * time.Second) {
		t.Fatal("server not ready")
	}

	clientTLS, err := quasarha.LoadPQTLSConfig(quasarha.TLSFiles{
		CertFile:     filepath.Join(dir, "tls.crt"),
		KeyFile:      filepath.Join(dir, "tls.key"),
		CAFile:       filepath.Join(dir, "ca.crt"),
		StrictPurePQ: true,
	})
	if err != nil {
		t.Fatalf("LoadPQTLSConfig: %v", err)
	}
	clientTLS.ServerName = "localhost"

	// 1. Standard NATS STARTTLS Pure-PQ mTLS 1.3 client (used by hanzo-cloud, kafka, o11y-agent).
	nc1, err := nats.Connect(srv.ClientURL(), nats.Secure(clientTLS), nats.Timeout(2*time.Second))
	if err != nil {
		t.Fatalf("standard STARTTLS Pure-PQ client failed: %v", err)
	}
	if err := nc1.Flush(); err != nil {
		t.Fatalf("STARTTLS flush: %v", err)
	}
	nc1.Close()

	// 2. TLS-First Pure-PQ mTLS 1.3 client.
	nc2, err := nats.Connect(srv.ClientURL(), nats.TLSHandshakeFirst(), nats.Secure(clientTLS), nats.Timeout(2*time.Second))
	if err != nil {
		t.Fatalf("TLS-first Pure-PQ client failed: %v", err)
	}
	if err := nc2.Flush(); err != nil {
		t.Fatalf("TLS-first flush: %v", err)
	}
	nc2.Close()

	// 3. Plaintext client MUST still be rejected fail-closed.
	if nc3, err := nats.Connect(srv.ClientURL(), nats.Timeout(500*time.Millisecond)); err == nil {
		nc3.Close()
		t.Fatal("plaintext client unexpectedly connected")
	}
}
