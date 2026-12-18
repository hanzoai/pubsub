// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package main

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"testing"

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

	t.Run("non_strict_pq_fallback", func(t *testing.T) {
		opts := newOpts()
		hardenServerPQTLS(opts, false)
		got := opts.Cluster.TLSConfig.CurvePreferences
		if len(got) != 2 || got[0] != tls.MLKEM1024 || got[1] != tls.X25519MLKEM768 {
			t.Fatalf("cluster curves = %v, want [MLKEM1024 X25519MLKEM768]", got)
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
		"fallback":             {TLSConfig: cfg, TLSHandshakeFirstFallback: 1},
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
	for _, tc := range []*tls.Config{o.TLSConfig, o.Cluster.TLSConfig} {
		if tc.ClientAuth != tls.RequireAndVerifyClientCert || !o.TLSHandshakeFirst || tc.VerifyConnection == nil || len(tc.CurvePreferences) != 1 || tc.CurvePreferences[0] != tls.MLKEM1024 {
			t.Fatal("did not require pure mTLS before protocol exchange")
		}
	}
}

func TestNativeFleetMode(t *testing.T) {
	t.Setenv("HANZO_PQ_CRYPTO_SUITE", "mlkem1024-mldsa65")
	t.Setenv("PUBSUB_PQ_TLS", "true")
	t.Setenv("PUBSUB_PQ_TLS_STRICT", "true")
	if ok, err := nativeFleetMode(); !ok || err != nil {
		t.Fatalf("suite rejected: %v", err)
	}
	t.Setenv("PUBSUB_PQ_TLS_STRICT", "false")
	if _, err := nativeFleetMode(); err == nil {
		t.Fatal("accepted downgrade")
	}
	t.Setenv("PUBSUB_PQ_TLS_STRICT", "true")
	t.Setenv("HANZO_PQ_CRYPTO_SUITE", "invalid")
	if _, err := nativeFleetMode(); err == nil {
		t.Fatal("ignored unrecognized suite")
	}
}

func TestOneCoordinationPlane(t *testing.T) {
	opts := &server.Options{}
	for _, key := range []string{"PUBSUB_QUASAR_MEMBERS", "PUBSUB_HA_LEASE_KEY", "PUBSUB_HA_PEERS", "PUBSUB_QUASAR_VALIDATOR_ID", "PUBSUB_QUASAR_VALIDATORS", "PUBSUB_QUASAR_THRESHOLD", "PUBSUB_QUASAR_PEERS", "PUBSUB_QUASAR_ZAP_PORT", "PUBSUB_QUASAR_DISCOVER", "PUBSUB_HA_ENABLED", "PUBSUB_QUASAR_ENABLED"} {
		t.Setenv(key, "")
	}
	if err := validateCoordination(opts, false); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"PUBSUB_HA_LEASE_KEY", "PUBSUB_HA_PEERS", "PUBSUB_QUASAR_VALIDATORS", "PUBSUB_QUASAR_ZAP_PORT", "PUBSUB_HA_ENABLED", "PUBSUB_QUASAR_ENABLED"} {
		t.Setenv(key, "1")
		if validateCoordination(opts, false) == nil {
			t.Fatalf("standalone accepted %s", key)
		}
		t.Setenv(key, "")
	}
}
