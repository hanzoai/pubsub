// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package main

import (
	"crypto/tls"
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
