// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

// Command pubsubha runs the unified Quasar HA supervisor and optional Pure-PQ
// TLS 1.3 (ML-KEM-1024 + ML-DSA-65) listener/proxy for Hanzo PubSub.
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"hanzo.ai/ha"
	"hanzo.ai/pubsub/quasarha"
)

func main() {
	host, _ := os.Hostname()
	var (
		hanzodEndpoints   = flag.String("hanzod-endpoints", envDefault("HA_ENDPOINTS", envDefault("PUBSUB_HA_HANZOD_ENDPOINTS", envDefault("HANZO_HA_ENDPOINTS", ""))), "comma-separated hanzod /v1/ha endpoints")
		hanzodTokenFile   = flag.String("hanzod-token-file", envDefault("HA_TOKEN_FILE", envDefault("PUBSUB_HA_HANZOD_TOKEN_FILE", envDefault("HANZO_HA_TOKEN_FILE", ""))), "bearer token file for hanzod /v1/ha/leases")
		endpoints         = flag.String("endpoints", envDefault("PUBSUB_HA_ENDPOINTS", ""), "comma-separated hanzod Pure-PQ ZAP (:9182) / Quasar HA endpoints")
		leaseKey          = flag.String("lease-key", envDefault("PUBSUB_HA_LEASE_KEY", quasarha.DefaultLeaseKey), "HA leader lease key")
		nodeID            = flag.String("node-id", envDefault("PUBSUB_HA_NODE_ID", host), "stable node ID")
		nodeAddr          = flag.String("node-addr", envDefault("PUBSUB_HA_NODE_ADDR", ""), "advertised node address")
		peersSpec         = flag.String("peers", envDefault("PUBSUB_HA_PEERS", ""), "comma-separated peer list (id=addr,...)")
		probeAddr         = flag.String("probe-addr", envDefault("PUBSUB_HA_PROBE_ADDR", ":8223"), "HTTP probe listen address (/primary, /replica, /healthz)")
		leaseTTL          = flag.Duration("lease-ttl", envDurationDefault("PUBSUB_HA_LEASE_TTL", 15*time.Second), "leader lease TTL")
		renewInterval     = flag.Duration("renew-interval", envDurationDefault("PUBSUB_HA_RENEW_INTERVAL", 4*time.Second), "leader lease renewal interval")
		reconcileInterval = flag.Duration("reconcile-interval", envDurationDefault("PUBSUB_HA_RECONCILE_INTERVAL", 1*time.Second), "HA reconciliation interval")

		// Store (Pure-PQ ZAP / hanzod) TLS options
		storeCert      = flag.String("store-tls-cert", envDefault("PUBSUB_HA_STORE_TLS_CERT", ""), "HA store client TLS certificate PEM")
		storeKey       = flag.String("store-tls-key", envDefault("PUBSUB_HA_STORE_TLS_KEY", ""), "HA store client TLS private key PEM")
		storeCA        = flag.String("store-tls-ca", envDefault("PUBSUB_HA_STORE_TLS_CA", ""), "HA store CA PEM")
		storeRequirePQ = flag.Bool("store-require-pq", envBoolDefault("PUBSUB_HA_STORE_REQUIRE_PQ", false), "fail closed if store TLS is not configured")

		// Pure-PQ TLS listener/proxy options
		proxyListen         = flag.String("proxy-listen", envDefault("PUBSUB_HA_PROXY_LISTEN", ""), "optional Pure-PQ TLS proxy listen address")
		proxyTarget         = flag.String("proxy-target", envDefault("PUBSUB_HA_PROXY_TARGET", ""), "optional Pure-PQ TLS proxy backend address")
		proxyRequirePrimary = flag.Bool("proxy-require-primary", envBoolDefault("PUBSUB_HA_PROXY_REQUIRE_PRIMARY", false), "gate proxy connections on fenced primary leadership")
		tlsCert             = flag.String("tls-cert", envDefault("PUBSUB_PQ_TLS_CERT", ""), "server TLS certificate PEM (ML-DSA-65)")
		tlsKey              = flag.String("tls-key", envDefault("PUBSUB_PQ_TLS_KEY", ""), "server TLS private key PEM (ML-DSA-65)")
		tlsCA               = flag.String("tls-ca", envDefault("PUBSUB_PQ_TLS_CA", ""), "CA certificate PEM (ML-DSA-65)")
		tlsVerifyClient     = flag.Bool("tls-verify-client", envBoolDefault("PUBSUB_PQ_TLS_VERIFY", true), "require and verify client certificates (mTLS)")
		tlsStrictPQ         = flag.Bool("tls-strict-pq", envBoolDefault("PUBSUB_PQ_TLS_STRICT", true), "enforce 100% pure PQ (MLKEM1024 + ML-DSA only)")
		probeTLS            = flag.Bool("probe-tls", envBoolDefault("PUBSUB_HA_PROBE_TLS", false), "serve HTTP probes over Pure-PQ TLS")
	)
	flag.Parse()

	if !*tlsStrictPQ {
		fmt.Fprintln(os.Stderr, "pubsubha: --tls-strict-pq=false / PUBSUB_PQ_TLS_STRICT=false cannot disable unconditional Pure-PQ mTLS 1.3")
		os.Exit(2)
	}
	if !*tlsVerifyClient {
		fmt.Fprintln(os.Stderr, "pubsubha: --tls-verify-client=false / PUBSUB_PQ_TLS_VERIFY=false cannot disable unconditional mTLS")
		os.Exit(2)
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	hanzodEpList := splitCSV(*hanzodEndpoints)
	epList := splitCSV(*endpoints)
	if len(hanzodEpList) == 0 && len(epList) == 0 {
		fmt.Fprintln(os.Stderr, "pubsubha: --hanzod-endpoints or --endpoints is required")
		os.Exit(2)
	}

	var storeTLS *tls.Config
	if *storeCert != "" || *storeKey != "" || *storeCA != "" {
		var err error
		storeTLS, err = quasarha.LoadPQTLSConfig(quasarha.TLSFiles{
			CertFile:          *storeCert,
			KeyFile:           *storeKey,
			CAFile:            *storeCA,
			RequireClientCert: true,
			StrictPurePQ:      true,
		})
		if err != nil {
			logger.Error("failed to load store PQ TLS config", "error", err)
			os.Exit(1)
		}
	}

	var serverTLS *tls.Config
	if *tlsCert != "" || *tlsKey != "" {
		var err error
		serverTLS, err = quasarha.LoadPQTLSConfig(quasarha.TLSFiles{
			CertFile:          *tlsCert,
			KeyFile:           *tlsKey,
			CAFile:            *tlsCA,
			RequireClientCert: true,
			StrictPurePQ:      true,
		})
		if err != nil {
			logger.Error("failed to load server PQ TLS config", "error", err)
			os.Exit(1)
		}
	}

	var proxy *quasarha.PQProxy
	sup, err := quasarha.NewSupervisor(quasarha.SupervisorConfig{
		HanzodEndpoints:   hanzodEpList,
		HanzodTokenFile:   *hanzodTokenFile,
		Endpoints:         epList,
		StoreTLS:          storeTLS,
		RequireStorePQ:    *storeRequirePQ,
		StrictPurePQ:      *tlsStrictPQ,
		LeaseKey:          *leaseKey,
		Self:              ha.Member{ID: *nodeID, Addr: *nodeAddr},
		Peers:             quasarha.ParsePeers(*peersSpec),
		LeaseTTL:          *leaseTTL,
		RenewInterval:     *renewInterval,
		ReconcileInterval: *reconcileInterval,
		Logger:            logger,
		OnPromote: func(l ha.Lease) {
			logger.Info("promoted to fenced primary", "key", l.Key, "node", l.Owner.ID, "epoch", uint64(l.Round))
		},
		OnDemote: func(reason string) {
			logger.Warn("demoted from primary (fail-closed)", "reason", reason)
			if proxy != nil && *proxyRequirePrimary {
				proxy.DrainActiveConns()
			}
		},
	})
	if err != nil {
		logger.Error("failed to create quasarha supervisor", "error", err)
		os.Exit(1)
	}
	defer sup.Close()

	if *proxyListen != "" {
		if *proxyTarget == "" {
			logger.Error("--proxy-target is required when --proxy-listen is set")
			os.Exit(2)
		}
		var gate *quasarha.Supervisor
		if *proxyRequirePrimary {
			gate = sup
		}
		proxy, err = quasarha.NewPQProxy(quasarha.PQProxyConfig{
			TargetAddr:     *proxyTarget,
			ServerTLS:      serverTLS,
			StrictPurePQ:   *tlsStrictPQ,
			RequirePrimary: gate,
			Logger:         logger,
		})
		if err != nil {
			logger.Error("failed to create Pure-PQ TLS proxy", "error", err)
			os.Exit(1)
		}
		if err := proxy.Start(*proxyListen); err != nil {
			logger.Error("failed to start Pure-PQ TLS proxy", "listen", *proxyListen, "error", err)
			os.Exit(1)
		}
		defer proxy.Close()
		logger.Info("Pure-PQ TLS proxy listening", "addr", proxy.Addr(), "target", *proxyTarget, "strict_pq", *tlsStrictPQ)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go sup.Run(ctx)

	ln, err := net.Listen("tcp", *probeAddr)
	if err != nil {
		logger.Error("failed to bind probe listener", "addr", *probeAddr, "error", err)
		os.Exit(1)
	}
	var probeTLSCfg *tls.Config
	if *probeTLS {
		probeTLSCfg = serverTLS
	}
	logger.Info("pubsubha supervisor started", "node", *nodeID, "lease_key", *leaseKey, "probe_addr", ln.Addr())
	if err := sup.ServeProbes(ctx, ln, probeTLSCfg); err != nil {
		logger.Error("probe server exited with error", "error", err)
		os.Exit(1)
	}
}

func envDefault(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envBoolDefault(key string, def bool) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	switch v {
	case "true", "1", "yes":
		return true
	case "false", "0", "no":
		return false
	default:
		return def
	}
}

func envDurationDefault(key string, def time.Duration) time.Duration {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			return d
		}
	}
	return def
}

func splitCSV(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}
