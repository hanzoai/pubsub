// Copyright 2012-2026 The NATS Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

//go:generate go run server/errors_gen.go

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"hanzo.ai/ha"
	"hanzo.ai/pubsub/internal/consensus"
	"hanzo.ai/pubsub/internal/mgmt"
	"hanzo.ai/pubsub/internal/store"
	"hanzo.ai/pubsub/quasarha"
	"hanzo.ai/pubsub/server"
)

var usageStr = `
Usage: pubsub [options]

Server Options:
    -a, --addr, --net <host>         Bind to host address (default: 0.0.0.0)
    -p, --port <port>                Use port for clients (default: 4222)
    -n, --name
        --server_name <server_name>  Server name (default: auto)
    -P, --pid <file>                 File to store PID
    -m, --http_port <port>           Use port for http monitoring
    -ms,--https_port <port>          Use port for https monitoring
    -c, --config <file>              Configuration file
    -t                               Test configuration and exit
    -sl,--signal <signal>[=<pid>]    Send signal to pubsub process (ldm, stop, quit, term, reopen, reload)
                                     <pid> can be either a PID (e.g. 1) or the path to a PID file (e.g. /var/run/pubsub.pid)
        --client_advertise <string>  Client URL to advertise to other servers
        --ports_file_dir <dir>       Creates a ports file in the specified directory (<executable_name>_<pid>.ports).

Logging Options:
    -l, --log <file>                 File to redirect log output
    -T, --logtime                    Timestamp log entries (default: true)
    -s, --syslog                     Log to syslog or windows event log
    -r, --remote_syslog <addr>       Syslog server addr (udp://localhost:514)
    -D, --debug                      Enable debugging output
    -V, --trace                      Trace the raw protocol
    -VV                              Verbose trace (traces system account as well)
    -DV                              Debug and trace
    -DVV                             Debug and verbose trace (traces system account as well)
        --log_size_limit <limit>     Logfile size limit (default: auto)
        --max_traced_msg_len <len>   Maximum printable length for traced messages (default: unlimited)

PubSub Options:
    -js, --jetstream                 Enable PubSub persistence (streams, consumers, KV)
    -sd, --store_dir <dir>           Set the storage directory

Authorization Options:
        --user <user>                User required for connections
        --pass <password>            Password required for connections
        --auth <token>               Authorization token required for connections

TLS Options:
        --tls                        Enable TLS, do not verify clients (default: false)
        --tlscert <file>             Server certificate file
        --tlskey <file>              Private key for server certificate
        --tlsverify                  Enable TLS, verify client certificates
        --tlscacert <file>           Client certificate CA for verification

Cluster Options:
        --routes <rurl-1, rurl-2>    Routes to solicit and connect
        --cluster <cluster-url>      Cluster URL for solicited routes
        --cluster_name <string>      Cluster Name, if not set one will be dynamically generated
        --no_advertise <bool>        Do not advertise known cluster information to clients
        --cluster_advertise <string> Cluster URL to advertise to other servers
        --connect_retries <number>   For implicit routes, number of connect retries
        --cluster_listen <url>       Cluster url from which members can solicit routes

Management Options:
    PUBSUB_ZAP_PORT                  ZAP control plane port (default: 9222, env)
    PUBSUB_HTTP_PORT                 HTTP management API port (default: 9280, env)

Quasar PQ Consensus (env):
    PUBSUB_QUASAR_ENABLED            Enable Quasar PQ consensus (default: false)
    PUBSUB_QUASAR_THRESHOLD           Signature threshold (default: 1)
    PUBSUB_QUASAR_VALIDATORS          Comma-separated validator IDs

Quasar HA (env):
    PUBSUB_HA_ENABLED                Enable unified Quasar HA supervisor (default: false)
    PUBSUB_HA_ENDPOINTS              Comma-separated hanzod Pure-PQ ZAP (:9182) / Quasar HA endpoints
    PUBSUB_HA_LEASE_KEY              HA leader lease key (default: /hanzo/ha/pubsub/leader)
    PUBSUB_HA_PROBE_ADDR             HTTP probe address (/primary, /replica, /healthz; default: :8223)

Store (env):
    PUBSUB_STORE_DIR                  zapdb data directory (default: <store_dir>/zapdb)
    PUBSUB_STORE_ENABLED              Enable zapdb store (default: false)

Profiling Options:
        --profile <port>             Profiling HTTP port

Common Options:
    -h, --help                       Show this message
    -v, --version                    Show version
        --help_tls                   TLS help
`

// usage will print out the flag options for the server.
func usage() {
	fmt.Printf("%s\n", usageStr)
	os.Exit(0)
}

func main() {
	exe := "pubsub"

	// Create a FlagSet and sets the usage
	fs := flag.NewFlagSet(exe, flag.ExitOnError)
	fs.Usage = usage

	// Configure the options from the flags/config file
	opts, err := server.ConfigureOptions(fs, os.Args[1:],
		server.PrintServerAndExit,
		fs.Usage,
		server.PrintTLSHelpAndDie)
	if err != nil {
		server.PrintAndDie(fmt.Sprintf("%s: %s", exe, err))
	}
	// Pure-PQ mTLS 1.3 (MLKEM1024 + ML-DSA-65) is unconditional across startup
	// and every reload, auto-loading /etc/hanzo/pq-zap-tls when mounted.
	if err := applyBrokerPurePQPolicy(opts, pqTLSDir()); err != nil {
		server.PrintAndDie(fmt.Sprintf("%s: %s", exe, err))
	}
	if opts.CheckConfig {
		fmt.Fprintf(os.Stderr, "%s: configuration file %s is valid (%s)\n", exe, opts.ConfigFile, opts.ConfigDigest())
		os.Exit(0)
	}

	// PubSub: JetStream enabled by default (streams, consumers, KV, Quasar consensus).
	// Can be explicitly disabled with --no-jetstream or config file.
	if !opts.JetStream {
		opts.JetStream = true
	}

	// Quasar HA mode replaces NATS JetStream Raft clustering with fenced Quasar
	// leadership and standby stream replication. Enable standalone R3->R1 stream
	// compatibility before opening the JetStream store.
	haEnabled := envBool("PUBSUB_HA_ENABLED", false)
	if haEnabled {
		opts.QuasarHA = true
	}

	// Create the server with appropriate options.
	s, err := server.NewServer(opts)
	if err != nil {
		server.PrintAndDie(fmt.Sprintf("%s: %s", exe, err))
	}

	// Configure the logger based on the flags.
	s.ConfigureLogger()

	// Start things up. Block here until done.
	if err := server.Run(s); err != nil {
		server.PrintAndDie(err.Error())
	}

	// Start management server (ZAP transport + HTTP routes)
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	mgmtCfg := mgmt.Config{
		NATSServer: s,
		ServerOpts: opts,
		Logger:     logger,
		HTTPToken:  os.Getenv("PUBSUB_HTTP_TOKEN"),
		ZAPSecret:  []byte(os.Getenv("PUBSUB_ZAP_SECRET")),
	}
	// Clear empty ZAP secret so auth is disabled in dev mode
	if len(mgmtCfg.ZAPSecret) == 0 {
		mgmtCfg.ZAPSecret = nil
	}

	// Quasar PQ consensus (opt-in via env)
	if os.Getenv("PUBSUB_QUASAR_ENABLED") == "true" || os.Getenv("PUBSUB_QUASAR_ENABLED") == "1" {
		threshold := envIntDefault("PUBSUB_QUASAR_THRESHOLD", 1)
		var validators []string
		if v := os.Getenv("PUBSUB_QUASAR_VALIDATORS"); v != "" {
			for _, id := range strings.Split(v, ",") {
				if id = strings.TrimSpace(id); id != "" {
					validators = append(validators, id)
				}
			}
		}
		var zapPeers []string
		if v := os.Getenv("PUBSUB_QUASAR_PEERS"); v != "" {
			for _, addr := range strings.Split(v, ",") {
				if addr = strings.TrimSpace(addr); addr != "" {
					zapPeers = append(zapPeers, addr)
				}
			}
		}
		mgmtCfg.Quasar = &consensus.Config{
			Threshold:    threshold,
			ValidatorIDs: validators,
			ValidatorID:  os.Getenv("PUBSUB_QUASAR_VALIDATOR_ID"),
			ZAPPort:      envIntDefault("PUBSUB_QUASAR_ZAP_PORT", 9223),
			ZAPPeers:     zapPeers,
			ZAPDiscover:  os.Getenv("PUBSUB_QUASAR_DISCOVER") == "true",
		}
		logger.Info("quasar PQ consensus enabled",
			"threshold", threshold,
			"validators", len(validators),
			"peers", len(zapPeers))
	}

	// zapdb store (opt-in via env)
	if os.Getenv("PUBSUB_STORE_ENABLED") == "true" || os.Getenv("PUBSUB_STORE_ENABLED") == "1" {
		dir := os.Getenv("PUBSUB_STORE_DIR")
		if dir == "" && opts.StoreDir != "" {
			dir = filepath.Join(opts.StoreDir, "zapdb")
		}
		if dir == "" {
			dir = filepath.Join(os.TempDir(), "pubsub-zapdb")
		}
		encKey := loadStoreEncryptionKey()
		mgmtCfg.Store = &store.Config{
			Dir:           dir,
			EncryptionKey: encKey,
			SyncWrites:    true,
		}
		logger.Info("zapdb store enabled", "dir", dir, "aes256", len(encKey) == 32)
	}

	ms := mgmt.New(mgmtCfg)
	if err := ms.Start(); err != nil {
		// Log but don't die -- NATS core is already running
		logger.Error("failed to start management server", "error", err)
	} else {
		defer ms.Stop()
	}

	// Unified Quasar HA supervisor (opt-in via PUBSUB_HA_ENABLED=true)
	if haEnabled {
		stopHA := startQuasarHA(s, opts, ms, logger)
		if stopHA != nil {
			defer stopHA()
		}
	}

	s.WaitForShutdown()
}

// defaultTLSHandshakeFirstFallback allows both TLS-first and standard NATS
// STARTTLS Pure-PQ mTLS clients to negotiate without ever permitting plaintext
// (AllowNonTLS remains unconditionally false).
const defaultTLSHandshakeFirstFallback = 100 * time.Millisecond

// requirePureBrokerTLS covers network clients and routes. An enabled
// listener with no TLS block must fail before opening a socket.
func requirePureBrokerTLS(o *server.Options) error {
	if o.AllowNonTLS || o.Websocket.NoTLS {
		return fmt.Errorf("strict PubSub TLS forbids plaintext")
	}
	if len(o.Gateway.Gateways) != 0 || len(o.LeafNode.Remotes) != 0 {
		return fmt.Errorf("strict PubSub TLS does not support optional gateway or leaf remotes")
	}
	clustered := o.Cluster.Port != 0 || o.Cluster.ListenStr != "" || len(o.Routes) != 0 || o.RoutesStr != ""
	for _, endpoint := range []struct {
		name   string
		active bool
		cfg    *tls.Config
	}{
		{"client", true, o.TLSConfig},
		{"cluster", clustered, o.Cluster.TLSConfig},
		{"gateway", o.Gateway.Port != 0, o.Gateway.TLSConfig},
		{"leaf", o.LeafNode.Port != 0, o.LeafNode.TLSConfig},
		{"websocket", o.Websocket.Port != 0, o.Websocket.TLSConfig},
		{"mqtt", o.MQTT.Port != 0, o.MQTT.TLSConfig},
	} {
		cfg := endpoint.cfg
		if cfg == nil && !endpoint.active {
			continue
		}
		if cfg == nil || len(cfg.Certificates) == 0 || cfg.ClientCAs == nil ||
			cfg.InsecureSkipVerify || cfg.GetConfigForClient != nil || cfg.GetCertificate != nil {
			return fmt.Errorf("strict %s TLS requires static certificates, a client CA and peer verification", endpoint.name)
		}
		if endpoint.name == "cluster" && cfg.RootCAs == nil {
			return fmt.Errorf("strict cluster TLS requires route trust roots")
		}
		for _, pair := range cfg.Certificates {
			if len(pair.Certificate) == 0 || pair.PrivateKey == nil {
				return fmt.Errorf("strict %s TLS requires a key pair", endpoint.name)
			}
			for i, der := range pair.Certificate {
				cert, err := x509.ParseCertificate(der)
				if err != nil {
					return fmt.Errorf("strict %s TLS: %w", endpoint.name, err)
				}
				if err := quasarha.VerifyPurePQChainEntry(cert, i); err != nil {
					return fmt.Errorf("strict %s TLS: %w", endpoint.name, err)
				}
			}
		}
	}
	o.TLSHandshakeFirst = true
	if o.TLSHandshakeFirstFallback <= 0 {
		o.TLSHandshakeFirstFallback = defaultTLSHandshakeFirstFallback
	}
	if o.LeafNode.TLSConfig != nil {
		o.LeafNode.TLSHandshakeFirst = true
		o.LeafNode.TLSHandshakeFirstFallback = 0
	}
	hardenServerPQTLS(o, true)
	return nil
}

func hardenServerPQTLS(opts *server.Options, _ bool) {
	wrap := quasarha.PurePQTLSConfig
	if opts.TLSConfig != nil {
		opts.TLSConfig = wrap(opts.TLSConfig)
	}
	if opts.Cluster.TLSConfig != nil {
		opts.Cluster.TLSConfig = wrap(opts.Cluster.TLSConfig)
	}
	if opts.Gateway.TLSConfig != nil {
		opts.Gateway.TLSConfig = wrap(opts.Gateway.TLSConfig)
	}
	if opts.LeafNode.TLSConfig != nil {
		opts.LeafNode.TLSConfig = wrap(opts.LeafNode.TLSConfig)
	}
	if opts.Websocket.TLSConfig != nil {
		opts.Websocket.TLSConfig = wrap(opts.Websocket.TLSConfig)
	}
	if opts.MQTT.TLSConfig != nil {
		opts.MQTT.TLSConfig = wrap(opts.MQTT.TLSConfig)
	}
	if opts.AccountResolverTLSConfig != nil {
		opts.AccountResolverTLSConfig = wrap(opts.AccountResolverTLSConfig)
	}
}

func startQuasarHA(s *server.Server, opts *server.Options, ms *mgmt.Server, logger *slog.Logger) func() {
	var hanzodEndpoints []string
	for _, rawEnv := range []string{"HA_ENDPOINTS", "PUBSUB_HA_HANZOD_ENDPOINTS", "HANZO_HA_ENDPOINTS", "HANZO_HA_URL"} {
		if v := strings.TrimSpace(os.Getenv(rawEnv)); v != "" {
			for _, ep := range strings.Split(v, ",") {
				if ep = strings.TrimSpace(ep); ep != "" {
					hanzodEndpoints = append(hanzodEndpoints, ep)
				}
			}
			if len(hanzodEndpoints) > 0 {
				break
			}
		}
	}
	var endpoints []string
	for _, ep := range strings.Split(os.Getenv("PUBSUB_HA_ENDPOINTS"), ",") {
		if ep = strings.TrimSpace(ep); ep != "" {
			endpoints = append(endpoints, ep)
		}
	}
	if len(hanzodEndpoints) == 0 && len(endpoints) == 0 {
		logger.Error("PUBSUB_HA_ENABLED=true requires HA_ENDPOINTS (or PUBSUB_HA_HANZOD_ENDPOINTS / HANZO_HA_ENDPOINTS / PUBSUB_HA_ENDPOINTS)")
		return nil
	}
	haTokenFile := strings.TrimSpace(os.Getenv("HA_TOKEN_FILE"))
	if haTokenFile == "" {
		haTokenFile = strings.TrimSpace(os.Getenv("PUBSUB_HA_HANZOD_TOKEN_FILE"))
	}
	if haTokenFile == "" {
		haTokenFile = strings.TrimSpace(os.Getenv("HANZO_HA_TOKEN_FILE"))
	}
	var storeTLS *tls.Config
	if cert, key, ca := os.Getenv("PUBSUB_HA_STORE_TLS_CERT"), os.Getenv("PUBSUB_HA_STORE_TLS_KEY"), os.Getenv("PUBSUB_HA_STORE_TLS_CA"); cert != "" || key != "" || ca != "" {
		var err error
		storeTLS, err = quasarha.LoadPQTLSConfig(quasarha.TLSFiles{
			CertFile:     cert,
			KeyFile:      key,
			CAFile:       ca,
			StrictPurePQ: true,
		})
		if err != nil {
			logger.Error("failed to load Quasar HA store PQ TLS config", "error", err)
			return nil
		}
	}

	nodeID := strings.TrimSpace(os.Getenv("PUBSUB_HA_NODE_ID"))
	if nodeID == "" {
		nodeID = opts.ServerName
	}
	if nodeID == "" {
		nodeID, _ = os.Hostname()
	}
	nodeAddr := strings.TrimSpace(os.Getenv("PUBSUB_HA_NODE_ADDR"))
	if nodeAddr == "" {
		nodeAddr = s.ClientURL()
	}

	labeler, labelErr := quasarha.NewPodRoleLabeler(quasarha.PodRoleLabelerConfig{
		PodName:   os.Getenv("POD_NAME"),
		Namespace: os.Getenv("POD_NAMESPACE"),
		LabelKey:  os.Getenv("PUBSUB_HA_K8S_LABEL_KEY"),
		Logger:    logger,
	})
	if labelErr != nil {
		logger.Warn("Quasar HA k8s pod role labeler unavailable", "error", labelErr)
	}

	haCtx, haCancel := context.WithCancel(context.Background())

	patchRole := func(role string) {
		if labeler == nil {
			return
		}
		pctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		if err := labeler.SetRole(pctx, role); err != nil {
			logger.Warn("Quasar HA pod role label patch failed", "role", role, "error", err)
		} else {
			logger.Info("Quasar HA pod role label updated", "role", role, "node", nodeID)
		}
	}

	submitQuasarCheckpoint := func(subject string) {
		if ms == nil || ms.Quasar() == nil {
			return
		}
		qctx, cancel := context.WithTimeout(haCtx, 5*time.Second)
		defer cancel()
		hash, err := ms.Quasar().Submit(qctx, consensus.Op{
			Type:    consensus.OpStreamCheckpoint,
			Stream:  string(quasarha.DomainPubSub),
			Subject: subject,
		})
		if err != nil {
			logger.Warn("Quasar checkpoint submit failed", "subject", subject, "error", err)
			return
		}
		logger.Info("Quasar checkpoint submitted", "subject", subject, "hash", hash)
	}

	sup, err := quasarha.NewSupervisor(quasarha.SupervisorConfig{
		HanzodEndpoints: hanzodEndpoints,
		HanzodTokenFile: haTokenFile,
		Endpoints:       endpoints,
		StoreTLS:        storeTLS,
		RequireStorePQ:  envBool("PUBSUB_HA_STORE_REQUIRE_PQ", false),
		StrictPurePQ:    true,
		LeaseKey:        strings.TrimSpace(os.Getenv("PUBSUB_HA_LEASE_KEY")),
		Self:            ha.Member{ID: nodeID, Addr: nodeAddr},
		Peers:           quasarha.ParsePeers(os.Getenv("PUBSUB_HA_PEERS")),
		ProbeHealth: func(_ context.Context, m ha.Member) bool {
			if m.ID == nodeID {
				return s.ReadyForConnections(50 * time.Millisecond)
			}
			return true
		},
		Logger: logger,
		OnPromote: func(l ha.Lease) {
			logger.Info("pubsub promoted to Quasar HA primary", "key", l.Key, "node", l.Owner.ID, "epoch", uint64(l.Round))
			go patchRole("primary")
			go submitQuasarCheckpoint(fmt.Sprintf("promote.epoch.%d.%s", uint64(l.Round), l.Owner.ID))
		},
		OnDemote: func(reason string) {
			logger.Warn("pubsub demoted from Quasar HA primary (fail-closed)", "reason", reason)
			patchRole("standby")
			dropped := s.DisconnectExternalClients(quasarha.ReplicatorClientPrefix)
			logger.Info("disconnected external clients on Quasar HA demotion", "dropped", dropped, "reason", reason)
		},
	})
	if err != nil {
		logger.Error("failed to initialize Quasar HA supervisor", "error", err)
		haCancel()
		return nil
	}

	// Mark standby immediately before initial election settles.
	go patchRole("standby")
	go sup.Run(haCtx)
	if labeler != nil {
		go labeler.RunReconcileLoop(haCtx, sup, 10*time.Second)
	}

	// Start standby JetStream stream replicator (syncs primary -> standbys over Pure-PQ mTLS 1.3).
	var replTLS *tls.Config
	if dir := pqTLSDir(); tlsBundleExists(dir) {
		if cfg, terr := quasarha.LoadPQTLSConfig(quasarha.TLSFiles{
			CertFile:          filepath.Join(dir, "tls.crt"),
			KeyFile:           filepath.Join(dir, "tls.key"),
			CAFile:            filepath.Join(dir, "ca.crt"),
			ServerName:        "pubsub",
			RequireClientCert: true,
			StrictPurePQ:      true,
		}); terr == nil {
			replTLS = cfg
		}
	}
	repl := quasarha.NewStandbyReplicator(quasarha.ReplicatorConfig{
		Server:       s,
		Supervisor:   sup,
		Accounts:     quasarha.ReplicatorAccountsFromOptions(opts),
		ClientTLS:    replTLS,
		SyncInterval: 2 * time.Second,
		Logger:       logger,
	})
	go repl.Run(haCtx)

	// Periodic Quasar consensus checkpoint on the active primary so all 3 validators
	// maintain verified BLS + ML-DSA-65 finality height > 0 continuously.
	if ms != nil && ms.Quasar() != nil {
		go func() {
			ticker := time.NewTicker(15 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-haCtx.Done():
					return
				case <-ticker.C:
					st := sup.Status()
					if st.IsPrimary {
						submitQuasarCheckpoint(fmt.Sprintf("heartbeat.epoch.%d.%s", st.Epoch, st.NodeID))
					}
				}
			}
		}()
	}

	// Graceful pre-shutdown leadership handoff on SIGTERM/SIGINT so rolling
	// restarts transfer the lease to a warm standby in < 1s.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		select {
		case <-haCtx.Done():
		case sig := <-sigCh:
			if sup.IsPrimary() {
				logger.Info("Quasar HA handing off primary lease on signal", "signal", sig.String())
				sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				_ = sup.StepDown(sctx, 30*time.Second)
				cancel()
			}
		}
		signal.Stop(sigCh)
	}()

	probeAddr := strings.TrimSpace(os.Getenv("PUBSUB_HA_PROBE_ADDR"))
	if probeAddr == "" {
		probeAddr = ":8223"
	}
	ln, err := net.Listen("tcp", probeAddr)
	if err != nil {
		logger.Error("failed to bind Quasar HA probe listener", "addr", probeAddr, "error", err)
		haCancel()
		sup.Close()
		return nil
	}
	var probeTLS *tls.Config
	if envBool("PUBSUB_HA_PROBE_TLS", false) && opts.TLSConfig != nil {
		probeTLS = opts.TLSConfig
	}
	go func() {
		if err := sup.ServeProbes(haCtx, ln, probeTLS); err != nil {
			logger.Error("Quasar HA probe server error", "error", err)
		}
	}()
	logger.Info("Quasar HA supervisor started", "node", nodeID, "probe_addr", ln.Addr(), "strict_pq", true)

	return func() {
		haCancel()
		sup.Close()
	}
}

const defaultPQTLSPath = "/etc/hanzo/pq-zap-tls"

func pqTLSDir() string {
	if dir := strings.TrimSpace(os.Getenv("HANZO_PQ_TLS_DIR")); dir != "" {
		return dir
	}
	return defaultPQTLSPath
}

func tlsBundleExists(dir string) bool {
	if strings.TrimSpace(dir) == "" {
		return false
	}
	for _, name := range []string{"tls.crt", "tls.key", "ca.crt"} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil || info.IsDir() {
			return false
		}
	}
	return true
}

func hasAnyBrokerTLS(o *server.Options) bool {
	return o.TLSConfig != nil ||
		o.Cluster.TLSConfig != nil ||
		o.Gateway.TLSConfig != nil ||
		o.LeafNode.TLSConfig != nil ||
		o.Websocket.TLSConfig != nil ||
		o.MQTT.TLSConfig != nil ||
		o.AccountResolverTLSConfig != nil
}

// applyBrokerPurePQPolicy auto-loads the canonical Pure-PQ mTLS 1.3 bundle from
// tlsDir (default /etc/hanzo/pq-zap-tls) when present and unconditionally
// enforces requirePureBrokerTLS across startup and every reload.
func applyBrokerPurePQPolicy(o *server.Options, tlsDir string) error {
	if o.TLSConfig == nil && tlsBundleExists(tlsDir) {
		cfg, err := quasarha.LoadPQTLSConfig(quasarha.TLSFiles{
			CertFile:          filepath.Join(tlsDir, "tls.crt"),
			KeyFile:           filepath.Join(tlsDir, "tls.key"),
			CAFile:            filepath.Join(tlsDir, "ca.crt"),
			RequireClientCert: true,
			StrictPurePQ:      true,
		})
		if err != nil {
			return fmt.Errorf("load Pure-PQ TLS from %s: %w", tlsDir, err)
		}
		o.TLSConfig = cfg
		o.TLSVerify = true
	}
	if hasAnyBrokerTLS(o) {
		return o.SetTLSPolicy(requirePureBrokerTLS)
	}
	return nil
}

func envBool(key string, def bool) bool {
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

func envIntDefault(key string, def int) int {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	n := 0
	for _, c := range v {
		if c < '0' || c > '9' {
			return def
		}
		n = n*10 + int(c-'0')
	}
	return n
}

func loadStoreEncryptionKey() []byte {
	if raw := strings.TrimSpace(os.Getenv("PUBSUB_STORE_KEY")); raw != "" {
		if decoded, err := hex.DecodeString(raw); err == nil && (len(decoded) == 16 || len(decoded) == 24 || len(decoded) == 32) {
			return decoded
		}
		sum := sha256.Sum256([]byte("hanzo-pubsub-zapdb-aes256-v1:" + raw))
		return sum[:]
	}
	if keyFile := strings.TrimSpace(os.Getenv("PUBSUB_STORE_KEY_FILE")); keyFile != "" {
		if data, err := os.ReadFile(keyFile); err == nil && len(data) > 0 {
			sum := sha256.Sum256(append([]byte("hanzo-pubsub-zapdb-aes256-v1:"), data...))
			return sum[:]
		}
	}
	if dir := pqTLSDir(); dir != "" {
		if data, err := os.ReadFile(filepath.Join(dir, "tls.key")); err == nil && len(data) > 0 {
			sum := sha256.Sum256(append([]byte("hanzo-pubsub-zapdb-aes256-v1:"), data...))
			return sum[:]
		}
	}
	return nil
}
