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
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"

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

Quasar HA (required for clustered JetStream):
    PUBSUB_QUASAR_MEMBERS            Fixed broker server names, comma-separated
    PUBSUB_QUASAR_KEY_FILE           Shared 32-byte log encryption key file
    PUBSUB_HA_ENDPOINTS              Scoped gateways on one hanzod Quasar quorum
    PUBSUB_HA_STORE_TLS_CERT         Broker client certificate
    PUBSUB_HA_STORE_TLS_KEY          Broker client private key
    PUBSUB_HA_STORE_TLS_CA           Gateway trust roots
    PUBSUB_PQ_TLS                    Harden client and route TLS
    PUBSUB_PQ_TLS_STRICT             Require ML-KEM-1024 and ML-DSA
    PUBSUB_HA_ENABLED                Expose read-only Quasar HA probes
    PUBSUB_HA_PROBE_ADDR             /primary /replica /healthz (default 127.0.0.1:8223)
    PUBSUB_HA_PROBE_TLS              Require mutual TLS on the probe listener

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
	// The same policy must cover --test, startup and every reload.
	native, suiteErr := nativeFleetMode()
	if suiteErr != nil {
		server.PrintAndDie(fmt.Sprintf("%s: %s", exe, suiteErr))
	}
	if native || envBool("PUBSUB_PQ_TLS", false) || envBool("PUBSUB_PQ_TLS_STRICT", false) {
		if native || envBool("PUBSUB_PQ_TLS_STRICT", true) {
			if err := opts.SetTLSPolicy(requirePureBrokerTLS); err != nil {
				server.PrintAndDie(fmt.Sprintf("%s: %s", exe, err))
			}
		} else {
			hardenServerPQTLS(opts, false)
		}
	}
	if err := validateCoordination(opts, native); err != nil {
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

	// zapdb store (opt-in via env)
	if os.Getenv("PUBSUB_STORE_ENABLED") == "true" || os.Getenv("PUBSUB_STORE_ENABLED") == "1" {
		dir := os.Getenv("PUBSUB_STORE_DIR")
		if dir == "" && opts.StoreDir != "" {
			dir = filepath.Join(opts.StoreDir, "zapdb")
		}
		if dir == "" {
			dir = filepath.Join(os.TempDir(), "pubsub-zapdb")
		}
		mgmtCfg.Store = &store.Config{Dir: dir, SyncWrites: true}
		logger.Info("zapdb store enabled", "dir", dir)
	}

	ms := mgmt.New(mgmtCfg)
	if err := ms.Start(); err != nil {
		// Log but don't die -- NATS core is already running
		logger.Error("failed to start management server", "error", err)
	} else {
		defer ms.Stop()
	}

	// Probes observe the existing metadata owner and cannot elect a primary.
	if envBool("PUBSUB_HA_ENABLED", false) {
		stop, err := startQuasarHA(s, opts, logger)
		if err != nil {
			s.Shutdown()
			server.PrintAndDie(fmt.Sprintf("%s: HA probes: %s", exe, err))
		}
		defer stop()
	}

	s.WaitForShutdown()
}

// requirePureBrokerTLS covers network clients and routes. An enabled
// listener with no TLS block must fail before opening a socket.
func requirePureBrokerTLS(o *server.Options) error {
	if o.AllowNonTLS || o.TLSHandshakeFirstFallback != 0 || o.Websocket.NoTLS {
		return fmt.Errorf("strict PubSub TLS forbids plaintext and handshake fallback")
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
	if o.LeafNode.TLSConfig != nil {
		o.LeafNode.TLSHandshakeFirst = true
		o.LeafNode.TLSHandshakeFirstFallback = 0
	}
	hardenServerPQTLS(o, true)
	return nil
}

func hardenServerPQTLS(opts *server.Options, strict bool) {
	wrap := quasarha.PQTLSConfig
	if strict {
		wrap = quasarha.PurePQTLSConfig
	}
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

func validateCoordination(opts *server.Options, native bool) error {
	for _, key := range []string{"PUBSUB_HA_LEASE_KEY", "PUBSUB_HA_PEERS", "PUBSUB_QUASAR_VALIDATOR_ID", "PUBSUB_QUASAR_VALIDATORS", "PUBSUB_QUASAR_THRESHOLD", "PUBSUB_QUASAR_PEERS", "PUBSUB_QUASAR_ZAP_PORT", "PUBSUB_QUASAR_DISCOVER"} {
		if strings.TrimSpace(os.Getenv(key)) != "" {
			return fmt.Errorf("%s is retired, configure the existing Quasar HA endpoints instead", key)
		}
	}
	if envBool("PUBSUB_HA_ENABLED", false) {
		if envBool("PUBSUB_HA_PROBE_TLS", false) && opts.TLSConfig == nil {
			return fmt.Errorf("HA probe TLS requires broker TLS credentials")
		}
		addr := strings.TrimSpace(os.Getenv("PUBSUB_HA_PROBE_ADDR"))
		if addr != "" && !envBool("PUBSUB_HA_PROBE_TLS", false) {
			host, _, err := net.SplitHostPort(addr)
			if err != nil || !net.ParseIP(host).IsLoopback() {
				return fmt.Errorf("HA probes on a non-loopback address require mutual TLS")
			}
		}
		native = true
	}
	return opts.ValidateQuasarConfig(native || envBool("PUBSUB_QUASAR_ENABLED", false))
}

func startQuasarHA(s *server.Server, opts *server.Options, logger *slog.Logger) (func(), error) {
	probeAddr := strings.TrimSpace(os.Getenv("PUBSUB_HA_PROBE_ADDR"))
	if probeAddr == "" {
		probeAddr = "127.0.0.1:8223"
	}
	ln, err := net.Listen("tcp", probeAddr)
	if err != nil {
		return nil, err
	}
	var probeTLS *tls.Config
	if envBool("PUBSUB_HA_PROBE_TLS", false) {
		probeTLS = opts.TLSConfig
	}
	ctx, cancel := context.WithCancel(context.Background())
	sup := quasarha.NewSupervisor(s.QuasarHAStatus)
	go func() {
		defer ln.Close()
		if err := sup.ServeProbes(ctx, ln, probeTLS); err != nil {
			logger.Error("Quasar HA probe server error", "error", err)
		}
	}()
	logger.Info("Quasar HA probes observing JetStream", "probe_addr", ln.Addr())
	return cancel, nil
}

// An explicitly configured fleet suite must never be silently ignored.
// Standalone installations without this setting retain their broker options.
func nativeFleetMode() (bool, error) {
	suite, ok := os.LookupEnv("HANZO_PQ_CRYPTO_SUITE")
	if !ok {
		return false, nil
	}
	if strings.ToLower(strings.TrimSpace(suite)) != "mlkem1024-mldsa65" {
		return false, fmt.Errorf("unsupported HANZO_PQ_CRYPTO_SUITE")
	}
	for _, key := range []string{"PUBSUB_PQ_TLS", "PUBSUB_PQ_TLS_STRICT"} {
		if _, set := os.LookupEnv(key); set && !envBool(key, false) {
			return false, fmt.Errorf("%s conflicts with the required native suite", key)
		}
	}
	return true, nil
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
