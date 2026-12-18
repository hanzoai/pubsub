// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

// Package mgmt provides ZAP transport and HTTP management routes for pubsub.
// ZAP is the control plane protocol; NATS stays for pub/sub messaging.
package mgmt

import (
	"context"
	"crypto/hmac"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"hanzo.ai/pubsub-go"
	"hanzo.ai/pubsub-go/jetstream"
	"hanzo.ai/pubsub/internal/store"
	"hanzo.ai/pubsub/quasarha"
	"hanzo.ai/pubsub/server"
	"lux.network/zap"
)

// ZAP opcodes for control plane operations.
const (
	OpCreateStream  uint16 = 0x01
	OpDeleteStream  uint16 = 0x02
	OpListStreams   uint16 = 0x03
	OpPublish       uint16 = 0x04
	OpGetStreamInfo uint16 = 0x05
	OpHealthCheck   uint16 = 0x06

	// Only Quasar status remains active. Reserve the old validator opcodes.
	OpQuasarSubmit uint16 = 0x10
	OpQuasarStatus uint16 = 0x11
	OpQuasarVerify uint16 = 0x12
	OpQuasarRotate uint16 = 0x13
)

// ZAP object field offsets for requests.
const (
	// CreateStream / DeleteStream / GetStreamInfo: name at offset 0 (text = offset+len = 8 bytes)
	FieldName = 0

	// CreateStream: subjects at offset 8 (text, comma-separated)
	FieldSubjects = 8

	// Publish: subject at offset 0 (text), payload at offset 8 (bytes)
	FieldSubject = 0
	FieldPayload = 8

	// Response: status at offset 0 (uint8, 0=ok, 1=error), message at offset 8 (text)
	FieldStatus  = 0
	FieldMessage = 8
	FieldData    = 16

	// First-message management authentication, when configured.
	FieldAuthSecret = 56

	// Object sizes
	RequestSize  = 24
	ResponseSize = 64
)

// Config configures the management server.
type Config struct {
	NATSServer *server.Server
	// ServerOpts optionally provides the parsed broker options so the
	// in-process management client can authenticate against multi-account
	// or password/token-protected server configs without static secrets.
	ServerOpts *server.Options
	// NATSOpts optionally overrides or augments the nats.Option list used
	// by the in-process management client.
	NATSOpts []nats.Option
	ZAPPort  int
	HTTPPort int
	// ZAPTLS configures TLS (for example Pure-PQ mTLS from HANZO_PQ_TLS_DIR)
	// on the ZAP management listener. When nil and HANZO_PQ_TLS_DIR is set,
	// Pure-PQ mTLS credentials are loaded from that directory automatically.
	ZAPTLS *tls.Config
	Logger *slog.Logger

	// Store configures the zapdb backing store for management metadata.
	Store *store.Config

	// HTTPToken is the bearer token for HTTP management endpoints.
	// Empty = no HTTP auth (dev mode only).
	HTTPToken string

	// ZAPSecret is the shared secret for each management handler's first
	// message from a peer. Use mTLS for transport confidentiality.
	// Empty = no ZAP auth (dev mode only).
	ZAPSecret []byte
}

// Server is the management server providing ZAP transport and HTTP routes.
type Server struct {
	ns         *server.Server
	serverOpts *server.Options
	natsOpts   []nats.Option
	nc         *nats.Conn
	js         jetstream.JetStream
	zapNode    *zap.Node
	zapPort    int
	zapTLS     *tls.Config
	httpPort   int
	httpServer *http.Server
	httpLn     net.Listener
	logger     *slog.Logger

	store     *store.Store // nil when zapdb store disabled
	storeCfg  *store.Config
	httpToken string // bearer token for HTTP auth
	zapSecret []byte // shared secret for ZAP management
}

// New creates a new management server.
func New(cfg Config) *Server {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.ZAPPort == 0 {
		cfg.ZAPPort = envInt("PUBSUB_ZAP_PORT", 9222)
	}
	if cfg.HTTPPort == 0 {
		cfg.HTTPPort = envInt("PUBSUB_HTTP_PORT", 9280)
	}

	return &Server{
		ns:         cfg.NATSServer,
		serverOpts: cfg.ServerOpts,
		natsOpts:   cfg.NATSOpts,
		zapPort:    cfg.ZAPPort,
		zapTLS:     cfg.ZAPTLS,
		httpPort:   cfg.HTTPPort,
		logger:     cfg.Logger,
		storeCfg:   cfg.Store,
		httpToken:  cfg.HTTPToken,
		zapSecret:  cfg.ZAPSecret,
	}
}

// Start starts the ZAP listener and HTTP management server.
// Must be called after the NATS server is ready to accept connections.
func (s *Server) Start() error {
	// Connect to the NATS server as an internal in-process client.
	// Always use nats.DefaultURL (nats://...) rather than s.ns.ClientURL()
	// because ClientURL returns tls://0.0.0.0:4222 when TLS is enabled, which
	// forces TLS over the in-memory net.Pipe() and fails SAN validation on
	// 0.0.0.0. The broker already exempts in-process pipes from client TLS.
	connectOpts, unresolvedAuth := s.inProcessNATSOptions()
	if !unresolvedAuth {
		nc, err := nats.Connect(nats.DefaultURL, connectOpts...)
		if err != nil {
			return fmt.Errorf("mgmt: nats connect: %w", err)
		}
		s.nc = nc

		if s.ns.JetStreamEnabled() {
			js, err := jetstream.New(nc)
			if err != nil {
				nc.Close()
				s.nc = nil
				return fmt.Errorf("mgmt: jetstream init: %w", err)
			}
			s.js = js
		}
	} else {
		s.logger.Warn("in-process NATS credentials unavailable (hashed/JWT/custom auth); starting ZAP/HTTP management without internal NATS client")
	}

	closeOnErr := func() {
		if s.store != nil {
			s.store.Close()
			s.store = nil
		}
		if s.nc != nil {
			s.nc.Close()
			s.nc = nil
		}
		s.js = nil
	}

	// Initialize zapdb store if configured
	if s.storeCfg != nil {
		st, err := store.Open(*s.storeCfg)
		if err != nil {
			closeOnErr()
			return fmt.Errorf("mgmt: zapdb store: %w", err)
		}
		s.store = st
		s.logger.Info("zapdb store opened", "path", st.Path())
	}

	// Configure Pure-PQ mTLS on the ZAP management listener when HANZO_PQ_TLS_DIR
	// is set (or explicit ZAPTLS was supplied).
	zapTLS := s.zapTLS
	if zapTLS == nil {
		var err error
		zapTLS, err = loadZAPTLSFromEnv()
		if err != nil {
			closeOnErr()
			return fmt.Errorf("mgmt: zap pq tls: %w", err)
		}
		s.zapTLS = zapTLS
	}

	// Start ZAP node
	s.zapNode = zap.NewNode(zap.NodeConfig{
		NodeID:      "pubsub-mgmt",
		ServiceType: "_pubsub._tcp",
		Port:        s.zapPort,
		Logger:      s.logger,
		NoDiscovery: true,
		TLS:         s.zapTLS,
	})
	s.registerZAPHandlers()

	if err := s.zapNode.Start(); err != nil {
		closeOnErr()
		return fmt.Errorf("mgmt: zap start: %w", err)
	}
	s.logger.Info("management ZAP listener started", "port", s.zapPort, "pq_mtls", s.zapTLS != nil)

	// Start HTTP (with auth middleware when token is configured)
	mux := http.NewServeMux()
	// Health is always unauthenticated (K8s probes)
	mux.HandleFunc("/v1/pubsub/health", s.handleHealth)
	// All other routes require auth when token is set
	mux.HandleFunc("/v1/pubsub/varz", s.requireHTTPAuth(s.handleVarz))
	mux.HandleFunc("/v1/pubsub/connz", s.requireHTTPAuth(s.handleConnz))
	mux.HandleFunc("/v1/pubsub/streams", s.requireHTTPAuth(s.handleStreams))
	mux.HandleFunc("/v1/pubsub/quasar", s.requireHTTPAuth(s.handleQuasarStatus))
	for _, path := range []string{"submit", "verify", "rotate"} {
		mux.HandleFunc("/v1/pubsub/quasar/"+path, s.requireHTTPAuth(handleRetiredValidatorOp))
	}

	s.httpServer = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", s.httpPort))
	if err != nil {
		s.zapNode.Stop()
		closeOnErr()
		return fmt.Errorf("mgmt: http listen: %w", err)
	}
	s.httpLn = ln
	s.logger.Info("management HTTP server started", "addr", ln.Addr().String())

	go func() {
		if err := s.httpServer.Serve(ln); err != nil && err != http.ErrServerClosed {
			s.logger.Error("management HTTP server error", "error", err)
		}
	}()

	return nil
}

// Stop gracefully stops the management server.
func (s *Server) Stop() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if s.httpServer != nil {
		s.httpServer.Shutdown(ctx)
	}
	if s.zapNode != nil {
		s.zapNode.Stop()
	}
	if s.store != nil {
		s.store.Close()
	}
	if s.nc != nil {
		s.nc.Close()
	}
	s.logger.Info("management server stopped")
}

// registerZAPHandlers wires up opcode handlers on the ZAP node.
// All handlers except HealthCheck require auth when token is configured.
func (s *Server) registerZAPHandlers() {
	// Health is unauthenticated (probes)
	s.zapNode.Handle(OpHealthCheck, s.zapHealthCheck)

	// All management ops require auth
	s.zapNode.Handle(OpCreateStream, s.zapRequireSecret(s.zapCreateStream))
	s.zapNode.Handle(OpDeleteStream, s.zapRequireSecret(s.zapDeleteStream))
	s.zapNode.Handle(OpListStreams, s.zapRequireSecret(s.zapListStreams))
	s.zapNode.Handle(OpPublish, s.zapRequireSecret(s.zapPublish))
	s.zapNode.Handle(OpGetStreamInfo, s.zapRequireSecret(s.zapGetStreamInfo))

	s.zapNode.Handle(OpQuasarStatus, s.zapRequireSecret(s.zapQuasarStatus))
	for _, op := range []uint16{OpQuasarSubmit, OpQuasarVerify, OpQuasarRotate} {
		s.zapNode.Handle(op, s.zapRequireSecret(zapRetiredValidatorOp))
	}
}

// --- ZAP Handlers ---

func (s *Server) zapCreateStream(ctx context.Context, _ string, msg *zap.Message) (*zap.Message, error) {
	root := msg.Root()
	name := root.Text(FieldName)
	subjectsRaw := root.Text(FieldSubjects)

	if name == "" {
		return zapError("stream name required")
	}
	if s.js == nil {
		return zapError("jetstream not enabled")
	}

	subjects := splitSubjects(subjectsRaw)
	if len(subjects) == 0 {
		subjects = []string{name + ".>"}
	}

	_, err := s.js.CreateStream(ctx, jetstream.StreamConfig{
		Name:     name,
		Subjects: subjects,
	})
	if err != nil {
		return zapError(err.Error())
	}

	return zapOK("stream created: " + name)
}

func (s *Server) zapDeleteStream(ctx context.Context, _ string, msg *zap.Message) (*zap.Message, error) {
	root := msg.Root()
	name := root.Text(FieldName)

	if name == "" {
		return zapError("stream name required")
	}
	if s.js == nil {
		return zapError("jetstream not enabled")
	}

	if err := s.js.DeleteStream(ctx, name); err != nil {
		return zapError(err.Error())
	}

	return zapOK("stream deleted: " + name)
}

func (s *Server) zapListStreams(_ context.Context, _ string, _ *zap.Message) (*zap.Message, error) {
	info, err := s.listStreamsFromServer()
	if err != nil {
		return zapError(err.Error())
	}

	data, err := json.Marshal(info)
	if err != nil {
		return zapError(err.Error())
	}

	return zapOKWithData(data)
}

func (s *Server) zapPublish(_ context.Context, _ string, msg *zap.Message) (*zap.Message, error) {
	root := msg.Root()
	subject := root.Text(FieldSubject)
	payload := root.Bytes(FieldPayload)

	if subject == "" {
		return zapError("subject required")
	}
	if s.nc == nil {
		return zapError("in-process nats client not connected")
	}

	if err := s.nc.Publish(subject, payload); err != nil {
		return zapError(err.Error())
	}

	return zapOK("published to " + subject)
}

func (s *Server) zapGetStreamInfo(ctx context.Context, _ string, msg *zap.Message) (*zap.Message, error) {
	root := msg.Root()
	name := root.Text(FieldName)

	if name == "" {
		return zapError("stream name required")
	}
	if s.js == nil {
		return zapError("jetstream not enabled")
	}

	stream, err := s.js.Stream(ctx, name)
	if err != nil {
		return zapError(err.Error())
	}

	si, err := stream.Info(ctx)
	if err != nil {
		return zapError(err.Error())
	}

	info := streamInfoResponse{
		Name:     si.Config.Name,
		Subjects: si.Config.Subjects,
		Messages: si.State.Msgs,
		Bytes:    si.State.Bytes,
		FirstSeq: si.State.FirstSeq,
		LastSeq:  si.State.LastSeq,
	}

	data, err := json.Marshal(info)
	if err != nil {
		return zapError(err.Error())
	}

	return zapOKWithData(data)
}

func (s *Server) zapHealthCheck(_ context.Context, _ string, _ *zap.Message) (*zap.Message, error) {
	status := s.ns.Healthz(&server.HealthzOptions{})
	if status.Error != "" {
		return zapError(status.Error)
	}
	return zapOK(status.Status)
}

// --- HTTP Handlers ---

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	hz := s.ns.Healthz(&server.HealthzOptions{})
	// Minimal response for unauthenticated health probes (K8s liveness/readiness).
	// Detailed info (server_id, quasar, zapdb) only included for authenticated requests.
	resp := map[string]any{
		"status": hz.Status,
	}
	if hz.Error != "" {
		resp["error"] = hz.Error
	}

	// Include details only if auth is disabled or token is provided
	auth := r.Header.Get("Authorization")
	showDetail := s.httpToken == "" ||
		(len(auth) >= 8 && auth[:7] == "Bearer " &&
			subtle.ConstantTimeCompare([]byte(auth[7:]), []byte(s.httpToken)) == 1)
	if showDetail {
		resp["jetstream"] = s.ns.JetStreamEnabled()
		resp["server_id"] = s.ns.ID()
		resp["server_name"] = s.ns.Name()
		resp["quasar"] = s.ns.QuasarHAStatus().Enabled
		resp["zapdb"] = s.store != nil
	}

	writeJSON(w, resp)
}

func (s *Server) handleVarz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	varz, err := s.ns.Varz(&server.VarzOptions{})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	writeJSON(w, varz)
}

func (s *Server) handleConnz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	connz, err := s.ns.Connz(&server.ConnzOptions{})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	writeJSON(w, connz)
}

func (s *Server) handleStreams(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if !s.ns.JetStreamEnabled() {
		writeJSON(w, map[string]any{"streams": []any{}, "count": 0})
		return
	}

	info, err := s.listStreamsFromServer()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	writeJSON(w, map[string]any{"streams": info, "count": len(info)})
}

// --- Helpers ---

type streamInfoResponse struct {
	Name     string   `json:"name"`
	Subjects []string `json:"subjects"`
	Messages uint64   `json:"messages"`
	Bytes    uint64   `json:"bytes"`
	FirstSeq uint64   `json:"first_seq"`
	LastSeq  uint64   `json:"last_seq"`
}

func (s *Server) listStreamsFromServer() ([]streamInfoResponse, error) {
	jsz, err := s.ns.Jsz(&server.JSzOptions{Accounts: true})
	if err != nil {
		return nil, err
	}

	var streams []streamInfoResponse
	for _, ai := range jsz.AccountDetails {
		for _, si := range ai.Streams {
			streams = append(streams, streamInfoResponse{
				Name:     si.Config.Name,
				Subjects: si.Config.Subjects,
				Messages: si.State.Msgs,
				Bytes:    si.State.Bytes,
				FirstSeq: si.State.FirstSeq,
				LastSeq:  si.State.LastSeq,
			})
		}
	}

	if streams == nil {
		streams = []streamInfoResponse{}
	}
	return streams, nil
}

func zapOK(message string) (*zap.Message, error) {
	b := zap.NewBuilder(256)
	obj := b.StartObject(ResponseSize)
	obj.SetUint8(FieldStatus, 0)
	obj.SetText(FieldMessage, message)
	obj.FinishAsRoot()
	return zap.Parse(b.Finish())
}

func zapOKWithData(data []byte) (*zap.Message, error) {
	b := zap.NewBuilder(256 + len(data))
	obj := b.StartObject(ResponseSize)
	obj.SetUint8(FieldStatus, 0)
	obj.SetBytes(FieldData, data)
	obj.FinishAsRoot()
	return zap.Parse(b.Finish())
}

func zapError(message string) (*zap.Message, error) {
	b := zap.NewBuilder(256)
	obj := b.StartObject(ResponseSize)
	obj.SetUint8(FieldStatus, 1)
	obj.SetText(FieldMessage, message)
	obj.FinishAsRoot()
	return zap.Parse(b.Finish())
}

func splitSubjects(s string) []string {
	if s == "" {
		return nil
	}
	var subjects []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == ',' {
			if t := trimSpace(s[start:i]); t != "" {
				subjects = append(subjects, t)
			}
			start = i + 1
		}
	}
	if t := trimSpace(s[start:]); t != "" {
		subjects = append(subjects, t)
	}
	return subjects
}

func trimSpace(s string) string {
	i, j := 0, len(s)
	for i < j && s[i] == ' ' {
		i++
	}
	for j > i && s[j-1] == ' ' {
		j--
	}
	return s[i:j]
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

// Management exposes the broker's Quasar HA state. It owns no validator,
// voting keys, proposal queue or independent leadership state.
func (s *Server) zapQuasarStatus(_ context.Context, _ string, _ *zap.Message) (*zap.Message, error) {
	status := s.ns.QuasarHAStatus()
	if !status.Enabled {
		return zapError("quasar not enabled")
	}
	data, err := json.Marshal(status)
	if err != nil {
		return zapError(err.Error())
	}
	return zapOKWithData(data)
}

func (s *Server) handleQuasarStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, s.ns.QuasarHAStatus())
}

// Never reinterpret a legacy proposal, verification request or key rotation
// as a request against the JetStream store.
const retiredValidatorOp = "Quasar HA status is read-only. Independent validator operations have been removed."

func zapRetiredValidatorOp(_ context.Context, _ string, _ *zap.Message) (*zap.Message, error) {
	return zapError(retiredValidatorOp)
}

func handleRetiredValidatorOp(w http.ResponseWriter, _ *http.Request) {
	http.Error(w, retiredValidatorOp, http.StatusGone)
}

// --- Auth ---

// requireHTTPAuth wraps an HTTP handler with bearer token authentication.
// When httpToken is empty, auth is disabled (dev mode).
func (s *Server) requireHTTPAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.httpToken != "" {
			auth := r.Header.Get("Authorization")
			if len(auth) < 8 || auth[:7] != "Bearer " ||
				subtle.ConstantTimeCompare([]byte(auth[7:]), []byte(s.httpToken)) != 1 {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}
		next(w, r)
	}
}

// zapRequireSecret authenticates a peer on its first use of this handler.
// The shared secret is a field in the request, compared in constant time.
// When zapSecret is empty, all peers are allowed (dev mode).
func (s *Server) zapRequireSecret(next zap.Handler) zap.Handler {
	verified := make(map[string]bool)
	var vmu sync.Mutex

	return func(ctx context.Context, from string, msg *zap.Message) (*zap.Message, error) {
		if len(s.zapSecret) == 0 {
			return next(ctx, from, msg)
		}

		vmu.Lock()
		ok := verified[from]
		vmu.Unlock()
		if ok {
			return next(ctx, from, msg)
		}

		// First message from this peer — verify shared secret.
		root := msg.Root()
		peerSecret := root.Bytes(FieldAuthSecret)
		if !hmac.Equal(peerSecret, s.zapSecret) {
			return zapError("unauthorized")
		}

		vmu.Lock()
		verified[from] = true
		vmu.Unlock()

		return next(ctx, from, msg)
	}
}

func envInt(key string, def int) int {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

func (s *Server) inProcessNATSOptions() ([]nats.Option, bool) {
	opts := []nats.Option{
		nats.InProcessServer(s.ns),
		nats.Name("pubsub-mgmt"),
		nats.DontRandomize(),
	}
	if len(s.natsOpts) > 0 {
		return append(opts, s.natsOpts...), false
	}
	authOpt, unresolved := selectInProcessAuth(s.serverOpts, s.ns.JetStreamEnabled())
	if authOpt != nil {
		opts = append(opts, authOpt)
	}
	return opts, unresolved
}

func selectInProcessAuth(o *server.Options, jsEnabled bool) (nats.Option, bool) {
	if o == nil {
		return nil, false
	}
	if o.NoAuthUser != "" {
		return nil, false
	}
	if o.Username != "" {
		if isHashedSecret(o.Password) {
			return nil, true
		}
		return nats.UserInfo(o.Username, o.Password), false
	}
	if o.Authorization != "" {
		if isHashedSecret(o.Authorization) {
			return nil, true
		}
		return nats.Token(o.Authorization), false
	}
	if len(o.Users) > 0 {
		if u := pickInProcessUser(o.Users, o.SystemAccount, jsEnabled); u != nil {
			return nats.UserInfo(u.Username, u.Password), false
		}
		return nil, true
	}
	if len(o.Nkeys) > 0 || len(o.TrustedOperators) > 0 || o.AuthCallout != nil || o.CustomClientAuthentication != nil || len(o.Accounts) > 0 {
		return nil, true
	}
	return nil, false
}

func pickInProcessUser(users []*server.User, sysAccount string, jsEnabled bool) *server.User {
	wantUser := strings.TrimSpace(os.Getenv("PUBSUB_MGMT_USER"))
	wantAccount := strings.TrimSpace(os.Getenv("PUBSUB_MGMT_ACCOUNT"))

	var (
		matchUser    *server.User
		matchAccount *server.User
		jsNonSys     *server.User
		nonSys       *server.User
		fallback     *server.User
	)

	for _, u := range users {
		if u == nil || u.Username == "" || isHashedSecret(u.Password) {
			continue
		}
		accName := ""
		if u.Account != nil {
			accName = u.Account.GetName()
		}
		isSys := accName != "" && (accName == sysAccount || accName == "$SYS")

		if wantUser != "" && u.Username == wantUser && matchUser == nil {
			matchUser = u
		}
		if wantAccount != "" && accName == wantAccount && matchAccount == nil {
			matchAccount = u
		}
		if jsEnabled && !isSys && u.Account != nil && u.Account.JetStreamEnabled() && jsNonSys == nil {
			jsNonSys = u
		}
		if !isSys && nonSys == nil {
			nonSys = u
		}
		if fallback == nil {
			fallback = u
		}
	}

	switch {
	case matchUser != nil:
		return matchUser
	case matchAccount != nil:
		return matchAccount
	case jsNonSys != nil:
		return jsNonSys
	case nonSys != nil:
		return nonSys
	default:
		return fallback
	}
}

func isHashedSecret(v string) bool {
	return strings.HasPrefix(v, "$2a$") || strings.HasPrefix(v, "$2b$") || strings.HasPrefix(v, "$2y$")
}

func loadZAPTLSFromEnv() (*tls.Config, error) {
	dir := strings.TrimSpace(os.Getenv("HANZO_PQ_TLS_DIR"))
	if dir == "" {
		return nil, nil
	}
	return quasarha.LoadPQTLSConfig(quasarha.TLSFiles{
		CertFile:          filepath.Join(dir, "tls.crt"),
		KeyFile:           filepath.Join(dir, "tls.key"),
		CAFile:            filepath.Join(dir, "ca.crt"),
		RequireClientCert: true,
		StrictPurePQ:      true,
	})
}
