// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package quasarha

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"hanzo.ai/backoff"
	nats "hanzo.ai/pubsub-go"
	"hanzo.ai/pubsub-go/jetstream"
	"hanzo.ai/pubsub/server"
	"hanzo.ai/ttl"
)

// ReplicatorClientPrefix identifies standby replicator connections so the
// primary does not needlessly evict them during routine checks.
const ReplicatorClientPrefix = "pubsub-quasar-replicator-"

// ReplicatorAccount identifies credentials for replicating one JetStream account.
type ReplicatorAccount struct {
	Name     string
	Username string
	Password string
}

// ReplicatorConfig configures a Quasar standby JetStream stream replicator.
type ReplicatorConfig struct {
	Server       *server.Server
	Supervisor   *Supervisor
	Accounts     []ReplicatorAccount
	ClientTLS    *tls.Config
	RemoteOpts   []nats.Option // Optional custom NATS options (e.g. ZT/PQ custom dialer) forwarded to primary connections.
	SyncInterval time.Duration
	MaxBatch     int
	Logger       *slog.Logger
}

// StandbyReplicator continuously replicates JetStream stream definitions and
// newly published messages from the active Quasar primary to this standby node
// without NATS JetStream Raft.
type StandbyReplicator struct {
	ns           *server.Server
	sup          *Supervisor
	accounts     []ReplicatorAccount
	clientTLS    *tls.Config
	remoteOpts   []nats.Option
	tlsCache     tls.ClientSessionCache
	syncInterval time.Duration
	maxBatch     int
	logger       *slog.Logger

	mu             sync.Mutex
	lastSyncedSeq  map[string]uint64
	syncedMsgs     uint64
	ensuredStreams *ttl.Cache[string, struct{}]

	sessMu   sync.Mutex
	sessions map[string]*replicatorSession
}

type replicatorSession struct {
	primaryURL string
	remoteNC   *nats.Conn
	remoteJS   jetstream.JetStream
	localNC    *nats.Conn
	localJS    jetstream.JetStream
}

func (s *replicatorSession) close() {
	if s == nil {
		return
	}
	if s.remoteNC != nil {
		s.remoteNC.Close()
	}
	if s.localNC != nil {
		s.localNC.Close()
	}
}

func (s *replicatorSession) healthy(primaryURL string) bool {
	return s != nil &&
		s.primaryURL == primaryURL &&
		s.remoteNC != nil && s.remoteNC.IsConnected() &&
		s.localNC != nil && s.localNC.IsConnected()
}

// NewStandbyReplicator creates a StandbyReplicator.
func NewStandbyReplicator(cfg ReplicatorConfig) *StandbyReplicator {
	interval := cfg.SyncInterval
	if interval <= 0 {
		interval = 2 * time.Second
	}
	maxBatch := cfg.MaxBatch
	if maxBatch <= 0 {
		maxBatch = 500
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	accounts := cfg.Accounts
	if len(accounts) == 0 {
		accounts = []ReplicatorAccount{{Name: "$G"}}
	}
	var tlsCache tls.ClientSessionCache
	if cfg.ClientTLS != nil {
		if cfg.ClientTLS.ClientSessionCache != nil {
			tlsCache = cfg.ClientTLS.ClientSessionCache
		} else {
			tlsCache = tls.NewLRUClientSessionCache(64)
		}
	}
	return &StandbyReplicator{
		ns:             cfg.Server,
		sup:            cfg.Supervisor,
		accounts:       accounts,
		clientTLS:      cfg.ClientTLS,
		remoteOpts:     append([]nats.Option(nil), cfg.RemoteOpts...),
		tlsCache:       tlsCache,
		syncInterval:   interval,
		maxBatch:       maxBatch,
		logger:         logger,
		lastSyncedSeq:  make(map[string]uint64),
		ensuredStreams: ttl.New[string, struct{}](2048, 5*time.Minute),
		sessions:       make(map[string]*replicatorSession),
	}
}

// Close tears down all pooled primary and local replication connections.
func (r *StandbyReplicator) Close() {
	r.sessMu.Lock()
	sessions := r.sessions
	r.sessions = make(map[string]*replicatorSession)
	r.sessMu.Unlock()
	for _, s := range sessions {
		s.close()
	}
}

// SyncedMessages returns the total number of messages replicated to this standby.
func (r *StandbyReplicator) SyncedMessages() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.syncedMsgs
}

// Run executes the continuous standby replication loop until ctx is canceled.
func (r *StandbyReplicator) Run(ctx context.Context) {
	defer r.Close()
	step := backoff.NewStepper(backoff.Policy{
		Initial: r.syncInterval,
		Max:     max(r.syncInterval*8, 30*time.Second),
		Factor:  2,
		Jitter:  0.1,
	})
	for {
		if err := step.Sleep(ctx); err != nil {
			return
		}
		if r.syncOnce(ctx) {
			step.Reset()
		}
	}
}

// SyncOnce performs one replication pass if this node is currently a healthy
// Quasar standby with a known primary address.
func (r *StandbyReplicator) SyncOnce(ctx context.Context) {
	r.syncOnce(ctx)
}

func (r *StandbyReplicator) syncOnce(ctx context.Context) bool {
	if r.ns == nil || r.sup == nil {
		return true
	}
	st := r.sup.Status()
	if st.IsPrimary || st.QuorumDegraded || st.Role != RoleReplica || st.LeaderAddr == "" || st.LeaderID == st.NodeID {
		r.Close()
		return true
	}

	primaryURL := st.LeaderAddr
	if !strings.Contains(primaryURL, "://") {
		if r.clientTLS != nil {
			primaryURL = "tls://" + primaryURL
		} else {
			primaryURL = "nats://" + primaryURL
		}
	}

	ok := true
	for _, acc := range r.accounts {
		if ctx.Err() != nil {
			return ok
		}
		if err := r.syncAccount(ctx, primaryURL, st.NodeID, acc); err != nil {
			ok = false
			r.dropSession(acc.Name)
			r.logger.Debug("quasarha: standby stream sync warning",
				"account", acc.Name, "leader", st.LeaderID, "error", err)
		}
	}
	return ok
}

func (r *StandbyReplicator) dropSession(accountName string) {
	r.sessMu.Lock()
	s := r.sessions[accountName]
	delete(r.sessions, accountName)
	r.sessMu.Unlock()
	s.close()
}

func (r *StandbyReplicator) getSession(primaryURL, nodeID string, acc ReplicatorAccount) (*replicatorSession, error) {
	r.sessMu.Lock()
	existing := r.sessions[acc.Name]
	if existing.healthy(primaryURL) {
		r.sessMu.Unlock()
		return existing, nil
	}
	if existing != nil {
		delete(r.sessions, acc.Name)
	}
	r.sessMu.Unlock()
	existing.close()

	remoteOpts := []nats.Option{
		nats.Name(ReplicatorClientPrefix + nodeID),
		nats.Timeout(5 * time.Second),
		nats.DontRandomize(),
		nats.NoReconnect(),
	}
	localOpts := []nats.Option{
		nats.InProcessServer(r.ns),
		nats.Name(ReplicatorClientPrefix + "local-" + nodeID),
		nats.DontRandomize(),
		nats.NoReconnect(),
	}
	if acc.Username != "" {
		remoteOpts = append(remoteOpts, nats.UserInfo(acc.Username, acc.Password))
		localOpts = append(localOpts, nats.UserInfo(acc.Username, acc.Password))
	}
	if r.clientTLS != nil {
		tlsCfg := r.clientTLS.Clone()
		if tlsCfg.ClientSessionCache == nil && r.tlsCache != nil {
			tlsCfg.ClientSessionCache = r.tlsCache
		}
		remoteOpts = append(remoteOpts, nats.Secure(tlsCfg))
	}
	if len(r.remoteOpts) > 0 {
		remoteOpts = append(remoteOpts, r.remoteOpts...)
	}

	remoteNC, err := nats.Connect(primaryURL, remoteOpts...)
	if err != nil {
		return nil, fmt.Errorf("connect primary %s: %w", primaryURL, err)
	}
	localNC, err := nats.Connect(nats.DefaultURL, localOpts...)
	if err != nil {
		remoteNC.Close()
		return nil, fmt.Errorf("connect local in-process: %w", err)
	}
	remoteJS, err := jetstream.New(remoteNC)
	if err != nil {
		remoteNC.Close()
		localNC.Close()
		return nil, fmt.Errorf("remote jetstream: %w", err)
	}
	localJS, err := jetstream.New(localNC)
	if err != nil {
		remoteNC.Close()
		localNC.Close()
		return nil, fmt.Errorf("local jetstream: %w", err)
	}

	sess := &replicatorSession{
		primaryURL: primaryURL,
		remoteNC:   remoteNC,
		remoteJS:   remoteJS,
		localNC:    localNC,
		localJS:    localJS,
	}

	r.sessMu.Lock()
	prev := r.sessions[acc.Name]
	r.sessions[acc.Name] = sess
	r.sessMu.Unlock()
	prev.close()
	return sess, nil
}

func (r *StandbyReplicator) syncAccount(ctx context.Context, primaryURL, nodeID string, acc ReplicatorAccount) error {
	sess, err := r.getSession(primaryURL, nodeID, acc)
	if err != nil {
		return err
	}

	listCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	lister := sess.remoteJS.ListStreams(listCtx)
	for info := range lister.Info() {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if info == nil {
			continue
		}
		if err := r.syncStream(ctx, sess.remoteJS, sess.localJS, acc.Name, info); err != nil {
			r.logger.Debug("quasarha: stream sync failed",
				"account", acc.Name, "stream", info.Config.Name, "error", err)
		}
	}
	return lister.Err()
}

func (r *StandbyReplicator) syncStream(
	ctx context.Context,
	remoteJS, localJS jetstream.JetStream,
	accountName string,
	remoteInfo *jetstream.StreamInfo,
) error {
	name := remoteInfo.Config.Name
	sctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	localStream, err := localJS.Stream(sctx, name)
	if err != nil {
		if !errors.Is(err, jetstream.ErrStreamNotFound) {
			return err
		}
		cfg := remoteInfo.Config
		cfg.Replicas = 1
		localStream, err = localJS.CreateStream(sctx, cfg)
		if err != nil {
			return fmt.Errorf("create local stream %s: %w", name, err)
		}
		r.logger.Info("quasarha: standby created stream from primary",
			"account", accountName, "stream", name)
	}

	localInfo, err := localStream.Info(sctx)
	if err != nil {
		return err
	}

	key := accountName + "/" + name
	if r.ensuredStreams != nil {
		r.ensuredStreams.Set(key, struct{}{})
	}
	r.mu.Lock()
	cursor := r.lastSyncedSeq[key]
	r.mu.Unlock()

	if localInfo.State.LastSeq > cursor {
		cursor = localInfo.State.LastSeq
	}
	if remoteInfo.State.Msgs == 0 || remoteInfo.State.LastSeq <= cursor {
		return nil
	}

	remoteStream, err := remoteJS.Stream(sctx, name)
	if err != nil {
		return err
	}

	startSeq := cursor + 1
	if startSeq < remoteInfo.State.FirstSeq {
		startSeq = remoteInfo.State.FirstSeq
	}
	endSeq := remoteInfo.State.LastSeq
	if endSeq-startSeq+1 > uint64(r.maxBatch) {
		endSeq = startSeq + uint64(r.maxBatch) - 1
	}

	var copied uint64
	for seq := startSeq; seq <= endSeq; seq++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		raw, gerr := remoteStream.GetMsg(sctx, seq)
		if gerr != nil {
			if errors.Is(gerr, jetstream.ErrMsgNotFound) {
				cursor = seq
				continue
			}
			return gerr
		}
		msg := nats.NewMsg(raw.Subject)
		msg.Data = raw.Data
		if len(raw.Header) > 0 {
			for k, vals := range raw.Header {
				for _, v := range vals {
					msg.Header.Add(k, v)
				}
			}
		}
		if msg.Header.Get(nats.MsgIdHdr) == "" {
			msg.Header.Set(nats.MsgIdHdr, fmt.Sprintf("quasar-sync-%s-%d", name, raw.Sequence))
		}
		if _, perr := localJS.PublishMsg(sctx, msg); perr != nil {
			return fmt.Errorf("publish replicated msg %s seq %d: %w", name, seq, perr)
		}
		cursor = seq
		copied++
	}

	r.mu.Lock()
	if cursor > r.lastSyncedSeq[key] {
		r.lastSyncedSeq[key] = cursor
	}
	r.syncedMsgs += copied
	r.mu.Unlock()
	return nil
}

// ReplicatorAccountsFromOptions extracts non-system JetStream account
// credentials from parsed server.Options for in-cluster standby replication.
func ReplicatorAccountsFromOptions(opts *server.Options) []ReplicatorAccount {
	if opts == nil {
		return nil
	}
	if opts.Username != "" && !isHashedPassword(opts.Password) {
		return []ReplicatorAccount{{Name: "$G", Username: opts.Username, Password: opts.Password}}
	}
	seen := make(map[string]bool)
	var out []ReplicatorAccount
	for _, u := range opts.Users {
		if u == nil || u.Username == "" || isHashedPassword(u.Password) {
			continue
		}
		accName := "$G"
		if u.Account != nil {
			accName = u.Account.GetName()
			if accName == opts.SystemAccount || accName == "$SYS" {
				continue
			}
		}
		if seen[accName] {
			continue
		}
		seen[accName] = true
		out = append(out, ReplicatorAccount{
			Name:     accName,
			Username: u.Username,
			Password: u.Password,
		})
	}
	return out
}

func isHashedPassword(v string) bool {
	return strings.HasPrefix(v, "$2a$") || strings.HasPrefix(v, "$2b$") || strings.HasPrefix(v, "$2y$")
}
