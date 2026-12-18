// Copyright 2026 Hanzo AI Inc.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// A Quasar server does not participate in any broker-level election or
// vote RPC. The hanzod quorum is the sole ordering authority. Any contender
// may attempt to acquire a stagnant head, but no two commits can replace
// the same version of that head. Time is used for liveness, never fencing.
const (
	quasarPulse     = 400 * time.Millisecond
	quasarExpiry    = 2400 * time.Millisecond
	quasarTick      = 200 * time.Millisecond
	quasarMaxQueued = 32 << 20
	quasarMarker    = "quasar-v1"
)

var errQuasarMembership = errors.New("quasar: membership changes require a new verified group")
var errQuasarFence = errors.New("quasar: lost head compare-and-set")

// A legacy store must be exported from the old process. Interpreting its
// WAL as a new, empty Quasar domain would silently discard the old cluster.
func (s *Server) checkConsensusStore(dir string) error {
	native := referenceGroupForTest == nil || s.getOpts().QuasarStore != nil
	files, err := os.ReadDir(dir)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	marked := false
	for _, f := range files {
		if f.Name() == quasarMarker {
			marked = true
		}
		if native && f.Name() == "tav.idx" {
			return errors.New("quasar: legacy term state found, restore into a fresh isolated store")
		}
	}
	if !native && marked {
		return errors.New("pubsub: cannot open Quasar data with legacy consensus")
	}
	if native && len(files) > 0 && !marked {
		return errors.New("quasar: refusing unmarked JetStream data, use a fresh migration directory")
	}
	return nil
}

type quasarProgress struct {
	Peer    string
	Applied uint64
}
type quasarSeen struct {
	quasarProgress
	observed time.Time
}
type quasarNode struct {
	s                                               *Server
	id, group, account, system, session, dir        string
	created                                         time.Time
	log                                             quasarLog
	ctx                                             context.Context
	cancel                                          context.CancelFunc
	quit, done                                      chan struct{}
	lead                                            chan bool
	apply                                           *ipQueue[*CommittedEntry]
	wake                                            chan struct{}
	sub, progressSub                                *subscription
	mu                                              sync.Mutex
	h                                               quasarHead
	lastContact, leaderSince, yieldUntil, ownerSeen time.Time
	active, observer, paused, deleted               bool
	yield                                           bool
	preferred                                       string
	writeErr                                        error
	delivered, applied                              uint64
	tip                                             string
	peers                                           map[string]quasarSeen
	pending                                         []*Entry
	boundaries                                      []int // number of entries per atomic proposal
	queued                                          int
	recovering                                      bool
	// The following values belong exclusively to run().
	lastRaw                 []byte
	changed, pulse, renewed time.Time
}

func quasarMemberIDs(local string, names []string) ([]string, error) {
	var all []string
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" || slices.Contains(all, getHash(name)) {
			return nil, errors.New("quasar: require distinct, nonempty server names")
		}
		all = append(all, getHash(name))
	}
	id := getHash(local)
	if len(all) < 3 || !slices.Contains(all, id) {
		return nil, fmt.Errorf("quasar: PUBSUB_QUASAR_MEMBERS must list at least three servers including %q", local)
	}
	return all, nil
}

// ValidateQuasarConfig checks the broker's local configuration without
// opening a network connection or changing any store, including in --test.
func (opts *Options) ValidateQuasarConfig(requireCluster bool) error {
	if opts.Cluster.Port == 0 && opts.Gateway.Port == 0 {
		if requireCluster || os.Getenv("PUBSUB_QUASAR_MEMBERS") != "" {
			return errors.New("quasar: refusing standalone mode for a clustered fleet")
		}
		return nil
	}
	if opts.Cluster.Name == "" || opts.ServerName == "" {
		return errors.New("quasar: explicit server and cluster names are required")
	}
	if _, err := quasarMemberIDs(opts.ServerName, strings.Split(os.Getenv("PUBSUB_QUASAR_MEMBERS"), ",")); err != nil {
		return err
	}
	if _, err := quasarCipher(); err != nil {
		return err
	}
	_, err := quasarStoreConfig()
	return err
}

func (s *Server) startQuasarNode(account string, cfg *RaftConfig, assignment []string) (RaftNode, error) {
	opts := s.getOpts()
	log := quasarLog{}
	factory := opts.QuasarStore
	names := opts.QuasarPeers
	var err error
	if factory == nil {
		factory = newQuasarStore
		names = strings.Split(os.Getenv("PUBSUB_QUASAR_MEMBERS"), ",")
	}
	if opts.QuasarStore == nil || os.Getenv("PUBSUB_QUASAR_KEY_FILE") != "" {
		log.aead, err = quasarCipher()
		if err != nil {
			return nil, err
		}
	}
	log.kv, err = s.quasarStore.acquire(factory)
	if err != nil {
		return nil, err
	}
	started := false
	defer func() {
		if !started {
			log.kv.Close()
		}
	}()
	if cfg.Observer || cfg.ScaleUp {
		return nil, errQuasarMembership
	}
	all, err := quasarMemberIDs(s.Name(), names)
	if err != nil {
		return nil, err
	}
	id := getHash(s.Name())
	peers := all
	if cfg.Name != defaultMetaGroupName {
		peers = slices.Clone(assignment)
		for _, peer := range peers {
			if !slices.Contains(all, peer) {
				return nil, errQuasarMembership
			}
		}
	}
	slices.Sort(peers)
	if len(peers) < 2 || len(slices.Compact(slices.Clone(peers))) != len(peers) || !slices.Contains(peers, id) {
		return nil, errQuasarMembership
	}
	// Scope names to the deployment and JS domain, including the owning account.
	log.prefix = "/hanzo/data.pubsub/v1/" + quasarDigest([]byte(strings.Join([]string{s.ClusterName(), opts.JetStreamDomain, account, cfg.Name}, "\x00")))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	key := log.prefix + "/head"
	raw, err := log.kv.Get(ctx, key)
	if err != nil {
		return nil, err
	}
	marker := filepath.Join(cfg.Store, quasarMarker)
	binding := []byte(log.prefix)
	previous, err := os.ReadFile(marker)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	if previous != nil && (!bytes.Equal(previous, binding) || raw == nil) {
		return nil, errors.New("quasar: group identity changed or committed head unavailable")
	}
	if raw == nil {
		init, _ := json.Marshal(log.initialHead(peers))
		if _, err = log.kv.CAS(ctx, key, nil, init); err != nil {
			return nil, err
		}
		raw, err = log.kv.Get(ctx, key)
		if err != nil {
			return nil, err
		}
	}
	var h quasarHead
	if err := json.Unmarshal(raw, &h); err != nil {
		return nil, err
	}
	if err := log.checkKey(h); err != nil {
		return nil, err
	}
	if !slices.Equal(h.Members, peers) {
		return nil, errQuasarMembership
	}
	if previous == nil {
		if err = os.MkdirAll(cfg.Store, defaultDirPerms); err != nil {
			return nil, err
		}
		if err = os.WriteFile(marker, binding, 0600); err != nil {
			return nil, err
		}
	}
	var nonce [16]byte
	rand.Read(nonce[:])
	sys := s.SystemAccount()
	if sys == nil {
		return nil, ErrNoSysAccount
	}
	n := &quasarNode{s: s, id: id, group: cfg.Name, account: account, system: sys.Name, dir: cfg.Store,
		lastRaw: raw, changed: time.Now(), session: hex.EncodeToString(nonce[:]), created: time.Now(), log: log, h: h, recovering: true,
		quit: make(chan struct{}), done: make(chan struct{}), lead: make(chan bool, 32), wake: make(chan struct{}, 1),
		peers: make(map[string]quasarSeen), apply: newIPQueue[*CommittedEntry](s, "QUASAR "+cfg.Name+" committed")}
	n.ctx, n.cancel = context.WithCancel(context.Background())
	if err = n.RecreateInternalSubs(); err != nil {
		n.apply.unregister()
		n.cancel()
		return nil, err
	}
	s.registerRaftNode(n.group, n)
	started = true
	go n.run()
	return n, nil
}

func (n *quasarNode) run() {
	defer close(n.done)
	defer n.s.unregisterRaftNode(n.group)
	defer n.log.kv.Close()

	defer n.apply.unregister()
	defer func() {
		n.mu.Lock()
		sub, progress := n.sub, n.progressSub
		n.sub, n.progressSub = nil, nil
		n.mu.Unlock()
		n.s.sysUnsubscribe(sub)
		n.s.sysUnsubscribe(progress)
	}()
	t := time.NewTicker(quasarTick)
	defer t.Stop()
	for {
		if err := n.tick(); err != nil && n.ctx.Err() == nil && !errors.Is(err, errQuasarFence) {
			n.s.RateLimitWarnf("Quasar %s fenced: %v", n.group, err)
		}
		select {
		case <-n.quit:
			return
		case <-t.C:
		case <-n.wake:
		}
	}
}

// Caller holds mu. On loss, a pending proposal cannot be retried against a
// new owner. No client ack is emitted from here or from the submission path.
func (n *quasarNode) setActive(on bool) {
	if on == n.active {
		return
	}
	n.active = on
	if on {
		n.leaderSince = time.Now()
	} else {
		n.leaderSince = time.Time{}
		n.pending = nil
		n.boundaries = nil
		n.queued = 0
	}
	select {
	case n.lead <- on:
	default:
		// No monitor progress. Never silently lose a demotion.
		n.active = false
		n.cancel()
		select {
		case <-n.quit:
		default:
			close(n.quit)
		}
	}
}

// Broker progress is monitoring data only. Send it on the authenticated
// system account, keeping it out of the Quasar commit path and log.
func (n *quasarNode) announce() {
	if time.Since(n.pulse) < quasarPulse {
		return
	}
	n.mu.Lock()
	me := quasarProgress{Peer: n.id, Applied: n.applied}
	n.mu.Unlock()
	data, _ := json.Marshal(me)
	n.s.sendInternalMsgLocked(n.progressSubject(), "", nil, data)
	n.pulse = time.Now()
}

func (n *quasarNode) tick() error {
	err := n.step()
	if err != nil {
		n.mu.Lock()
		n.writeErr = err
		n.lastContact = time.Time{}
		n.setActive(false)
		n.mu.Unlock()
	} else {
		n.announce()
	}
	return err
}

func (n *quasarNode) step() error {
	key := n.log.prefix + "/head"
	raw, err := n.log.kv.Get(n.ctx, key)
	if err != nil {
		return err
	}
	var h quasarHead
	if err = json.Unmarshal(raw, &h); err != nil {
		return err
	}
	n.mu.Lock()
	if !slices.Equal(h.Members, n.h.Members) || !bytes.Equal(h.KeyProof, n.h.KeyProof) ||
		h.Index < n.h.Index || h.Epoch < n.h.Epoch || h.Beat < n.h.Beat ||
		(h.Index == n.h.Index && h.Tip != n.h.Tip) || (h.Index == 0) != (h.Tip == "") ||
		(h.Owner == "") != (h.Session == "") || (h.Owner != "" && !slices.Contains(h.Members, h.Owner)) ||
		(h.Epoch == n.h.Epoch && h.Owner != "" && (h.Owner != n.h.Owner || h.Session != n.h.Session)) {
		n.mu.Unlock()
		return errors.New("quasar: inconsistent committed head")
	}
	if !bytes.Equal(raw, n.lastRaw) {
		if len(n.lastRaw) > 0 || h.Epoch > n.h.Epoch {
			n.ownerSeen = time.Now()
		}
		n.lastRaw = raw
		n.changed = time.Now()
	}
	mine := h.Owner == n.id && h.Session == n.session
	// A previous uncertain write or loss of contact requires a fresh epoch.
	lost := n.writeErr != nil || (!n.lastContact.IsZero() && time.Since(n.lastContact) > quasarExpiry)
	n.h = h
	n.lastContact = time.Now()
	n.writeErr = nil
	if !mine || lost || n.paused || n.observer || n.yield {
		n.setActive(false)
	}
	if lost && mine {
		n.yield = true
	}
	paused := n.paused
	n.mu.Unlock()
	if !paused {
		if err = n.catchUp(h); err != nil {
			return err
		}
	}
	n.mu.Lock()
	if n.ctx.Err() != nil {
		n.mu.Unlock()
		return n.ctx.Err()
	}
	can := !n.paused && !n.observer && !n.yield && time.Now().After(n.yieldUntil)
	ready := n.delivered == h.Index && n.applied == h.Index && !n.recovering
	next := h
	var batch []*Entry
	switch {
	case mine && !can:
		next.Owner, next.Session, next.Preferred = "", "", n.preferred
		n.yield, n.preferred = false, ""
		n.yieldUntil = time.Now().Add(quasarExpiry)
	case mine:
		if ready {
			n.setActive(true)
		}
		if len(n.pending) > 0 && n.active {
			batch = n.takeBatch()
		} else if time.Since(n.renewed) < quasarPulse {
			n.mu.Unlock()
			return nil
		}
	case can && ready && (h.Owner == "" || time.Since(n.changed) >= quasarExpiry):
		if h.Preferred != "" && h.Preferred != n.id && time.Since(n.changed) < quasarPulse {
			n.mu.Unlock()
			return nil
		}
		next.Epoch++
		next.Owner, next.Session, next.Preferred = n.id, n.session, ""
	default:
		if !mine {
			n.yield = false
		}
		n.mu.Unlock()
		return nil
	}
	n.mu.Unlock()
	if len(batch) > 0 {
		next.Index++
		next.Tip, err = n.log.stage(n.ctx, quasarBatch{Previous: h.Tip, Index: next.Index, Entries: batch})
		if err != nil {
			return err
		}
		// A slow stage may outlast a stepdown or
		// our local contact deadline. Leave the staged chunks unreachable.
		if !n.Leader() {
			return errQuasarFence
		}
	}
	next.Beat++
	body, _ := json.Marshal(next)
	ok, err := n.log.kv.CAS(n.ctx, key, raw, body)
	if err != nil {
		return err
	}
	if !ok {
		return errQuasarFence
	}
	n.renewed = time.Now()
	n.mu.Lock()
	n.h = next
	n.lastContact = n.renewed
	// Only the authoritative CAS may expose a newly committed record to JS.
	if len(batch) > 0 {
		n.deliver(next.Index, next.Tip, batch)
	}
	if next.Owner == n.id && next.Session == n.session && !n.active && !n.yield && !n.observer && !n.paused && n.applied == next.Index && n.ctx.Err() == nil {
		n.setActive(true)
	}
	n.mu.Unlock()
	return nil
}

// Verify the entire suffix up to our last delivered digest before applying
// it. Keep only references on a cold start, not a second copy of the stream.
func (n *quasarNode) catchUp(h quasarHead) error {
	n.mu.Lock()
	from, tip := n.delivered, n.tip
	n.mu.Unlock()
	id := h.Tip
	var ids []string
	var b quasarBatch
	var err error
	for i := h.Index; i > from; i-- {
		b, err = n.log.load(n.ctx, id, i)
		if err != nil {
			return err
		}
		ids = append(ids, id)
		id = b.Previous
	}
	if id != tip {
		return errors.New("quasar: committed log does not extend local history")
	}
	for i := len(ids) - 1; i >= 0; i-- {
		if i != len(ids)-1 {
			b, err = n.log.load(n.ctx, ids[i], h.Index-uint64(i))
			if err != nil {
				return err
			}
		}
		n.mu.Lock()
		if n.paused || n.ctx.Err() != nil {
			n.mu.Unlock()
			return nil
		}
		n.deliver(b.Index, ids[i], b.Entries)
		n.mu.Unlock()
	}
	n.mu.Lock()
	if n.recovering && n.delivered == h.Index && !n.paused {
		n.apply.push(nil)
		n.recovering = false
	}
	n.mu.Unlock()
	return nil
}

func (n *quasarNode) deliver(index uint64, tip string, entries []*Entry) {
	n.delivered, n.tip = index, tip
	n.apply.push(newCommittedEntry(index, entries))
}

func (n *quasarNode) wakeUp() {
	select {
	case n.wake <- struct{}{}:
	default:
	}
}
func (n *quasarNode) takeBatch() []*Entry {
	// JetStream can publish a transaction with ProposeMulti. Never leave a
	// committed prefix of that call behind if the writer dies between CASes.
	size, k, groups := 0, 0, 0
	for _, count := range n.boundaries {
		if k > 0 && k+count > 512 {
			break
		}
		add := 0
		for _, e := range n.pending[k : k+count] {
			add += len(e.Data)
		}
		if k > 0 && size+add > 256<<10 {
			break
		}
		size += add
		k += count
		groups++
	}
	n.boundaries = n.boundaries[groups:]
	out := n.pending[:k:k]
	n.pending = n.pending[k:]
	n.queued -= size
	if len(n.pending) > 0 {
		n.wakeUp()
	}
	return out
}

func (n *quasarNode) Propose(data []byte) error {
	return n.ProposeMulti([]*Entry{{Type: EntryNormal, Data: data}})
}
func (n *quasarNode) ProposeMulti(entries []*Entry) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.proposeMultiLocked(entries)
}

func (n *quasarNode) proposeMultiLocked(entries []*Entry) error {
	if !n.isLeader() {
		return errNotLeader
	}
	size := 0
	for _, e := range entries {
		if e == nil || len(e.Data) == 0 || (e.Type != EntryNormal && e.Type != EntrySnapshot) {
			return errors.New("quasar: unsupported proposal")
		}
		size += len(e.Data)
	}
	if n.queued+size > quasarMaxQueued || len(entries)+len(n.pending) > 65535 {
		return errors.New("quasar: proposal queue full")
	}
	for _, e := range entries {
		n.pending = append(n.pending, newEntry(e.Type, bytes.Clone(e.Data)))
	}
	if len(entries) > 0 {
		n.boundaries = append(n.boundaries, len(entries))
	}
	n.queued += size
	n.wakeUp()
	return nil
}
