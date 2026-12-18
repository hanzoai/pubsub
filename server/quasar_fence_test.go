// Copyright 2026 Hanzo AI Inc.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// All calls are driven by the test, with no background timers. Install the
// successor atomically between a stale writer staging a batch and its CAS.
type quasarFenceKV struct {
	logTestKV
	headKey  string
	onCommit func()
}

func (kv *quasarFenceKV) CAS(ctx context.Context, key string, old, next []byte) (bool, error) {
	if key == kv.headKey && kv.onCommit != nil {
		f := kv.onCommit
		kv.onCommit = nil
		f()
	}
	return kv.logTestKV.CAS(ctx, key, old, next)
}

func newQuasarFenceNode(t *testing.T) (*quasarNode, *quasarFenceKV) {
	t.Helper()
	const prefix = "/quasar-test/group"
	h := quasarHead{Members: []string{"a", "b", "c"}, Owner: "a", Session: "first", Epoch: 1}
	raw, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	kv := &quasarFenceKV{headKey: prefix + "/head"}
	kv.chunks = map[string][]byte{kv.headKey: raw}
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	now := time.Now()
	s := &Server{}
	n := &quasarNode{
		s: s, id: h.Owner, session: h.Session, h: h, ctx: ctx, cancel: cancel,
		log: quasarLog{kv: kv, prefix: prefix}, lead: make(chan bool, 8), wake: make(chan struct{}, 1),
		quit: make(chan struct{}), done: make(chan struct{}),
		apply: newIPQueue[*CommittedEntry](s, "fence-test"), active: true, lastContact: now,
		peers: make(map[string]quasarSeen), pulse: now, renewed: now,
	}
	for _, peer := range h.Members {
		n.peers[peer] = quasarSeen{observed: now}
	}
	t.Cleanup(n.apply.unregister)
	return n, kv
}

func TestQuasarFenceStagedWriter(t *testing.T) {
	n, kv := newQuasarFenceNode(t)
	if err := n.Propose([]byte("losing-publish")); err != nil {
		t.Fatal(err)
	}
	successor := n.h
	successor.Owner, successor.Session, successor.Epoch = "b", "second", 2
	raw, err := json.Marshal(successor)
	if err != nil {
		t.Fatal(err)
	}
	kv.onCommit = func() {
		if len(kv.chunks) < 2 {
			t.Fatal("writer attempted to commit before staging")
		}
		kv.chunks[kv.headKey] = raw
	}
	if err := n.tick(); !errors.Is(err, errQuasarFence) {
		t.Fatalf("expected fenced CAS, got %v", err)
	}
	if !bytes.Equal(kv.chunks[kv.headKey], raw) || n.delivered != 0 || n.apply.len() != 0 {
		t.Fatal("losing writer overwrote the head or exposed an uncommitted publish")
	}
	if err := n.tick(); err != nil {
		t.Fatal(err)
	}
	if n.Leader() || n.GroupLeader() != "b" || n.Term() != 2 || !errors.Is(n.Propose([]byte("late")), errNotLeader) {
		t.Fatal("old owner retained proposal authority")
	}

	// Commit a different value at the contested index. Replay must follow the
	// authoritative tip and must never discover the loser's staged record.
	tip, err := n.log.stage(t.Context(), quasarBatch{Index: 1, Entries: []*Entry{{Type: EntryNormal, Data: []byte("winning-publish")}}})
	if err != nil {
		t.Fatal(err)
	}
	successor.Index, successor.Tip = 1, tip
	kv.chunks[kv.headKey], err = json.Marshal(successor)
	if err != nil {
		t.Fatal(err)
	}
	if err := n.tick(); err != nil {
		t.Fatal(err)
	}
	if err := n.tick(); err != nil {
		t.Fatal(err)
	}
	commits := n.apply.pop()
	if len(commits) != 1 || commits[0] == nil || commits[0].Index != 1 || len(commits[0].Entries) != 1 || string(commits[0].Entries[0].Data) != "winning-publish" {
		t.Fatal("expected only the successor's committed value at index 1")
	}
}

func TestQuasarFenceNoQuorum(t *testing.T) {
	n, kv := newQuasarFenceNode(t)
	if err := n.Propose([]byte("in-flight")); err != nil {
		t.Fatal(err)
	}
	// Only our local heartbeat is still fresh.
	n.peers["b"], n.peers["c"] = quasarSeen{}, quasarSeen{}
	if n.Quorum() || n.Leader() || !errors.Is(n.Propose([]byte("late")), errNotLeader) {
		t.Fatal("minority still authorized to propose")
	}
	if err := n.tick(); err != nil {
		t.Fatal(err)
	}
	var h quasarHead
	if err := json.Unmarshal(kv.chunks[kv.headKey], &h); err != nil {
		t.Fatal(err)
	}
	if h.Owner != "" || h.Session != "" || h.Index != 0 || h.Tip != "" || len(n.pending) != 0 || n.queued != 0 || n.apply.len() != 0 {
		t.Fatal("minority committed or retained pending work rather than relinquishing ownership")
	}
}

func TestQuasarFenceExpiredSession(t *testing.T) {
	n, _ := newQuasarFenceNode(t)
	n.lastContact = time.Now().Add(-2 * quasarExpiry)
	if n.Leader() || !errors.Is(n.Propose([]byte("late")), errNotLeader) {
		t.Fatal("expired owner still accepts proposals")
	}
	if err := n.tick(); err != nil {
		t.Fatal(err)
	}
	if n.Leader() || n.h.Owner != "" {
		t.Fatal("expired owner resumed without surrendering the old epoch")
	}
	n.yieldUntil = time.Time{}
	if err := n.tick(); err != nil {
		t.Fatal(err)
	}
	if !n.Leader() || n.Term() != 2 {
		t.Fatal("expected reacquisition under a new epoch")
	}
}

func TestQuasarFenceRejectsHistoryFork(t *testing.T) {
	n, _ := newQuasarFenceNode(t)
	n.tip, n.delivered = quasarDigest([]byte("local")), 1
	// The new tail is valid and contiguous, but its first link is a fork.
	tip := quasarDigest([]byte("other"))
	for i := uint64(2); i <= 3; i++ {
		var err error
		tip, err = n.log.stage(t.Context(), quasarBatch{Previous: tip, Index: i, Entries: []*Entry{{Type: EntryNormal, Data: []byte("wrong")}}})
		if err != nil {
			t.Fatal(err)
		}
	}
	h := n.h
	h.Index, h.Tip = 3, tip
	if err := n.catchUp(h); err == nil || n.apply.len() != 0 || n.delivered != 1 || n.tip != quasarDigest([]byte("local")) {
		t.Fatal("forked history reached JetStream before ancestry verification")
	}
}

func TestQuasarFenceLocalCleanup(t *testing.T) {
	n, kv := newQuasarFenceNode(t)
	// This test node never started its runner, so it is already stopped.
	close(n.done)
	root := t.TempDir()
	n.dir = filepath.Join(root, "local")
	if err := os.Mkdir(n.dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(n.dir, quasarMarker), []byte(n.log.prefix), 0600); err != nil {
		t.Fatal(err)
	}
	sibling := filepath.Join(root, "unrelated")
	if err := os.WriteFile(sibling, []byte("retain"), 0600); err != nil {
		t.Fatal(err)
	}
	head := bytes.Clone(kv.chunks[kv.headKey])
	kv.chunks["/quasar-test/other/head"] = []byte("retain")
	n.Delete()
	n.Delete()
	if !n.IsDeleted() || !bytes.Equal(kv.chunks[kv.headKey], head) || string(kv.chunks["/quasar-test/other/head"]) != "retain" {
		t.Fatal("local cleanup modified shared state")
	}
	if data, err := os.ReadFile(sibling); err != nil || string(data) != "retain" {
		t.Fatal("local cleanup touched a sibling")
	}
}

func TestQuasarAtomicBatchBoundary(t *testing.T) {
	n, _ := newQuasarFenceNode(t)
	require_NoError(t, n.Propose([]byte("before")))
	batch := make([]*Entry, 513)
	for i := range batch {
		batch[i] = &Entry{Type: EntryNormal, Data: bytes.Repeat([]byte("x"), 600)}
	}
	require_NoError(t, n.ProposeMulti(batch))
	require_NoError(t, n.Propose([]byte("after")))
	for i, expected := range []int{1, len(batch), 1} {
		require_NoError(t, n.tick())
		entries := n.apply.pop()
		if len(entries) != 1 || entries[0].Index != uint64(i+1) || len(entries[0].Entries) != expected {
			t.Fatalf("split or misordered atomic proposal at index %d", i+1)
		}
		n.Applied(entries[0].Index)
	}
	if n.queued != 0 || len(n.pending) != 0 || len(n.boundaries) != 0 {
		t.Fatal("pending proposal leak")
	}
}

func TestQuasarKeyBinding(t *testing.T) {
	log := quasarLog{prefix: "A", aead: logTestCipher(t, 1)}
	head := log.initialHead([]string{"a", "b", "c"})
	require_NoError(t, log.checkKey(head))
	for _, other := range []quasarLog{
		{prefix: "B", aead: log.aead}, {prefix: log.prefix, aead: logTestCipher(t, 2)}, {prefix: log.prefix},
	} {
		if err := other.checkKey(head); err == nil {
			t.Fatal("accepted wrong group or data key on empty log")
		}
	}
	head.KeyProof = nil
	if log.checkKey(head) == nil {
		t.Fatal("accepted missing key proof")
	}
}

func TestQuasarRefusesLegacyAndMissingHead(t *testing.T) {
	t.Setenv("PUBSUB_QUASAR_KEY_FILE", "")
	kv := &logTestKV{chunks: map[string][]byte{}}
	s := &Server{opts: &Options{QuasarPeers: []string{"a", "b", "c"}, QuasarStore: func() (QuasarKV, error) { return kv, nil }}}
	s.info.Name, s.info.Cluster = "a", "staging"
	dir := t.TempDir()
	require_NoError(t, s.checkConsensusStore(dir))
	for _, name := range []string{"peers.idx", "tav.idx", "old-data"} {
		file := filepath.Join(dir, name)
		require_NoError(t, os.WriteFile(file, []byte("retain"), 0600))
		if s.checkConsensusStore(dir) == nil {
			t.Fatalf("accepted %s", name)
		}
		contents, err := os.ReadFile(file)
		require_NoError(t, err)
		require_Equal(t, string(contents), "retain")
		require_NoError(t, os.Remove(file))
	}
	cfg := &RaftConfig{Name: defaultMetaGroupName, Store: dir}
	prefix := "/hanzo/data.pubsub/v1/" + quasarDigest([]byte("staging\x00\x00SYS\x00"+defaultMetaGroupName))
	marker := filepath.Join(dir, quasarMarker)
	require_NoError(t, os.WriteFile(marker, []byte(prefix), 0600))
	if _, err := s.startQuasarNode("SYS", cfg, nil); err == nil || len(kv.chunks) != 0 {
		t.Fatal("re-created lost authoritative head")
	}
	require_NoError(t, os.WriteFile(filepath.Join(dir, "tav.idx"), []byte("retain"), 0600))
	if s.checkConsensusStore(dir) == nil {
		t.Fatal("accepted mixed store")
	}
}
