// Copyright 2026 Hanzo AI Inc.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"maps"
	"reflect"
	"strings"
	"testing"
)

// Single-threaded fault injector. Never return a mutable reference into storage.
type logTestKV struct {
	chunks    map[string][]byte
	failAfter int
	failure   error
}

func (kv *logTestKV) Get(_ context.Context, key string) ([]byte, error) {
	return bytes.Clone(kv.chunks[key]), nil
}

func (kv *logTestKV) CAS(_ context.Context, key string, old, next []byte) (bool, error) {
	if kv.failure != nil && len(kv.chunks) >= kv.failAfter {
		return false, kv.failure
	}
	cur, exists := kv.chunks[key]
	if exists != (old != nil) || !bytes.Equal(cur, old) {
		return false, nil
	}
	kv.chunks[key] = bytes.Clone(next)
	return true, nil
}

func (*logTestKV) Close() error { return nil }

func logTestCipher(t *testing.T, key byte) cipher.AEAD {
	t.Helper()
	block, err := aes.NewCipher(bytes.Repeat([]byte{key}, 32))
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		t.Fatal(err)
	}
	return aead
}

func TestQuasarLogEncryptedReplay(t *testing.T) {
	kv := &logTestKV{chunks: make(map[string][]byte)}
	l := quasarLog{kv: kv, prefix: "/groups/a", aead: logTestCipher(t, 1)}
	first, err := l.stage(t.Context(), quasarBatch{Index: 1, Entries: []*Entry{{Type: EntryNormal, Data: []byte("first")}}})
	if err != nil {
		t.Fatal(err)
	}
	// Two full chunks and one partial chunk, with the index and parent encrypted.
	batch := quasarBatch{Index: 2, Previous: first, Entries: []*Entry{
		{Type: EntrySnapshot, Data: bytes.Repeat([]byte{0, 1, 2, 3}, quasarChunkSize/2)},
		{Type: EntryNormal, Data: []byte("second")},
	}}
	id, err := l.stage(t.Context(), batch)
	if err != nil {
		t.Fatal(err)
	}
	base := l.prefix + "/log/" + id + "/"
	if len(kv.chunks) != 4 || len(kv.chunks[base+"0"]) != quasarChunkSize+1 || len(kv.chunks[base+"1"]) != quasarChunkSize+1 || len(kv.chunks[base+"2"]) < 2 {
		t.Fatal("missing encrypted batch chunks")
	}
	if bytes.Contains(kv.chunks[base+"0"], []byte(first)) {
		t.Fatal("previous digest in plaintext")
	}
	got, err := l.load(t.Context(), id, 2)
	if err != nil || !reflect.DeepEqual(got, batch) {
		t.Fatalf("batch did not round-trip: %v", err)
	}
	if _, err = l.load(t.Context(), id, 1); err == nil {
		t.Fatal("accepted wrong replay index")
	}

	// Make the ciphertext reachable under another prefix to exercise the AEAD
	// associated-data check, not just the absence of the requested key.
	other := l
	other.prefix = "/groups/b"
	copied := make(map[string][]byte)
	for k, b := range kv.chunks {
		copied[other.prefix+strings.TrimPrefix(k, l.prefix)] = b
	}
	other.kv = &logTestKV{chunks: copied}
	if _, err = other.load(t.Context(), id, 2); err == nil {
		t.Fatal("accepted ciphertext from a different group")
	}
	other = l
	other.aead = logTestCipher(t, 2)
	if _, err = other.load(t.Context(), id, 2); err == nil {
		t.Fatal("accepted wrong key")
	}

	for _, tc := range []struct {
		name   string
		change func(map[string][]byte)
	}{
		{"missing-middle", func(m map[string][]byte) { delete(m, base+"1") }},
		{"missing-terminal", func(m map[string][]byte) { delete(m, base+"2") }},
		{"reordered", func(m map[string][]byte) { m[base+"0"], m[base+"1"] = m[base+"1"], m[base+"0"] }},
		{"invalid-header", func(m map[string][]byte) { m[base+"2"] = []byte{2, 0} }},
		{"short-intermediate", func(m map[string][]byte) { m[base+"1"] = []byte{0, 1} }},
		{"premature-end", func(m map[string][]byte) { b := bytes.Clone(m[base+"0"]); b[0] = 1; m[base+"0"] = b }},
		{"damaged-body", func(m map[string][]byte) { b := bytes.Clone(m[base+"1"]); b[8] ^= 1; m[base+"1"] = b }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chunks := maps.Clone(kv.chunks)
			tc.change(chunks)
			log := l
			log.kv = &logTestKV{chunks: chunks}
			if _, err := log.load(t.Context(), id, 2); err == nil {
				t.Fatal("accepted damaged log")
			}
		})
	}
}

func TestQuasarLogIncompleteStage(t *testing.T) {
	fault := errors.New("injected quorum failure")
	kv := &logTestKV{chunks: make(map[string][]byte), failAfter: 1, failure: fault}
	// Without the production AEAD the encoding is deterministic, which also
	// tests identical and conflicting create-only retries on the same keys.
	l := quasarLog{kv: kv, prefix: "/groups/a"}
	batch := quasarBatch{Index: 1, Entries: []*Entry{{Type: EntryNormal, Data: bytes.Repeat([]byte{1}, quasarChunkSize)}}}
	if id, err := l.stage(t.Context(), batch); id != "" || !errors.Is(err, fault) || len(kv.chunks) != 1 {
		t.Fatalf("partial stage returned %q, %v, stored %d chunks", id, err, len(kv.chunks))
	}
	kv.failure = nil
	id, err := l.stage(t.Context(), batch)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := l.load(t.Context(), id, 1); err != nil || !reflect.DeepEqual(got, batch) {
		t.Fatalf("retry failed: %v", err)
	}
	key := l.prefix + "/log/" + id + "/0"
	kv.chunks[key] = []byte{1, 42}
	if id, err := l.stage(t.Context(), batch); id != "" || err == nil || !bytes.Equal(kv.chunks[key], []byte{1, 42}) {
		t.Fatal("conflicting immutable chunk was accepted or overwritten")
	}
}

func TestQuasarLogRejectsInvalidRecords(t *testing.T) {
	kv := &logTestKV{chunks: make(map[string][]byte)}
	l := quasarLog{kv: kv, prefix: "/groups/a"}
	for _, bad := range []string{"", strings.Repeat("z", 64), strings.Repeat("0", 63)} {
		if _, err := l.load(t.Context(), bad, 1); err == nil {
			t.Fatal("accepted malformed digest")
		}
	}
	entries := []*Entry{{Type: EntryNormal, Data: []byte("data")}}
	for i, batch := range []quasarBatch{
		{Index: 0, Entries: entries},
		{Index: 1, Previous: strings.Repeat("a", 64), Entries: entries},
		{Index: 2, Entries: entries},
		{Index: 2, Previous: "ff", Entries: entries},
		{Index: 2, Previous: strings.Repeat("z", 64), Entries: entries},
		{Index: 1},
		{Index: 1, Entries: []*Entry{nil}},
		{Index: 1, Entries: []*Entry{{Type: EntryNormal}}},
		{Index: 1, Entries: []*Entry{{Type: EntryType(255), Data: []byte{1}}}},
	} {
		id, err := l.stage(t.Context(), batch)
		if err != nil {
			continue
		} // Rejecting invalid data before it is staged is also safe.
		if _, err := l.load(t.Context(), id, batch.Index); err == nil {
			t.Errorf("accepted invalid batch %d", i)
		}
	}
}
