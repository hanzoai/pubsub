package server

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
)

// QuasarKV is hanzod's quorum-backed register interface. Get must be a
// linearizable read (nil on absence). CAS(nil, next) is create-only. A CAS
// success means the complete record has been committed by Quasar.
type QuasarKV interface {
	Get(context.Context, string) ([]byte, error)
	CAS(context.Context, string, []byte, []byte) (bool, error)
	Close() error
}
type quasarKV = QuasarKV

// A group has exactly one mutable head. All state transitions (including a
// change of writer) serialize on this key. A heartbeat is a new version, never
// an unconditional write. The epoch and per-incarnation nonce fence old owners.
type quasarHead struct {
	Members                   []string
	Owner, Session, Preferred string
	Epoch, Beat, Index        uint64
	Tip                       string
	KeyProof                  []byte
}

type quasarBatch struct {
	Previous string
	Index    uint64
	Entries  []*Entry
}

type quasarLog struct {
	kv     QuasarKV
	prefix string
	aead   cipher.AEAD
}

const quasarChunkSize = 512 << 10
const quasarMaxRecord = 128 << 20

func quasarCipher() (cipher.AEAD, error) {
	path := os.Getenv("PUBSUB_QUASAR_KEY_FILE")
	if path == "" {
		return nil, errors.New("pubsub: PUBSUB_QUASAR_KEY_FILE must point to a shared 32-byte log key")
	}
	key, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	if len(key) != 32 {
		return nil, errors.New("pubsub: Quasar log key must be exactly 32 raw bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// Authenticate the log key even on an empty group, before permitting a
// broker to acquire ownership or submit data encrypted with a different key.
func (l *quasarLog) initialHead(peers []string) quasarHead {
	h := quasarHead{Members: peers}
	if l.aead != nil {
		h.KeyProof = l.aead.Seal(nil, nil, nil, []byte(l.prefix+"/key-proof"))
	}
	return h
}

func (l *quasarLog) checkKey(h quasarHead) error {
	if l.aead == nil && h.KeyProof == nil {
		return nil
	}
	if l.aead != nil && len(h.KeyProof) == l.aead.Overhead() {
		if _, err := l.aead.Open(nil, nil, h.KeyProof, []byte(l.prefix+"/key-proof")); err == nil {
			return nil
		}
	}
	return errors.New("quasar: group log key mismatch")
}

func quasarDigest(b []byte) string {
	d := sha256.Sum256(b)
	return hex.EncodeToString(d[:])
}

// Publish immutable, content-addressed chunks before attempting the head
// CAS. Incomplete writes and losing writers never enter the committed log.
// The prefix is authenticated so a record cannot move between groups.
func (l *quasarLog) stage(ctx context.Context, b quasarBatch) (string, error) {
	raw, err := json.Marshal(b)
	if err != nil {
		return "", err
	}
	if l.aead != nil {
		raw = l.aead.Seal(nil, nil, raw, []byte(l.prefix))
	}
	if len(raw) > quasarMaxRecord {
		return "", errors.New("quasar: oversized log batch")
	}
	id := quasarDigest(raw)
	for i := 0; len(raw) > 0; i++ {
		size := min(len(raw), quasarChunkSize)
		key := fmt.Sprintf("%s/log/%s/%d", l.prefix, id, i)
		// A short terminal chunk is indicated by its header. The digest covers
		// the assembled ciphertext, including the nonce and authentication tag.
		part := make([]byte, 1+size)
		if size == len(raw) {
			part[0] = 1
		}
		copy(part[1:], raw[:size])
		ok, err := l.kv.CAS(ctx, key, nil, part)
		if err != nil {
			return "", err
		}
		if !ok {
			prior, err := l.kv.Get(ctx, key)
			if err != nil {
				return "", err
			}
			if !bytes.Equal(prior, part) {
				return "", errors.New("quasar: immutable chunk mismatch")
			}
		}
		raw = raw[size:]
	}
	return id, nil
}

func (l *quasarLog) load(ctx context.Context, id string, index uint64) (quasarBatch, error) {
	var b quasarBatch
	if len(id) != 64 {
		return b, errors.New("quasar: invalid digest length")
	}
	if _, err := hex.DecodeString(id); err != nil {
		return b, err
	}
	var raw []byte
	for i := 0; ; i++ {
		part, err := l.kv.Get(ctx, fmt.Sprintf("%s/log/%s/%d", l.prefix, id, i))
		if err != nil {
			return b, err
		}
		if len(part) < 2 || len(part) > quasarChunkSize+1 || part[0] > 1 || (part[0] == 0 && len(part) != quasarChunkSize+1) || len(raw)+len(part)-1 > quasarMaxRecord {
			return b, errors.New("quasar: missing or invalid log chunk")
		}
		raw = append(raw, part[1:]...)
		if part[0] == 1 {
			break
		}
	}
	if quasarDigest(raw) != id {
		return b, errors.New("quasar: batch digest mismatch")
	}
	if l.aead != nil {
		var err error
		raw, err = l.aead.Open(nil, nil, raw, []byte(l.prefix))
		if err != nil {
			return b, fmt.Errorf("quasar: decrypt record: %w", err)
		}
	}
	if err := json.Unmarshal(raw, &b); err != nil {
		return b, err
	}
	if b.Index != index || index == 0 || (index == 1) != (b.Previous == "") || len(b.Entries) == 0 {
		return b, errors.New("quasar: broken log sequence")
	}
	if b.Previous != "" {
		if d, err := hex.DecodeString(b.Previous); err != nil || len(d) != sha256.Size {
			return b, errors.New("quasar: invalid previous digest")
		}
	}
	for _, e := range b.Entries {
		if e == nil || (e.Type != EntryNormal && e.Type != EntrySnapshot) || len(e.Data) == 0 {
			return b, errors.New("quasar: invalid log entry")
		}
	}
	return b, nil
}
