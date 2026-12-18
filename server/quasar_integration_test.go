// Copyright 2026 Hanzo AI Inc.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	clientv3 "go.etcd.io/etcd/client/v3"
)

// One linearizable keyspace shared by all brokers, including their restarts.
// Copy both ways so clients can't mutate committed state without a CAS.
type quasarClusterKV struct {
	mu   sync.Mutex
	data map[string][]byte
}

func (kv *quasarClusterKV) Get(ctx context.Context, key string) ([]byte, error) {
	kv.mu.Lock()
	defer kv.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return bytes.Clone(kv.data[key]), nil
}

func (kv *quasarClusterKV) CAS(ctx context.Context, key string, old, next []byte) (bool, error) {
	kv.mu.Lock()
	defer kv.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	current, exists := kv.data[key]
	if exists != (old != nil) || !bytes.Equal(current, old) {
		return false, nil
	}
	if next == nil {
		delete(kv.data, key)
	} else {
		kv.data[key] = bytes.Clone(next)
	}
	return true, nil
}

func (*quasarClusterKV) Close() error { return nil }

func TestQuasarClusterJetStreamFailover(t *testing.T) {
	t.Setenv("PUBSUB_QUASAR_KEY_FILE", "")
	kv := &quasarClusterKV{data: make(map[string][]byte)}
	payloads := runQuasarClusterFailover(t, func() (QuasarKV, error) { return kv, nil })
	kv.mu.Lock()
	snapshot := maps.Clone(kv.data) // CAS always replaces immutable values.
	kv.mu.Unlock()
	checkQuasarClusterLogs(t, snapshot, nil, payloads)
}

func TestQuasarClusterEncryptedKineFailover(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "quasar.key")
	var key [32]byte
	_, err := rand.Read(key[:])
	require_NoError(t, err)
	require_NoError(t, os.WriteFile(keyFile, key[:], 0600))
	t.Setenv("PUBSUB_QUASAR_KEY_FILE", keyFile)
	aead, err := quasarCipher()
	require_NoError(t, err)

	// Each group owns its client and can close it independently. All connections
	// terminate at the same in-process Kine endpoint over TLS 1.3 with mTLS.
	cfg, fixture := quasarKineConfig(t, true)
	payloads := runQuasarClusterFailover(t, func() (QuasarKV, error) {
		cli, err := clientv3.New(cfg)
		if err != nil {
			return nil, err
		}
		return &quasarStore{client: cli}, nil
	})
	snapshot := make(map[string][]byte)
	fixture.mu.Lock()
	for k, record := range fixture.current {
		snapshot[k] = bytes.Clone(record.Value)
	}
	fixture.mu.Unlock()
	checkQuasarClusterLogs(t, snapshot, aead, payloads)
}

func runQuasarClusterFailover(t *testing.T, factory func() (QuasarKV, error)) []string {
	t.Helper()
	peers := []string{"Q-1", "Q-2", "Q-3"}
	c := &cluster{t: t, name: "QUASAR"}
	defer c.shutdown()

	// Reserve distinct loopback route addresses for the explicit mesh.
	var listeners []net.Listener
	var routes []string
	for range peers {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require_NoError(t, err)
		defer ln.Close()
		listeners = append(listeners, ln)
		routes = append(routes, "nats-route://"+ln.Addr().String())
	}
	for i, name := range peers {
		opts := DefaultOptions()
		opts.ServerName = name
		opts.HTTPPort = 0
		opts.JetStream = true
		opts.QuasarPeers = append([]string(nil), peers...)
		opts.QuasarStore = factory
		opts.StoreDir = t.TempDir()
		opts.Cluster = ClusterOpts{Name: c.name, Host: "127.0.0.1", Port: listeners[i].Addr().(*net.TCPAddr).Port}
		opts.Routes = RoutesFromStr(strings.Join(routes, ","))
		c.opts = append(c.opts, opts)
	}
	for _, ln := range listeners {
		require_NoError(t, ln.Close())
	}
	for _, opts := range c.opts {
		c.servers = append(c.servers, RunServer(opts))
	}
	c.checkClusterFormed()
	c.waitOnClusterReady()

	const streamName, subject, durable = "EVENTS", "events.new", "WORKER"
	const before, during, after = "before failover", "during failover", "after restart"
	nc, js := jsClientConnect(t, c.leader())
	defer nc.Close()
	_, err := js.AddStream(&nats.StreamConfig{
		Name: streamName, Subjects: []string{subject}, Storage: nats.FileStorage, Replicas: 3,
	})
	require_NoError(t, err)
	_, err = js.AddConsumer(streamName, &nats.ConsumerConfig{
		Durable: durable, FilterSubject: subject, AckPolicy: nats.AckExplicitPolicy, Replicas: 3,
	})
	require_NoError(t, err)
	publishAndAck := func(js nats.JetStreamContext, seq uint64, payload string) {
		t.Helper()
		pa, err := js.Publish(subject, []byte(payload))
		require_NoError(t, err)
		require_Equal(t, pa.Sequence, seq)
		sub, err := js.PullSubscribe(subject, durable, nats.Bind(streamName, durable))
		require_NoError(t, err)
		defer sub.Unsubscribe()
		msgs, err := sub.Fetch(1, nats.MaxWait(5*time.Second))
		require_NoError(t, err)
		require_Equal(t, len(msgs), 1)
		require_Equal(t, string(msgs[0].Data), payload)
		require_NoError(t, msgs[0].AckSync())
	}
	// Unsupported reconfiguration must fail without poisoning the assignment.
	if _, err := js.UpdateStream(&nats.StreamConfig{
		Name: streamName, Subjects: []string{subject}, Storage: nats.FileStorage, Replicas: 1,
	}); err == nil || !strings.Contains(err.Error(), "membership changes") {
		t.Fatalf("unexpected stream resize response: %v", err)
	}
	if _, err := js.UpdateConsumer(streamName, &nats.ConsumerConfig{
		Durable: durable, FilterSubject: subject, AckPolicy: nats.AckExplicitPolicy, Replicas: 1,
	}); err == nil || !strings.Contains(err.Error(), "membership changes") {
		t.Fatalf("unexpected consumer resize response: %v", err)
	}
	publishAndAck(js, 1, before)
	nc.Close()

	// Stop the actual stream leader and write while it is still down.
	c.waitOnStreamLeader(globalAccountName, streamName)
	old := c.streamLeader(globalAccountName, streamName)
	old.Shutdown()
	old.WaitForShutdown()
	c.waitOnLeader()
	c.waitOnStreamLeader(globalAccountName, streamName)
	c.waitOnConsumerLeader(globalAccountName, streamName, durable)
	leader := c.streamLeader(globalAccountName, streamName)
	require_NotEqual(t, leader, old)
	nc, js = jsClientConnect(t, leader)
	defer nc.Close()
	publishAndAck(js, 2, during)
	nc.Close()

	// Retain the factory and data directories across restarts. Check local
	// stores because a successful client read could just use the live leader.
	waitForReplicas := func() {
		t.Helper()
		checkFor(t, 20*time.Second, 50*time.Millisecond, func() error {
			for _, s := range c.servers {
				mset, err := s.GlobalAccount().lookupStream(streamName)
				if err != nil {
					return fmt.Errorf("%s stream: %w", s.Name(), err)
				}
				if state := mset.state(); state.Msgs != 2 || state.LastSeq != 2 {
					return fmt.Errorf("%s stream: %+v", s.Name(), state)
				}
				for i, want := range []string{before, during} {
					msg, err := mset.store.LoadMsg(uint64(i+1), nil)
					if err != nil {
						return fmt.Errorf("%s load message %d: %w", s.Name(), i+1, err)
					}
					if msg.subj != subject || string(msg.msg) != want {
						return fmt.Errorf("%s message %d: got %q %q", s.Name(), i+1, msg.subj, msg.msg)
					}
				}
				o := mset.lookupConsumer(durable)
				if o == nil {
					return fmt.Errorf("%s missing durable %s", s.Name(), durable)
				}
				state, err := o.store.State()
				if err != nil {
					return err
				}
				if state.AckFloor.Stream != 2 || state.AckFloor.Consumer != 2 || len(state.Pending) != 0 {
					return fmt.Errorf("%s consumer: %+v", s.Name(), state)
				}
			}
			return nil
		})
	}
	c.restartAllSamePorts()
	c.checkClusterFormed()
	waitForReplicas()
	c.stopAll()
	c.restartAllSamePorts()
	c.checkClusterFormed()
	waitForReplicas()
	// A warm restart can conceal missing committed state. Replace every
	// broker's local directory, retaining only the external Quasar keyspace.
	c.stopAll()
	for _, opts := range c.opts {
		opts.StoreDir = t.TempDir()
	}
	c.restartAllSamePorts()
	c.checkClusterFormed()
	waitForReplicas()
	c.waitOnStreamLeader(globalAccountName, streamName)
	c.waitOnConsumerLeader(globalAccountName, streamName, durable)
	nc, js = jsClientConnect(t, c.leader())
	defer nc.Close()
	publishAndAck(js, 3, after)
	return []string{before, during, after}
}

// Walk the committed chains after broker shutdown. A substring search alone
// could miss an unencrypted JSON batch, because entry bytes are base64 encoded.
func checkQuasarClusterLogs(t *testing.T, snapshot map[string][]byte, aead cipher.AEAD, payloads []string) {
	t.Helper()
	kv := &quasarClusterKV{data: snapshot}
	logs := make(map[string]bool)
	for k, raw := range snapshot {
		group, _, ok := strings.Cut(k, "/log/")
		if !ok {
			continue
		}
		logs[group] = true
		if aead != nil {
			for _, payload := range payloads {
				if bytes.Contains(raw, []byte(payload)) {
					t.Fatalf("plaintext message in Quasar log %s", k)
				}
			}
		}
	}
	require_Equal(t, len(logs), 3) // metadata, stream, durable
	found := make(map[string]bool)
	for prefix := range logs {
		var head quasarHead
		require_NoError(t, json.Unmarshal(snapshot[prefix+"/head"], &head))
		require_True(t, head.Index > 0)
		log := quasarLog{kv: kv, prefix: prefix, aead: aead}
		id := head.Tip
		for i := head.Index; i > 0; i-- {
			batch, err := log.load(t.Context(), id, i)
			require_NoError(t, err)
			id = batch.Previous
			for _, e := range batch.Entries {
				for _, payload := range payloads {
					if bytes.Contains(e.Data, []byte(payload)) {
						found[payload] = true
					}
				}
			}
		}
	}
	for _, payload := range payloads {
		if !found[payload] {
			t.Fatalf("missing message %q from committed Quasar logs", payload)
		}
	}
}
