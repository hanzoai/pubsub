// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package server

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	pb "go.etcd.io/etcd/api/v3/etcdserverpb"
	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	"hanzo.ai/pubsub/internal/quasargateway"
)

// Emulate only the Range and two transaction forms supported by hanzod's
// daemon/src/ha/kine.rs. Any unconditional Put or unsupported shape fails.
type quasarKineFixture struct {
	pb.UnimplementedKVServer
	mu       sync.Mutex
	revision int64
	current  map[string]*mvccpb.KeyValue
}

// Responses can be marshaled after unlocking. Replace records on write and
// keep the per-key mod revision distinct from the store-wide read revision.
func (f *quasarKineFixture) rangeLocked(key []byte) *pb.RangeResponse {
	resp := &pb.RangeResponse{Header: &pb.ResponseHeader{Revision: f.revision}}
	if kv := f.current[string(key)]; kv != nil {
		resp.Kvs = []*mvccpb.KeyValue{kv}
		resp.Count = 1
	}
	return resp
}

func (f *quasarKineFixture) Range(_ context.Context, r *pb.RangeRequest) (*pb.RangeResponse, error) {
	if r.Serializable || r.Revision != 0 || len(r.RangeEnd) != 0 || r.KeysOnly {
		return nil, errors.New("expected current linearizable point read")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.rangeLocked(r.Key), nil
}

func (f *quasarKineFixture) Txn(_ context.Context, r *pb.TxnRequest) (*pb.TxnResponse, error) {
	if len(r.Compare) != 1 || len(r.Success) != 1 {
		return nil, errors.New("expected exactly one comparison and one Put")
	}
	cmp, put := r.Compare[0], r.Success[0].GetRequestPut()
	rev := cmp.GetModRevision()
	if cmp.Target != pb.Compare_MOD || cmp.Result != pb.Compare_EQUAL || put == nil ||
		!bytes.Equal(cmp.Key, put.Key) || put.Lease != 0 || put.PrevKv || put.IgnoreValue || put.IgnoreLease ||
		(rev == 0 && len(r.Failure) != 0) ||
		(rev != 0 && (len(r.Failure) != 1 || !bytes.Equal(r.Failure[0].GetRequestRange().GetKey(), cmp.Key))) {
		return nil, errors.New("invalid Kine transaction")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	key := string(put.Key)
	current := f.current[key]
	if (current == nil && rev != 0) || (current != nil && current.ModRevision != rev) {
		resp := &pb.TxnResponse{Header: &pb.ResponseHeader{Revision: f.revision}}
		if rev != 0 {
			resp.Responses = []*pb.ResponseOp{
				{Response: &pb.ResponseOp_ResponseRange{ResponseRange: f.rangeLocked(cmp.Key)}},
			}
		}
		return resp, nil
	}
	f.revision++
	f.current[key] = &mvccpb.KeyValue{Key: bytes.Clone(put.Key), Value: bytes.Clone(put.Value), ModRevision: f.revision}
	header := &pb.ResponseHeader{Revision: f.revision}
	if string(put.Value) == "malformed-ack" {
		return &pb.TxnResponse{Header: header, Succeeded: true}, nil
	}
	return &pb.TxnResponse{Header: header, Succeeded: true, Responses: []*pb.ResponseOp{
		{Response: &pb.ResponseOp_ResponsePut{ResponsePut: &pb.PutResponse{Header: header}}},
	}}, nil
}

func quasarKineConfig(t *testing.T, requireClient bool) (clientv3.Config, *quasarKineFixture) {
	t.Helper()
	return quasarKineConfigForTest(t, requireClient, false)
}

func quasarScopedKineConfig(t *testing.T, requireClient bool) (clientv3.Config, *quasarKineFixture) {
	t.Helper()
	return quasarKineConfigForTest(t, requireClient, true)
}

// Exercise the production client, resolver, PQ credentials and wire codec
// entirely in memory, using a disposable CA and distinct server/client keys.
func quasarKineConfigForTest(t *testing.T, requireClient, scoped bool) (clientv3.Config, *quasarKineFixture) {
	t.Helper()
	dir := t.TempDir()
	write := func(name, kind string, data []byte) {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data}), 0600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PUBSUB_HA_STORE_TLS_"+name, path)
	}
	key := func() *mldsa.PrivateKey {
		k, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	caKey := key()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	issue := func(tmpl *x509.Certificate, k *mldsa.PrivateKey) []byte {
		tmpl.NotBefore, tmpl.NotAfter = ca.NotBefore, ca.NotAfter
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, k.Public(), caKey)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	write("CA", "CERTIFICATE", issue(ca, caKey))
	clientKey, serverKey := key(), key()
	write("CERT", "CERTIFICATE", issue(&x509.Certificate{SerialNumber: big.NewInt(2),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, clientKey))
	der, err := x509.MarshalPKCS8PrivateKey(clientKey)
	if err != nil {
		t.Fatal(err)
	}
	write("KEY", "PRIVATE KEY", der)
	serverCert := issue(&x509.Certificate{SerialNumber: big.NewInt(3), DNSNames: []string{"quasar.test"},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, serverKey)
	t.Setenv("PUBSUB_HA_ENDPOINTS", "quasar.test:2379")
	t.Setenv("PUBSUB_PQ_TLS_STRICT", "")
	t.Setenv("PUBSUB_HA_STORE_REQUIRE_PQ", "")
	cfg, err := quasarStoreConfig()
	if err != nil {
		t.Fatal(err)
	}
	serverTLS := &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.MLKEM1024},
		Certificates:     []tls.Certificate{{Certificate: [][]byte{serverCert}, PrivateKey: serverKey}},
	}
	if requireClient {
		serverTLS.ClientCAs, serverTLS.ClientAuth = cfg.TLS.RootCAs, tls.RequireAndVerifyClientCert
	}
	listener := bufconn.Listen(1 << 20)
	s := grpc.NewServer(grpc.Creds(credentials.NewTLS(serverTLS)))
	fixture := &quasarKineFixture{current: make(map[string]*mvccpb.KeyValue)}
	var service pb.KVServer = fixture
	if scoped {
		// The second bufconn models the host-local hop to hanzod. Only the
		// scoped gateway is registered on the broker-facing PQ TLS listener.
		local := bufconn.Listen(1 << 20)
		kine := grpc.NewServer()
		pb.RegisterKVServer(kine, fixture)
		go kine.Serve(local)
		t.Cleanup(kine.Stop)
		conn, err := grpc.DialContext(t.Context(), "passthrough:///kine.test",
			grpc.WithTransportCredentials(insecure.NewCredentials()),
			grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
				return local.DialContext(ctx)
			}))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		service = quasargateway.New(pb.NewKVClient(conn))
	}
	pb.RegisterKVServer(s, service)
	go s.Serve(listener)
	t.Cleanup(s.Stop)
	cfg.DialOptions = append(cfg.DialOptions, grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
		return listener.DialContext(ctx)
	}))
	return cfg, fixture
}

func TestQuasarStoreScopedKineWire(t *testing.T) {
	cfg, fixture := quasarScopedKineConfig(t, true)
	cli, err := clientv3.New(cfg)
	require_NoError(t, err)
	store := &quasarStore{client: cli}
	defer store.Close()
	ctx := t.Context()
	const unrelated = "/hanzo/ha/pg/writer"
	if _, err := store.Get(ctx, unrelated); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("unrelated read: %v", err)
	}
	if ok, err := store.CAS(ctx, unrelated, nil, []byte("denied")); ok || status.Code(err) != codes.PermissionDenied {
		t.Fatalf("unrelated create: %t, %v", ok, err)
	}
	key := "/hanzo/data.pubsub/v1/" + quasarDigest([]byte("scoped")) + "/head"
	if value, err := store.Get(ctx, key); err != nil || value != nil {
		t.Fatalf("unexpected initial head: %q, %v", value, err)
	}
	var old []byte
	for _, next := range [][]byte{[]byte("first"), []byte("second")} {
		if ok, err := store.CAS(ctx, key, old, next); !ok || err != nil {
			t.Fatalf("scoped CAS: %t, %v", ok, err)
		}
		if value, err := store.Get(ctx, key); err != nil || !bytes.Equal(value, next) {
			t.Fatalf("unexpected committed head: %q, %v", value, err)
		}
		old = next
	}
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	if fixture.revision != 2 || len(fixture.current) != 1 || fixture.current[key] == nil {
		t.Fatal("unexpected mutation on underlying Kine store")
	}
}

func TestQuasarStoreKineWire(t *testing.T) {
	cfg, _ := quasarKineConfig(t, true)
	cli, err := clientv3.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	store := &quasarStore{client: cli}
	defer store.Close()
	ctx := t.Context()
	const key = "/hanzo/pubsub/fixture/head"
	check := func(old, next []byte, want bool) {
		t.Helper()
		if ok, err := store.CAS(ctx, key, old, next); err != nil || ok != want {
			t.Fatalf("CAS(%q, %q) = %v, %v; want %v", old, next, ok, err, want)
		}
	}
	if p, err := store.Get(ctx, key); err != nil || p != nil {
		t.Fatalf("absent read: %q, %v", p, err)
	}
	check([]byte{}, []byte("must not create"), false)
	check(nil, []byte{}, true)
	if p, err := store.Get(ctx, key); err != nil || p == nil || len(p) != 0 {
		t.Fatalf("stored empty value: %q, %v", p, err)
	}
	check(nil, []byte("must not overwrite"), false)
	data := []byte{0, 0xff, 0x11}
	check([]byte{}, data, true)
	check([]byte{}, []byte("stale"), false)
	// Concurrent writes may both observe the same old value. Only one
	// transaction can advance the corresponding MOD revision.
	results := make(chan bool, 2)
	for _, candidate := range []string{"one", "two"} {
		go func() {
			ok, err := store.CAS(ctx, key, data, []byte(candidate))
			if err != nil {
				t.Error(err)
			}
			results <- ok
		}()
	}
	if <-results == <-results {
		t.Fatal("expected exactly one competing update to commit")
	}
	current, err := store.Get(ctx, key)
	if err != nil || (string(current) != "one" && string(current) != "two") {
		t.Fatalf("winning update: %q, %v", current, err)
	}
	if ok, err := store.CAS(ctx, key, current, []byte("malformed-ack")); err == nil || ok {
		t.Fatal("accepted incomplete transaction acknowledgement")
	}
}

func TestQuasarStoreRefusesOneWayTLS(t *testing.T) {
	cfg, _ := quasarKineConfig(t, false)
	cfg.DialTimeout = time.Second
	cli, err := clientv3.New(cfg)
	if err == nil {
		cli.Close()
		t.Fatal("connected to a server that never requested a client certificate")
	}
	if !strings.Contains(err.Error(), "expected verified mutual TLS") {
		t.Fatalf("unexpected handshake failure: %v", err)
	}
}

func TestQuasarStoreRejectsUnsafeConfig(t *testing.T) {
	t.Setenv("PUBSUB_HA_STORE_TLS_CERT", "")
	t.Setenv("PUBSUB_HA_STORE_TLS_KEY", "")
	t.Setenv("PUBSUB_HA_STORE_TLS_CA", "")
	t.Setenv("PUBSUB_PQ_TLS_STRICT", "")
	t.Setenv("PUBSUB_HA_STORE_REQUIRE_PQ", "")
	for _, ep := range []string{"", "http://a:2379", "a:2379,http://b:2379", "unix:///tmp/store", "a:0", "a:abc", "user@a:2379", ":2379"} {
		t.Setenv("PUBSUB_HA_ENDPOINTS", ep)
		if _, err := newQuasarStore(); err == nil || !strings.Contains(err.Error(), "PUBSUB_HA_ENDPOINTS") {
			t.Fatalf("unsafe endpoint %q: %v", ep, err)
		}
	}
	t.Setenv("PUBSUB_HA_ENDPOINTS", "https://a:2379, [::1]:2379")
	if _, err := newQuasarStore(); err == nil || !strings.Contains(err.Error(), "PUBSUB_HA_STORE_TLS_CERT") {
		t.Fatalf("missing credentials: %v", err)
	}
	t.Setenv("PUBSUB_PQ_TLS_STRICT", "false")
	if _, err := newQuasarStore(); err == nil || !strings.Contains(err.Error(), "PUBSUB_PQ_TLS_STRICT") {
		t.Fatalf("TLS downgrade: %v", err)
	}
}

func TestQuasarLocalConfig(t *testing.T) {
	t.Setenv("PUBSUB_QUASAR_MEMBERS", "")
	o := Options{}
	require_NoError(t, o.ValidateQuasarConfig(false))
	if o.ValidateQuasarConfig(true) == nil {
		t.Fatal("fleet silently accepted standalone configuration")
	}
	o.Cluster.Port, o.Cluster.Name, o.ServerName = 6222, "Q", "a"
	quasarKineConfig(t, true)
	path := filepath.Join(t.TempDir(), "key")
	require_NoError(t, os.WriteFile(path, make([]byte, 32), 0600))
	t.Setenv("PUBSUB_QUASAR_KEY_FILE", path)
	for _, bad := range []string{"", "a,a,b", "b,c,d", "a,b", "a,b,c,"} {
		t.Setenv("PUBSUB_QUASAR_MEMBERS", bad)
		if o.ValidateQuasarConfig(true) == nil {
			t.Fatalf("accepted invalid members %q", bad)
		}
	}
	t.Setenv("PUBSUB_QUASAR_MEMBERS", "a,b,c")
	require_NoError(t, o.ValidateQuasarConfig(true))
	require_NoError(t, os.WriteFile(path, []byte("short"), 0600))
	if o.ValidateQuasarConfig(true) == nil {
		t.Fatal("ignored missing key material")
	}
}
