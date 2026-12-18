// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package mgmt

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
	"hanzo.ai/pubsub/quasarha"
	"hanzo.ai/pubsub/server"
	"lux.network/zap"
)

func startTestServer(t *testing.T) (*server.Server, *Server) {
	t.Helper()
	return startTestServerWithToken(t, "")
}

func startTestServerWithToken(t *testing.T, token string) (*server.Server, *Server) {
	t.Helper()

	dir := t.TempDir()
	opts := &server.Options{
		Host:      "127.0.0.1",
		Port:      -1, // Random port
		HTTPPort:  -1, // Random port for monitoring
		JetStream: true,
		StoreDir:  filepath.Join(dir, "jetstream"),
		NoLog:     true,
		NoSigs:    true,
	}

	ns, err := server.NewServer(opts)
	if err != nil {
		t.Fatalf("creating nats server: %v", err)
	}
	go ns.Start()
	if !ns.ReadyForConnections(5 * time.Second) {
		t.Fatal("nats server not ready")
	}

	// Use a random port for mgmt HTTP to avoid conflicts and isolate PQ TLS env.
	t.Setenv("HANZO_PQ_TLS_DIR", "")
	os.Setenv("PUBSUB_ZAP_PORT", "0")
	os.Setenv("PUBSUB_HTTP_PORT", "0")
	defer os.Unsetenv("PUBSUB_ZAP_PORT")
	defer os.Unsetenv("PUBSUB_HTTP_PORT")

	mgmt := New(Config{
		NATSServer: ns,
		HTTPToken:  token,
		ZAPPort:    0, // envInt will see "0" env
		HTTPPort:   0, // envInt will see "0" env
	})

	// Override ports to 0 for random assignment
	mgmt.zapPort = 0
	mgmt.httpPort = 0

	if err := mgmt.Start(); err != nil {
		ns.Shutdown()
		t.Fatalf("starting mgmt server: %v", err)
	}

	t.Cleanup(func() {
		mgmt.Stop()
		ns.Shutdown()
	})

	return ns, mgmt
}

func mgmtURL(s *Server, path string) string {
	return "http://" + s.httpLn.Addr().String() + path
}

func TestHealthEndpoint(t *testing.T) {
	_, mgmt := startTestServer(t)

	resp, err := http.Get(mgmtURL(mgmt, "/v1/pubsub/health"))
	if err != nil {
		t.Fatalf("GET /v1/pubsub/health: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}

	if body["status"] != "ok" {
		t.Errorf("expected status ok, got %v", body["status"])
	}
	if body["jetstream"] != true {
		t.Errorf("expected jetstream true, got %v", body["jetstream"])
	}
	if body["server_id"] == nil || body["server_id"] == "" {
		t.Error("expected server_id to be set")
	}
}

func TestVarzEndpoint(t *testing.T) {
	_, mgmt := startTestServer(t)

	resp, err := http.Get(mgmtURL(mgmt, "/v1/pubsub/varz"))
	if err != nil {
		t.Fatalf("GET /v1/pubsub/varz: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}

	if body["server_id"] == nil {
		t.Error("expected server_id in varz")
	}
	if body["version"] == nil {
		t.Error("expected version in varz")
	}
}

func TestConnzEndpoint(t *testing.T) {
	_, mgmt := startTestServer(t)

	resp, err := http.Get(mgmtURL(mgmt, "/v1/pubsub/connz"))
	if err != nil {
		t.Fatalf("GET /v1/pubsub/connz: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}

	if body["server_id"] == nil {
		t.Error("expected server_id in connz")
	}
}

func TestStreamsEndpoint(t *testing.T) {
	_, mgmt := startTestServer(t)

	// Initially no streams
	resp, err := http.Get(mgmtURL(mgmt, "/v1/pubsub/streams"))
	if err != nil {
		t.Fatalf("GET /v1/pubsub/streams: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, body)
	}

	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}

	count, ok := body["count"].(float64)
	if !ok {
		t.Fatalf("expected count to be a number, got %T", body["count"])
	}
	if count != 0 {
		t.Errorf("expected 0 streams, got %v", count)
	}
}

func TestMethodNotAllowed(t *testing.T) {
	_, mgmt := startTestServer(t)

	endpoints := []string{
		"/v1/pubsub/health",
		"/v1/pubsub/varz",
		"/v1/pubsub/connz",
		"/v1/pubsub/streams",
	}

	for _, ep := range endpoints {
		resp, err := http.Post(mgmtURL(mgmt, ep), "application/json", nil)
		if err != nil {
			t.Fatalf("POST %s: %v", ep, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("POST %s: expected 405, got %d", ep, resp.StatusCode)
		}
	}
}

func TestSplitSubjects(t *testing.T) {
	tests := []struct {
		input string
		want  []string
	}{
		{"", nil},
		{"foo", []string{"foo"}},
		{"foo,bar", []string{"foo", "bar"}},
		{"foo, bar, baz", []string{"foo", "bar", "baz"}},
		{" foo , bar ", []string{"foo", "bar"}},
		{",", nil},
		{",,", nil},
	}

	for _, tt := range tests {
		got := splitSubjects(tt.input)
		if len(got) != len(tt.want) {
			t.Errorf("splitSubjects(%q) = %v, want %v", tt.input, got, tt.want)
			continue
		}
		for i := range got {
			if got[i] != tt.want[i] {
				t.Errorf("splitSubjects(%q)[%d] = %q, want %q", tt.input, i, got[i], tt.want[i])
			}
		}
	}
}

func TestQuasarStatusDisabled(t *testing.T) {
	_, mgmt := startTestServer(t)

	resp, err := http.Get(mgmtURL(mgmt, "/v1/pubsub/quasar"))
	if err != nil {
		t.Fatalf("GET /v1/pubsub/quasar: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}

	if body["enabled"] != false {
		t.Errorf("expected quasar disabled, got %v", body["enabled"])
	}
}

func TestQuasarHTTPReadOnly(t *testing.T) {
	const token = "test-control-plane"
	ns, ms := startTestServerWithToken(t, token)
	request := func(method, path string, authorized bool, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "/v1/pubsub/"+path, nil)
		if authorized {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		ms.httpServer.Handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s: got %d, want %d", method, path, w.Code, want)
		}
		return w
	}
	request(http.MethodGet, "quasar", false, http.StatusUnauthorized)
	request(http.MethodPost, "quasar", true, http.StatusMethodNotAllowed)
	w := request(http.MethodGet, "quasar", true, http.StatusOK)
	var got server.QuasarHAStatus
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || got != ns.QuasarHAStatus() {
		t.Fatalf("status mismatch: %s, %v", w.Body, err)
	}
	w = request(http.MethodGet, "health", false, http.StatusOK)
	if strings.Contains(w.Body.String(), "quasar") {
		t.Fatal("unauthenticated health disclosed Quasar status")
	}
	for _, action := range []struct{ method, path string }{
		{http.MethodPost, "quasar/submit"},
		{http.MethodGet, "quasar/verify"},
		{http.MethodPost, "quasar/rotate"},
	} {
		request(action.method, action.path, false, http.StatusUnauthorized)
		w = request(action.method, action.path, true, http.StatusGone)
		if strings.TrimSpace(w.Body.String()) != retiredValidatorOp {
			t.Fatalf("%s: %s", action.path, w.Body)
		}
	}
}

func TestHealthIncludesQuasarField(t *testing.T) {
	_, mgmt := startTestServer(t)

	resp, err := http.Get(mgmtURL(mgmt, "/v1/pubsub/health"))
	if err != nil {
		t.Fatalf("GET /v1/pubsub/health: %v", err)
	}
	defer resp.Body.Close()

	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}

	if _, ok := body["quasar"]; !ok {
		t.Error("expected quasar field in health response")
	}
	if _, ok := body["zapdb"]; !ok {
		t.Error("expected zapdb field in health response")
	}
}

func TestZAPResponseBuilders(t *testing.T) {
	// Test zapOK
	msg, err := zapOK("test message")
	if err != nil {
		t.Fatalf("zapOK: %v", err)
	}
	root := msg.Root()
	if root.Uint8(FieldStatus) != 0 {
		t.Errorf("expected status 0, got %d", root.Uint8(FieldStatus))
	}
	if root.Text(FieldMessage) != "test message" {
		t.Errorf("expected 'test message', got %q", root.Text(FieldMessage))
	}

	// Test zapError
	msg, err = zapError("bad thing")
	if err != nil {
		t.Fatalf("zapError: %v", err)
	}
	root = msg.Root()
	if root.Uint8(FieldStatus) != 1 {
		t.Errorf("expected status 1, got %d", root.Uint8(FieldStatus))
	}
	if root.Text(FieldMessage) != "bad thing" {
		t.Errorf("expected 'bad thing', got %q", root.Text(FieldMessage))
	}

	// Test zapOKWithData
	data := []byte(`{"hello":"world"}`)
	msg, err = zapOKWithData(data)
	if err != nil {
		t.Fatalf("zapOKWithData: %v", err)
	}
	root = msg.Root()
	if root.Uint8(FieldStatus) != 0 {
		t.Errorf("expected status 0, got %d", root.Uint8(FieldStatus))
	}
	gotData := root.Bytes(FieldData)
	if string(gotData) != string(data) {
		t.Errorf("expected %q, got %q", data, gotData)
	}
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

func writeTestMLDSAPKI(t *testing.T, dir string) (*x509.CertPool, tls.Certificate) {
	t.Helper()
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("generate ML-DSA-65 CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Hanzo Test Pure-PQ ML-DSA-65 CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	if err := os.WriteFile(filepath.Join(dir, "ca.crt"), caPEM, 0o644); err != nil {
		t.Fatalf("write ca.crt: %v", err)
	}

	leafKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("generate ML-DSA-65 leaf key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "hanzo-pq-zap.internal"},
		DNSNames:     []string{"localhost", "pubsub", "hanzo-pq-zap.internal"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, leafKey.Public(), caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	leafKeyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatalf("marshal leaf key: %v", err)
	}
	leafKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: leafKeyDER})

	if err := os.WriteFile(filepath.Join(dir, "tls.crt"), leafPEM, 0o644); err != nil {
		t.Fatalf("write tls.crt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tls.key"), leafKeyPEM, 0o600); err != nil {
		t.Fatalf("write tls.key: %v", err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	pair, err := tls.X509KeyPair(leafPEM, leafKeyPEM)
	if err != nil {
		t.Fatalf("load keypair: %v", err)
	}
	return pool, pair
}

func TestMultiAccountPQTLSZAPMgmt(t *testing.T) {
	dir := t.TempDir()
	pkiDir := filepath.Join(dir, "pq-zap-tls")
	if err := os.MkdirAll(pkiDir, 0o700); err != nil {
		t.Fatalf("mkdir pkiDir: %v", err)
	}
	caPool, clientPair := writeTestMLDSAPKI(t, pkiDir)

	// Reproduce production multi-account server.conf listening on 0.0.0.0 with PQ TLS.
	confPath := filepath.Join(dir, "server.conf")
	conf := fmt.Sprintf(`
server_name: test-multi-account
listen: 0.0.0.0:-1
tls {
  cert_file: %q
  key_file: %q
  ca_file: %q
  timeout: 5
  curve_preferences: [
    "MLKEM1024",
    "X25519MLKEM768"
  ]
}
allow_non_tls: true
jetstream {
  store_dir: %q
  max_file_store: 64MB
  max_memory_store: 16MB
}
accounts {
  hanzo {
    users: [{user: cloud, password: "test-cloud-password"}]
    jetstream {
      max_file: 32MB
      max_mem: 8MB
    }
  }
  qual {
    users: [{user: qual, password: "test-qual-password"}]
    jetstream {
      max_file: 16MB
      max_mem: 4MB
    }
  }
}
`, filepath.Join(pkiDir, "tls.crt"), filepath.Join(pkiDir, "tls.key"), filepath.Join(pkiDir, "ca.crt"), filepath.Join(dir, "js"))

	if err := os.WriteFile(confPath, []byte(conf), 0o600); err != nil {
		t.Fatalf("write server.conf: %v", err)
	}

	opts, err := server.ProcessConfigFile(confPath)
	if err != nil {
		t.Fatalf("ProcessConfigFile: %v", err)
	}
	opts.NoLog = true
	opts.NoSigs = true

	ns, err := server.NewServer(opts)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	go ns.Start()
	t.Cleanup(ns.Shutdown)
	if !ns.ReadyForConnections(5 * time.Second) {
		t.Fatal("nats server not ready")
	}

	zapPort := freeTCPPort(t)
	t.Setenv("HANZO_PQ_TLS_DIR", pkiDir)
	t.Setenv("PUBSUB_HTTP_PORT", "0")

	ms := New(Config{
		NATSServer: ns,
		ServerOpts: opts,
		ZAPPort:    zapPort,
		ZAPSecret:  []byte("test-zap-secret"),
		HTTPPort:   0,
	})
	ms.httpPort = 0

	if err := ms.Start(); err != nil {
		t.Fatalf("mgmt Start failed against multi-account PQ-TLS server.conf: %v", err)
	}
	t.Cleanup(ms.Stop)

	if ms.nc == nil || !ms.nc.IsConnected() {
		t.Fatal("expected authenticated in-process NATS connection")
	}
	if ms.js == nil {
		t.Fatal("expected JetStream context on multi-account server")
	}
	if ms.zapTLS == nil {
		t.Fatal("expected ZAP Pure-PQ mTLS to be loaded from HANZO_PQ_TLS_DIR")
	}

	zapAddr := fmt.Sprintf("127.0.0.1:%d", zapPort)

	// 1. Classical P-256 client must be rejected on ZAP :9222.
	p256Conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", zapAddr, &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.CurveP256},
		RootCAs:          caPool,
		Certificates:     []tls.Certificate{clientPair},
		ServerName:       "localhost",
	})
	if err == nil {
		p256Conn.Close()
		t.Fatal("expected CurveP256 handshake to be rejected by Pure-PQ ZAP listener")
	}

	// 2. MLKEM1024 client without client cert must be rejected (mTLS enforced).
	noCertConn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", zapAddr, &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.MLKEM1024},
		RootCAs:          caPool,
		ServerName:       "localhost",
	})
	if err == nil {
		// In TLS 1.3 the server sends certificate_required alert post-handshake; first read must fail.
		_ = noCertConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 1)
		_, readErr := noCertConn.Read(buf)
		noCertConn.Close()
		if readErr == nil {
			t.Fatal("expected client without mTLS cert to be rejected")
		}
	}

	// 3. Pure-PQ mTLS ZAP client connects and invokes OpHealthCheck + OpCreateStream + OpListStreams.
	clientTLS := quasarha.PurePQTLSConfig(&tls.Config{
		RootCAs:      caPool,
		Certificates: []tls.Certificate{clientPair},
		ServerName:   "localhost",
	})
	clientPort := freeTCPPort(t)
	cliNode := zap.NewNode(zap.NodeConfig{
		NodeID:      "test-zap-client",
		ServiceType: "_pubsub._tcp",
		Port:        clientPort,
		NoDiscovery: true,
		TLS:         clientTLS,
	})
	if err := cliNode.Start(); err != nil {
		t.Fatalf("client zap node start: %v", err)
	}
	t.Cleanup(cliNode.Stop)

	peerID, err := cliNode.ConnectDirectID(zapAddr)
	if err != nil {
		t.Fatalf("Pure-PQ mTLS ZAP ConnectDirectID failed: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// OpHealthCheck
	hb := zap.NewBuilder(64)
	hb.StartObject(RequestSize).FinishAsRoot()
	hReq, err := zap.Parse(hb.FinishWithFlags(OpHealthCheck << 8))
	if err != nil {
		t.Fatalf("build health req: %v", err)
	}
	hResp, err := cliNode.Call(ctx, peerID, hReq)
	if err != nil {
		t.Fatalf("ZAP OpHealthCheck call failed: %v", err)
	}
	if hResp.Root().Uint8(FieldStatus) != 0 || hResp.Root().Text(FieldMessage) != "ok" {
		t.Fatalf("unexpected ZAP health response: status=%d msg=%q", hResp.Root().Uint8(FieldStatus), hResp.Root().Text(FieldMessage))
	}

	// Even when a broker has no Quasar group, management authentication
	// must precede both the status lookup and every retired validator opcode.
	for _, op := range []uint16{OpQuasarStatus, OpQuasarSubmit, OpQuasarVerify, OpQuasarRotate} {
		for _, authorized := range []bool{false, true} {
			b := zap.NewBuilder(256)
			obj := b.StartObject(FieldAuthSecret + 8)
			want := "unauthorized"
			if authorized {
				obj.SetBytes(FieldAuthSecret, ms.zapSecret)
				want = retiredValidatorOp
				if op == OpQuasarStatus {
					want = "quasar not enabled"
				}
			}
			obj.FinishAsRoot()
			req, err := zap.Parse(b.FinishWithFlags(op << 8))
			if err != nil {
				t.Fatal(err)
			}
			reply, err := cliNode.Call(ctx, peerID, req)
			if err != nil {
				t.Fatal(err)
			}
			if root := reply.Root(); root.Uint8(FieldStatus) != 1 || root.Text(FieldMessage) != want {
				t.Fatalf("op %#x: got %q, want %q", op, root.Text(FieldMessage), want)
			}
		}
	}

	// OpCreateStream (proves authenticated in-process JetStream client works on multi-account server)
	cb := zap.NewBuilder(256)
	cObj := cb.StartObject(FieldAuthSecret + 8)
	cObj.SetBytes(FieldAuthSecret, ms.zapSecret)
	cObj.SetText(FieldName, "MGMT_TEST")
	cObj.SetText(FieldSubjects, "mgmt.test.>")
	cObj.FinishAsRoot()
	cReq, err := zap.Parse(cb.FinishWithFlags(OpCreateStream << 8))
	if err != nil {
		t.Fatalf("build create stream req: %v", err)
	}
	cResp, err := cliNode.Call(ctx, peerID, cReq)
	if err != nil {
		t.Fatalf("ZAP OpCreateStream call failed: %v", err)
	}
	if cResp.Root().Uint8(FieldStatus) != 0 {
		t.Fatalf("ZAP OpCreateStream failed: %q", cResp.Root().Text(FieldMessage))
	}

	// HTTP /v1/pubsub/health still responds 200 ok
	resp, err := http.Get(mgmtURL(ms, "/v1/pubsub/health"))
	if err != nil {
		t.Fatalf("GET /v1/pubsub/health: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
}

func TestBcryptAuthDegradesGracefullyWithoutBlockingZAP(t *testing.T) {
	t.Setenv("HANZO_PQ_TLS_DIR", "")
	dir := t.TempDir()
	hash, err := bcrypt.GenerateFromPassword([]byte("secret-pass"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt: %v", err)
	}
	opts := &server.Options{
		Host:      "127.0.0.1",
		Port:      -1,
		JetStream: true,
		StoreDir:  filepath.Join(dir, "js"),
		Users: []*server.User{
			{Username: "hashed", Password: string(hash)},
		},
		NoLog:  true,
		NoSigs: true,
	}
	ns, err := server.NewServer(opts)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	go ns.Start()
	t.Cleanup(ns.Shutdown)
	if !ns.ReadyForConnections(5 * time.Second) {
		t.Fatal("nats server not ready")
	}

	zapPort := freeTCPPort(t)
	ms := New(Config{
		NATSServer: ns,
		ServerOpts: opts,
		ZAPPort:    zapPort,
		HTTPPort:   0,
	})
	ms.httpPort = 0

	if err := ms.Start(); err != nil {
		t.Fatalf("mgmt Start should not fail on bcrypt-only server: %v", err)
	}
	t.Cleanup(ms.Stop)

	if ms.nc != nil {
		t.Fatal("expected nil in-process NATS client when only hashed credentials exist")
	}

	resp, err := http.Get(mgmtURL(ms, "/v1/pubsub/health"))
	if err != nil {
		t.Fatalf("GET /v1/pubsub/health: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
}
