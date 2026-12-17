// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package quasarha

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"hanzo.ai/ha"
	"hanzo.ai/ha/lease"
)

type testPKI struct {
	caCert     *x509.Certificate
	caCertPEM  []byte
	caKey      crypto.Signer
	caPool     *x509.CertPool
	serverCert tls.Certificate
	serverPEM  []byte
	serverKey  []byte
	clientCert tls.Certificate
	clientPEM  []byte
	clientKey  []byte
}

func newMLDSA65PKI(t *testing.T) *testPKI {
	t.Helper()

	return newMLDSAPKIWithIssuer(t, mldsa.MLDSA65())
}

func newMLDSAPKIWithIssuer(t *testing.T, issuer mldsa.Parameters) *testPKI {
	t.Helper()
	caKey, err := mldsa.GenerateKey(issuer)
	if err != nil {
		t.Fatalf("generate ML-DSA CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "hanzo-pubsub-pq-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatalf("create ML-DSA CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse ML-DSA CA cert: %v", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	srvCert, srvPEM, srvKeyPEM := issueLeafCert(t, caCert, caKey, "localhost", func() (crypto.Signer, error) {
		return mldsa.GenerateKey(mldsa.MLDSA65())
	}, 2, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	cliCert, cliPEM, cliKeyPEM := issueLeafCert(t, caCert, caKey, "pubsub-client", func() (crypto.Signer, error) {
		return mldsa.GenerateKey(mldsa.MLDSA65())
	}, 3, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})

	return &testPKI{
		caCert:     caCert,
		caCertPEM:  caPEM,
		caKey:      caKey,
		caPool:     pool,
		serverCert: srvCert,
		serverPEM:  srvPEM,
		serverKey:  srvKeyPEM,
		clientCert: cliCert,
		clientPEM:  cliPEM,
		clientKey:  cliKeyPEM,
	}
}

func issueLeafCert(
	t *testing.T,
	caCert *x509.Certificate,
	caKey crypto.Signer,
	cn string,
	genKey func() (crypto.Signer, error),
	serial int64,
	eku []x509.ExtKeyUsage,
) (tls.Certificate, []byte, []byte) {
	t.Helper()
	key, err := genKey()
	if err != nil {
		t.Fatalf("generate leaf key (%s): %v", cn, err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  eku,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, key.Public(), caKey)
	if err != nil {
		t.Fatalf("create leaf cert (%s): %v", cn, err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse leaf cert (%s): %v", cn, err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal pkcs8 key (%s): %v", cn, err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
		Leaf:        leaf,
	}, certPEM, keyPEM
}

func runTLSHandshake(t *testing.T, serverCfg, clientCfg *tls.Config) (srvState, cliState tls.ConnectionState, srvErr, cliErr error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		raw, accErr := ln.Accept()
		if accErr != nil {
			srvErr = accErr
			return
		}
		defer raw.Close()
		tc := tls.Server(raw, serverCfg)
		_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
		srvErr = tc.Handshake()
		if srvErr == nil {
			srvState = tc.ConnectionState()
			buf := make([]byte, 4)
			if _, rerr := io.ReadFull(tc, buf); rerr == nil {
				_, _ = tc.Write(buf)
			}
		}
	}()

	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", ln.Addr().String(), clientCfg)
	if err != nil {
		cliErr = err
		wg.Wait()
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	cliState = conn.ConnectionState()
	if _, err := conn.Write([]byte("ping")); err != nil {
		cliErr = err
		wg.Wait()
		return
	}
	reply := make([]byte, 4)
	if _, err := io.ReadFull(conn, reply); err != nil {
		cliErr = err
	} else if string(reply) != "ping" {
		cliErr = errors.New("unexpected echo payload")
	}
	_ = conn.Close()
	wg.Wait()
	return
}

func TestPurePQmTLSEndToEnd(t *testing.T) {
	pki := newMLDSA65PKI(t)

	srvCfg := PurePQTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		ClientCAs:    pki.caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	})
	cliCfg := PurePQTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{pki.clientCert},
		RootCAs:      pki.caPool,
		ServerName:   "localhost",
	})

	srvState, cliState, srvErr, cliErr := runTLSHandshake(t, srvCfg, cliCfg)
	if srvErr != nil || cliErr != nil {
		t.Fatalf("pure PQ mTLS handshake failed: srvErr=%v cliErr=%v", srvErr, cliErr)
	}

	for side, st := range map[string]tls.ConnectionState{"server": srvState, "client": cliState} {
		if st.Version != tls.VersionTLS13 {
			t.Fatalf("%s negotiated version %s, want TLS 1.3", side, tls.VersionName(st.Version))
		}
		if st.CurveID != tls.MLKEM1024 {
			t.Fatalf("%s negotiated curve %s, want MLKEM1024", side, st.CurveID)
		}
		if len(st.PeerCertificates) == 0 {
			t.Fatalf("%s missing peer certificate", side)
		}
		if st.PeerCertificates[0].PublicKeyAlgorithm != x509.MLDSA {
			t.Fatalf("%s peer pubkey alg = %s, want MLDSA", side, st.PeerCertificates[0].PublicKeyAlgorithm)
		}
		if st.PeerCertificates[0].SignatureAlgorithm != x509.MLDSA65 {
			t.Fatalf("%s peer sig alg = %s, want MLDSA65", side, st.PeerCertificates[0].SignatureAlgorithm)
		}
	}
}

func TestPurePQRejectsClassicalP256Cert(t *testing.T) {
	pki := newMLDSA65PKI(t)

	p256Client, _, _ := issueLeafCert(t, pki.caCert, pki.caKey, "classical-p256-client", func() (crypto.Signer, error) {
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}, 10, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})

	p256Server, _, _ := issueLeafCert(t, pki.caCert, pki.caKey, "localhost", func() (crypto.Signer, error) {
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}, 11, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})

	t.Run("client_p256_cert_rejected_by_pure_pq_server", func(t *testing.T) {
		srvCfg := PurePQTLSConfig(&tls.Config{
			Certificates: []tls.Certificate{pki.serverCert},
			ClientCAs:    pki.caPool,
			ClientAuth:   tls.RequireAndVerifyClientCert,
		})
		// Client uses MLKEM1024 KEM, so the ONLY classical piece is its P-256 cert.
		cliCfg := &tls.Config{
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.MLKEM1024},
			Certificates:     []tls.Certificate{p256Client},
			RootCAs:          pki.caPool,
			ServerName:       "localhost",
		}
		_, _, srvErr, cliErr := runTLSHandshake(t, srvCfg, cliCfg)
		if srvErr == nil && cliErr == nil {
			t.Fatalf("expected P-256 client cert to be rejected, but handshake succeeded")
		}
		if !errors.Is(srvErr, ErrClassicalCryptoRejected) {
			t.Fatalf("expected server error wrapping ErrClassicalCryptoRejected, got srvErr=%v cliErr=%v", srvErr, cliErr)
		}
	})

	t.Run("server_p256_cert_rejected_by_pure_pq_client", func(t *testing.T) {
		srvCfg := &tls.Config{
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.MLKEM1024},
			Certificates:     []tls.Certificate{p256Server},
		}
		cliCfg := PurePQTLSConfig(&tls.Config{
			RootCAs:    pki.caPool,
			ServerName: "localhost",
		})
		_, _, srvErr, cliErr := runTLSHandshake(t, srvCfg, cliCfg)
		if cliErr == nil {
			t.Fatalf("expected P-256 server cert to be rejected by Pure-PQ client, got srvErr=%v cliErr=%v", srvErr, cliErr)
		}
		if !errors.Is(cliErr, ErrClassicalCryptoRejected) {
			t.Fatalf("expected client error wrapping ErrClassicalCryptoRejected, got %v", cliErr)
		}
	})

	t.Run("pure_pq_server_with_p256_local_cert_fails_closed", func(t *testing.T) {
		srvCfg := PurePQTLSConfig(&tls.Config{
			Certificates: []tls.Certificate{p256Server},
			ClientCAs:    pki.caPool,
		})
		cliCfg := &tls.Config{
			Certificates:     []tls.Certificate{pki.clientCert},
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.MLKEM1024},
			RootCAs:          pki.caPool,
			ServerName:       "localhost",
		}
		_, _, srvErr, cliErr := runTLSHandshake(t, srvCfg, cliCfg)
		if srvErr == nil && cliErr == nil {
			t.Fatalf("expected Pure-PQ server holding a P-256 local cert to fail closed")
		}
		if !errors.Is(srvErr, ErrClassicalCryptoRejected) {
			t.Fatalf("expected server ErrClassicalCryptoRejected, got srvErr=%v cliErr=%v", srvErr, cliErr)
		}
	})
}

func TestPurePQRejectsClassicalRSACert(t *testing.T) {
	pki := newMLDSA65PKI(t)

	rsaClient, _, _ := issueLeafCert(t, pki.caCert, pki.caKey, "classical-rsa-client", func() (crypto.Signer, error) {
		return rsa.GenerateKey(rand.Reader, 2048)
	}, 20, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})

	rsaServer, _, _ := issueLeafCert(t, pki.caCert, pki.caKey, "localhost", func() (crypto.Signer, error) {
		return rsa.GenerateKey(rand.Reader, 2048)
	}, 21, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})

	t.Run("client_rsa_cert_rejected_by_pure_pq_server", func(t *testing.T) {
		srvCfg := PurePQTLSConfig(&tls.Config{
			Certificates: []tls.Certificate{pki.serverCert},
			ClientCAs:    pki.caPool,
			ClientAuth:   tls.RequireAndVerifyClientCert,
		})
		cliCfg := &tls.Config{
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.MLKEM1024},
			Certificates:     []tls.Certificate{rsaClient},
			RootCAs:          pki.caPool,
			ServerName:       "localhost",
		}
		_, _, srvErr, cliErr := runTLSHandshake(t, srvCfg, cliCfg)
		if srvErr == nil && cliErr == nil {
			t.Fatalf("expected RSA client cert to be rejected, but handshake succeeded")
		}
		if !errors.Is(srvErr, ErrClassicalCryptoRejected) {
			t.Fatalf("expected server error wrapping ErrClassicalCryptoRejected, got srvErr=%v cliErr=%v", srvErr, cliErr)
		}
	})

	t.Run("server_rsa_cert_rejected_by_pure_pq_client", func(t *testing.T) {
		srvCfg := &tls.Config{
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.MLKEM1024},
			Certificates:     []tls.Certificate{rsaServer},
		}
		cliCfg := PurePQTLSConfig(&tls.Config{
			RootCAs:    pki.caPool,
			ServerName: "localhost",
		})
		_, _, srvErr, cliErr := runTLSHandshake(t, srvCfg, cliCfg)
		if cliErr == nil {
			t.Fatalf("expected RSA server cert to be rejected by Pure-PQ client, got srvErr=%v cliErr=%v", srvErr, cliErr)
		}
		if !errors.Is(cliErr, ErrClassicalCryptoRejected) {
			t.Fatalf("expected client error wrapping ErrClassicalCryptoRejected, got %v", cliErr)
		}
	})
}

func TestPurePQRejectsClassicalKEMsAndTLS12(t *testing.T) {
	pki := newMLDSA65PKI(t)

	srvCfg := PurePQTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		ClientCAs:    pki.caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	})

	cases := []struct {
		name       string
		curves     []tls.CurveID
		maxVersion uint16
	}{
		{name: "p256_kem", curves: []tls.CurveID{tls.CurveP256}, maxVersion: tls.VersionTLS13},
		{name: "p384_kem", curves: []tls.CurveID{tls.CurveP384}, maxVersion: tls.VersionTLS13},
		{name: "p521_kem", curves: []tls.CurveID{tls.CurveP521}, maxVersion: tls.VersionTLS13},
		{name: "x25519_kem", curves: []tls.CurveID{tls.X25519}, maxVersion: tls.VersionTLS13},
		{name: "hybrid_x25519mlkem768_rejected_in_strict", curves: []tls.CurveID{tls.X25519MLKEM768}, maxVersion: tls.VersionTLS13},
		{name: "tls12_rejected", curves: []tls.CurveID{tls.CurveP256}, maxVersion: tls.VersionTLS12},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cliCfg := &tls.Config{
				MinVersion:       tls.VersionTLS12,
				MaxVersion:       tc.maxVersion,
				CurvePreferences: tc.curves,
				Certificates:     []tls.Certificate{pki.clientCert},
				RootCAs:          pki.caPool,
				ServerName:       "localhost",
			}
			_, _, srvErr, cliErr := runTLSHandshake(t, srvCfg, cliCfg)
			if srvErr == nil && cliErr == nil {
				t.Fatalf("expected %s handshake to be rejected, but it succeeded", tc.name)
			}
		})
	}
}

func TestPQTLSConfigFallbackStillRejectsClassicalKEMs(t *testing.T) {
	pki := newMLDSA65PKI(t)

	srvCfg := PQTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		ClientCAs:    pki.caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	})

	// Non-strict PQTLSConfig accepts X25519MLKEM768 fallback...
	hybridCli := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		Certificates:     []tls.Certificate{pki.clientCert},
		RootCAs:          pki.caPool,
		ServerName:       "localhost",
	}
	srvState, cliState, srvErr, cliErr := runTLSHandshake(t, srvCfg, hybridCli)
	if srvErr != nil || cliErr != nil {
		t.Fatalf("expected non-strict PQTLSConfig to accept X25519MLKEM768 fallback: srvErr=%v cliErr=%v", srvErr, cliErr)
	}
	if srvState.CurveID != tls.X25519MLKEM768 || cliState.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("unexpected curve: srv=%s cli=%s", srvState.CurveID, cliState.CurveID)
	}

	// ...and STILL rejects classical P-256 and X25519!
	for _, curve := range []tls.CurveID{tls.CurveP256, tls.CurveP384, tls.X25519} {
		classicalCli := &tls.Config{
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{curve},
			Certificates:     []tls.Certificate{pki.clientCert},
			RootCAs:          pki.caPool,
			ServerName:       "localhost",
		}
		_, _, sErr, cErr := runTLSHandshake(t, srvCfg, classicalCli)
		if sErr == nil && cErr == nil {
			t.Fatalf("expected non-strict PQTLSConfig to reject classical curve %s", curve)
		}
	}
}

func TestPurePQRejectsMixedClassicalCAChain(t *testing.T) {
	// Create a classical P-256 CA that signs an ML-DSA-65 leaf cert.
	classicalCAKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-256 CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "classical-p256-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, classicalCAKey.Public(), classicalCAKey)
	if err != nil {
		t.Fatalf("create P-256 CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse P-256 CA cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	mixedServerCert, _, _ := issueLeafCert(t, caCert, classicalCAKey, "localhost", func() (crypto.Signer, error) {
		return mldsa.GenerateKey(mldsa.MLDSA65())
	}, 101, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})

	srvCfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.MLKEM1024},
		Certificates:     []tls.Certificate{mixedServerCert},
	}
	cliCfg := PurePQTLSConfig(&tls.Config{
		RootCAs:    pool,
		ServerName: "localhost",
	})
	_, _, _, cliErr := runTLSHandshake(t, srvCfg, cliCfg)
	if !errors.Is(cliErr, ErrClassicalCryptoRejected) {
		t.Fatalf("expected ML-DSA leaf signed by classical P-256 CA to be rejected with ErrClassicalCryptoRejected, got %v", cliErr)
	}
}

func TestLoadPQTLSConfigPEMFiles(t *testing.T) {
	pki := newMLDSA65PKI(t)
	dir := t.TempDir()

	caPath := filepath.Join(dir, "ca.pem")
	certPath := filepath.Join(dir, "server.pem")
	keyPath := filepath.Join(dir, "server.key")
	if err := os.WriteFile(caPath, pki.caCertPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, pki.serverPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pki.serverKey, 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadPQTLSConfig(TLSFiles{
		CertFile:          certPath,
		KeyFile:           keyPath,
		CAFile:            caPath,
		RequireClientCert: true,
		StrictPurePQ:      true,
	})
	if err != nil {
		t.Fatalf("LoadPQTLSConfig(ML-DSA-65): %v", err)
	}
	if cfg.MinVersion != tls.VersionTLS13 || len(cfg.CurvePreferences) != 1 || cfg.CurvePreferences[0] != tls.MLKEM1024 {
		t.Fatalf("unexpected pure PQ config: min=%x curves=%v", cfg.MinVersion, cfg.CurvePreferences)
	}

	// Now verify loading a classical P-256 cert fails fast in StrictPurePQ mode.
	_, p256PEM, p256Key := issueLeafCert(t, pki.caCert, pki.caKey, "localhost", func() (crypto.Signer, error) {
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}, 55, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	p256CertPath := filepath.Join(dir, "p256.pem")
	p256KeyPath := filepath.Join(dir, "p256.key")
	if err := os.WriteFile(p256CertPath, p256PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p256KeyPath, p256Key, 0o600); err != nil {
		t.Fatal(err)
	}

	_, err = LoadPQTLSConfig(TLSFiles{
		CertFile:     p256CertPath,
		KeyFile:      p256KeyPath,
		CAFile:       caPath,
		StrictPurePQ: true,
	})
	if !errors.Is(err, ErrClassicalCryptoRejected) {
		t.Fatalf("expected ErrClassicalCryptoRejected for P-256 PEM in StrictPurePQ mode, got %v", err)
	}
}

func TestPQProxyEndToEndAndFailClosed(t *testing.T) {
	pki := newMLDSA65PKI(t)

	// Start a local echo backend simulating PubSub TCP listener.
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen backend: %v", err)
	}
	defer backendLn.Close()
	go func() {
		for {
			c, err := backendLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	mem := lease.NewMemoryStore("mem-1")
	sup, err := NewSupervisor(SupervisorConfig{
		Store: mem,
		Self:  ha.Member{ID: "pubsub-1", Addr: "127.0.0.1:4222"},
	})
	if err != nil {
		t.Fatalf("NewSupervisor: %v", err)
	}
	defer sup.Close()
	if _, err := sup.Step(context.Background()); err != nil {
		t.Fatalf("initial Step: %v", err)
	}
	if !sup.IsPrimary() {
		t.Fatalf("expected supervisor to be primary")
	}

	proxy, err := NewPQProxy(PQProxyConfig{
		TargetAddr: backendLn.Addr().String(),
		ServerTLS: &tls.Config{
			Certificates: []tls.Certificate{pki.serverCert},
			ClientCAs:    pki.caPool,
			ClientAuth:   tls.RequireAndVerifyClientCert,
		},
		StrictPurePQ:   true,
		RequirePrimary: sup,
	})
	if err != nil {
		t.Fatalf("NewPQProxy: %v", err)
	}
	if err := proxy.Start("127.0.0.1:0"); err != nil {
		t.Fatalf("proxy.Start: %v", err)
	}
	defer proxy.Close()

	// 1. Pure-PQ mTLS client succeeds through proxy.
	cliCfg := PurePQTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{pki.clientCert},
		RootCAs:      pki.caPool,
		ServerName:   "localhost",
	})
	conn, err := tls.Dial("tcp", proxy.Addr().String(), cliCfg)
	if err != nil {
		t.Fatalf("pure PQ proxy dial failed: %v", err)
	}
	if st := conn.ConnectionState(); st.CurveID != tls.MLKEM1024 || st.Version != tls.VersionTLS13 {
		t.Fatalf("unexpected proxy connection state: version=%s curve=%s", tls.VersionName(st.Version), st.CurveID)
	}
	msg := []byte("hello-pure-pq-pubsub")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("echo mismatch: got %q want %q", got, msg)
	}
	_ = conn.Close()

	// 2. Classical X25519 KEM client is rejected at handshake.
	x25519Cli := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
		Certificates:     []tls.Certificate{pki.clientCert},
		RootCAs:          pki.caPool,
		ServerName:       "localhost",
	}
	if c, derr := tls.Dial("tcp", proxy.Addr().String(), x25519Cli); derr == nil {
		_ = c.Close()
		t.Fatalf("expected X25519 client to be rejected by Pure-PQ proxy")
	}

	// 3. When supervisor demotes (quorum loss), proxy fails closed on new connections.
	sup.Demote("quorum lost")
	proxy.DrainActiveConns()
	c2, err := tls.Dial("tcp", proxy.Addr().String(), cliCfg)
	if err == nil {
		_ = c2.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = c2.Write([]byte("should-fail"))
		buf := make([]byte, 16)
		n, rerr := c2.Read(buf)
		_ = c2.Close()
		if rerr == nil && n > 0 {
			t.Fatalf("expected demoted proxy to close connection fail-closed, but got %d bytes", n)
		}
	}
}

func TestStrictMLDSA65AndClientAuth(t *testing.T) {
	pki := newMLDSA65PKI(t)
	srv := PurePQTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		ClientCAs:    pki.caPool,
	})
	if srv.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatal("strict listener must verify client certificates")
	}
	client := &tls.Config{RootCAs: pki.caPool, ServerName: "localhost", CurvePreferences: []tls.CurveID{tls.MLKEM1024}}
	if _, _, sErr, _ := runTLSHandshake(t, srv, client); sErr == nil {
		t.Fatal("accepted anonymous client")
	}
	for _, param := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA87()} {
		bad, _, _ := issueLeafCert(t, pki.caCert, pki.caKey, "wrong-parameter", func() (crypto.Signer, error) {
			return mldsa.GenerateKey(param)
		}, 33, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
		if bad.Leaf.SignatureAlgorithm != x509.MLDSA65 || !errors.Is(VerifyPurePQCert(bad.Leaf), ErrClassicalCryptoRejected) {
			t.Fatal("wrong key parameter accepted under ML-DSA-65 issuer")
		}
		client.Certificates = []tls.Certificate{bad}
		if _, _, sErr, _ := runTLSHandshake(t, srv, client); sErr == nil {
			t.Fatal("accepted authenticated client with wrong key parameter")
		}
	}
	mismatch := *pki.clientCert.Leaf
	mismatch.SignatureAlgorithm = x509.MLDSA44
	if !errors.Is(VerifyPurePQCert(&mismatch), ErrClassicalCryptoRejected) {
		t.Fatal("accepted wrong issuer signature")
	}
	state := tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.MLKEM1024, PeerCertificates: []*x509.Certificate{pki.clientCert.Leaf}}
	if err := srv.VerifyConnection(state); err == nil {
		t.Fatal("accepted missing verified chain")
	}
	cfg := PurePQTLSConfig(&tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { return &tls.Config{}, nil }})
	if _, err := cfg.GetConfigForClient(nil); err == nil {
		t.Fatal("dynamic TLS policy override accepted")
	}
}

func TestNoStrictRemoteCleartextBackend(t *testing.T) {
	pki := newMLDSA65PKI(t)
	cfg := &tls.Config{Certificates: []tls.Certificate{pki.serverCert}, ClientCAs: pki.caPool}
	for _, target := range []string{"192.0.2.1:4222", "server.internal:4222", "[::]:4222", "localhost:4222"} {
		if _, err := NewPQProxy(PQProxyConfig{ServerTLS: cfg, TargetAddr: target, StrictPurePQ: true}); err == nil {
			t.Errorf("accepted unprotected backend %q", target)
		}
	}
}

func TestStrictIssuerRotation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		params  mldsa.Parameters
		allowed bool
	}{
		{"MLDSA65", mldsa.MLDSA65(), true},
		{"MLDSA87", mldsa.MLDSA87(), true},
		{"MLDSA44", mldsa.MLDSA44(), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pki := newMLDSAPKIWithIssuer(t, tc.params)
			if err := VerifyPurePQChainEntry(pki.caCert, 0); err == nil {
				t.Fatal("accepted CA as an endpoint identity")
			}
			if err := VerifyPurePQChainEntry(pki.caCert, 1); (err == nil) != tc.allowed {
				t.Fatalf("wrong CA acceptance: %v", err)
			}
			srv := PurePQTLSConfig(&tls.Config{
				Certificates: []tls.Certificate{pki.serverCert},
				ClientCAs:    pki.caPool,
			})
			cli := PurePQTLSConfig(&tls.Config{
				Certificates: []tls.Certificate{pki.clientCert},
				RootCAs:      pki.caPool, ServerName: "localhost",
			})
			_, _, se, ce := runTLSHandshake(t, srv, cli)
			if (se == nil && ce == nil) != tc.allowed {
				t.Fatalf("server=%v client=%v", se, ce)
			}
		})
	}
}
