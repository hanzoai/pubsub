// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

// Package quasarha converges Hanzo PubSub onto unified Quasar HA coordination
// (hanzo.ai/ha fenced leader leases, monotonic epochs, fail-closed quorum-loss
// demotion, and HTTP probes) and 100% pure Post-Quantum TLS 1.3
// (ML-KEM-1024 key exchange + FIPS 204 ML-DSA certificates).
package quasarha

import (
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

var (
	// ErrClassicalCryptoRejected is returned when a peer or local certificate
	// uses classical cryptography (RSA, ECDSA/P-256/P-384/P-521, Ed25519) in
	// strict pure-PQ mode.
	ErrClassicalCryptoRejected = errors.New("quasarha: classical cryptography rejected (pure PQ ML-DSA required)")

	// ErrTLSVersionRejected is returned when a connection did not negotiate TLS 1.3.
	ErrTLSVersionRejected = errors.New("quasarha: TLS 1.3 required")

	// ErrPQCurveRejected is returned when a connection did not negotiate an
	// allowed post-quantum key exchange group.
	ErrPQCurveRejected = errors.New("quasarha: post-quantum key exchange required")

	// ErrMissingCertificates is returned when a TLS listener or proxy is
	// constructed without any server certificate or GetCertificate callback.
	ErrMissingCertificates = errors.New("quasarha: TLS certificate or GetCertificate required")
)

// IsAllowedPQCurve reports whether id is an allowed post-quantum TLS 1.3 key
// exchange group. In strict mode only pure ML-KEM-1024 (tls.MLKEM1024) is
// allowed. In non-strict mode tls.X25519MLKEM768 is also allowed as a fallback.
// Classical curves (P-256, P-384, P-521, X25519) are NEVER allowed.
func IsAllowedPQCurve(id tls.CurveID, strict bool) bool {
	if id == tls.MLKEM1024 {
		return true
	}
	return !strict && id == tls.X25519MLKEM768
}

// isMLDSASignatureAlgorithm reports whether alg is a FIPS 204 ML-DSA signature
// algorithm.
func isMLDSASignatureAlgorithm(alg x509.SignatureAlgorithm) bool {
	switch alg {
	case x509.MLDSA44, x509.MLDSA65, x509.MLDSA87:
		return true
	default:
		return false
	}
}

// VerifyPurePQCert verifies that cert uses a FIPS 204 ML-DSA public key and
// ML-DSA signature algorithm, rejecting RSA, ECDSA (P-256/P-384/P-521),
// Ed25519, and all other classical algorithms.
func VerifyPurePQCert(cert *x509.Certificate) error {
	if cert == nil {
		return fmt.Errorf("%w: nil certificate", ErrClassicalCryptoRejected)
	}
	if cert.PublicKeyAlgorithm != x509.MLDSA {
		return fmt.Errorf("%w: certificate %q uses public key algorithm %s",
			ErrClassicalCryptoRejected, cert.Subject.CommonName, cert.PublicKeyAlgorithm)
	}
	if _, ok := cert.PublicKey.(*mldsa.PublicKey); !ok {
		return fmt.Errorf("%w: certificate %q public key type %T is not *mldsa.PublicKey",
			ErrClassicalCryptoRejected, cert.Subject.CommonName, cert.PublicKey)
	}
	if !isMLDSASignatureAlgorithm(cert.SignatureAlgorithm) {
		return fmt.Errorf("%w: certificate %q uses signature algorithm %s",
			ErrClassicalCryptoRejected, cert.Subject.CommonName, cert.SignatureAlgorithm)
	}
	return nil
}

// PurePQTLSConfig returns a cloned *tls.Config enforcing 100% pure
// Post-Quantum TLS 1.3:
//   - TLS 1.3 only (MinVersion = MaxVersion = tls.VersionTLS13)
//   - Pure ML-KEM-1024 key exchange only (CurvePreferences = [tls.MLKEM1024])
//   - Zero classical curves (no P-256, P-384, P-521, X25519, or hybrids)
//   - Peer and local certificates MUST use FIPS 204 ML-DSA (x509.MLDSA)
//   - Session tickets disabled so every connection completes a full PQ handshake
func PurePQTLSConfig(base *tls.Config) *tls.Config {
	return buildPQTLSConfig(base, true)
}

// PQTLSConfig returns a cloned *tls.Config enforcing Post-Quantum TLS 1.3 with
// ML-KEM-1024 preferred and X25519MLKEM768 as the only fallback. Classical
// curves (P-256, P-384, P-521, X25519-only) and TLS < 1.3 are strictly rejected.
func PQTLSConfig(base *tls.Config) *tls.Config {
	return buildPQTLSConfig(base, false)
}

func buildPQTLSConfig(base *tls.Config, strict bool) *tls.Config {
	var cfg *tls.Config
	if base != nil {
		cfg = base.Clone()
	} else {
		cfg = &tls.Config{}
	}
	priorVerify := cfg.VerifyConnection

	cfg.MinVersion = tls.VersionTLS13
	cfg.MaxVersion = tls.VersionTLS13
	cfg.SessionTicketsDisabled = true
	if strict {
		cfg.CurvePreferences = []tls.CurveID{tls.MLKEM1024}
	} else {
		cfg.CurvePreferences = []tls.CurveID{tls.MLKEM1024, tls.X25519MLKEM768}
	}

	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if err := verifyPQConnection(cs, strict); err != nil {
			return err
		}
		if priorVerify != nil {
			return priorVerify(cs)
		}
		return nil
	}
	return cfg
}

func verifyPQConnection(cs tls.ConnectionState, strict bool) error {
	if cs.Version != tls.VersionTLS13 {
		return fmt.Errorf("%w: negotiated %s", ErrTLSVersionRejected, tls.VersionName(cs.Version))
	}
	if !IsAllowedPQCurve(cs.CurveID, strict) {
		return fmt.Errorf("%w: negotiated curve %s (strict=%t)", ErrPQCurveRejected, cs.CurveID, strict)
	}
	if !strict {
		return nil
	}
	// In strict pure-PQ mode every peer certificate and every verified chain
	// certificate (leaf, intermediate, root) must be FIPS 204 ML-DSA.
	for _, cert := range cs.PeerCertificates {
		if err := VerifyPurePQCert(cert); err != nil {
			return err
		}
	}
	for _, chain := range cs.VerifiedChains {
		for _, cert := range chain {
			if err := VerifyPurePQCert(cert); err != nil {
				return err
			}
		}
	}
	// Also fail closed if our own local certificate chain is not ML-DSA.
	for _, raw := range cs.LocalCertificate {
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			return fmt.Errorf("%w: parse local certificate: %v", ErrClassicalCryptoRejected, err)
		}
		if err := VerifyPurePQCert(cert); err != nil {
			return err
		}
	}
	return nil
}

// TLSFiles describes PEM certificate, key, and CA paths used to build a
// post-quantum *tls.Config.
type TLSFiles struct {
	CertFile          string
	KeyFile           string
	CAFile            string
	ServerName        string
	RequireClientCert bool
	// StrictPurePQ enforces pure ML-KEM-1024 + ML-DSA certificates.
	// When false, allows ML-KEM-1024 with X25519MLKEM768 fallback.
	StrictPurePQ bool
}

// LoadPQTLSConfig loads PEM credentials from files and wraps them with
// PurePQTLSConfig (when files.StrictPurePQ) or PQTLSConfig.
func LoadPQTLSConfig(files TLSFiles) (*tls.Config, error) {
	base := &tls.Config{
		ServerName: files.ServerName,
	}
	if files.CertFile != "" || files.KeyFile != "" {
		if files.CertFile == "" || files.KeyFile == "" {
			return nil, fmt.Errorf("%w: both cert_file and key_file must be set", ErrMissingCertificates)
		}
		cert, err := tls.LoadX509KeyPair(files.CertFile, files.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("quasarha: load TLS keypair: %w", err)
		}
		if len(cert.Certificate) == 0 {
			return nil, fmt.Errorf("%w: empty certificate chain", ErrMissingCertificates)
		}
		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return nil, fmt.Errorf("quasarha: parse leaf certificate: %w", err)
		}
		cert.Leaf = leaf
		if files.StrictPurePQ {
			for _, raw := range cert.Certificate {
				parsed, parseErr := x509.ParseCertificate(raw)
				if parseErr != nil {
					return nil, fmt.Errorf("quasarha: parse certificate chain entry: %w", parseErr)
				}
				if err := VerifyPurePQCert(parsed); err != nil {
					return nil, err
				}
			}
		}
		base.Certificates = []tls.Certificate{cert}
	}
	if files.CAFile != "" {
		caPEM, err := os.ReadFile(files.CAFile)
		if err != nil {
			return nil, fmt.Errorf("quasarha: read CA file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("quasarha: failed to parse CA PEM")
		}
		base.RootCAs = pool
		base.ClientCAs = pool
	}
	if files.RequireClientCert {
		base.ClientAuth = tls.RequireAndVerifyClientCert
	}
	if files.StrictPurePQ {
		return PurePQTLSConfig(base), nil
	}
	return PQTLSConfig(base), nil
}

// NewPurePQListener wraps inner with a strict pure-PQ TLS 1.3 listener
// (ML-KEM-1024 + ML-DSA). Fails closed if cfg is nil or lacks certificates.
func NewPurePQListener(inner net.Listener, cfg *tls.Config) (net.Listener, error) {
	if inner == nil {
		return nil, errors.New("quasarha: nil inner listener")
	}
	if cfg == nil || (len(cfg.Certificates) == 0 && cfg.GetCertificate == nil && cfg.GetConfigForClient == nil) {
		return nil, ErrMissingCertificates
	}
	return tls.NewListener(inner, PurePQTLSConfig(cfg)), nil
}

// PQProxyConfig configures a pure-PQ TLS TCP proxy wrapping PubSub client or
// cluster routes.
type PQProxyConfig struct {
	ListenAddr       string
	TargetAddr       string
	ServerTLS        *tls.Config
	UpstreamTLS      *tls.Config
	StrictPurePQ     bool
	HandshakeTimeout time.Duration
	DialTimeout      time.Duration
	// RequirePrimary optionally gates inbound proxied traffic on active fenced
	// leadership; when non-nil and not primary, connections fail closed.
	RequirePrimary *Supervisor
	Logger         *slog.Logger
}

// PQProxy terminates strict Post-Quantum TLS 1.3 connections (ML-KEM-1024 +
// ML-DSA) and forwards verified streams to TargetAddr (over plain loopback or
// Pure-PQ TLS for peer routes).
type PQProxy struct {
	targetAddr       string
	serverTLS        *tls.Config
	upstreamTLS      *tls.Config
	handshakeTimeout time.Duration
	dialTimeout      time.Duration
	requirePrimary   *Supervisor
	logger           *slog.Logger

	mu     sync.Mutex
	ln     net.Listener
	conns  map[net.Conn]struct{}
	closed atomic.Bool
	wg     sync.WaitGroup
}

const (
	defaultHandshakeTimeout = 5 * time.Second
	defaultDialTimeout      = 5 * time.Second
)

// NewPQProxy validates cfg and constructs a PQProxy.
func NewPQProxy(cfg PQProxyConfig) (*PQProxy, error) {
	if cfg.TargetAddr == "" {
		return nil, errors.New("quasarha: proxy target address is required")
	}
	if cfg.ServerTLS == nil || (len(cfg.ServerTLS.Certificates) == 0 && cfg.ServerTLS.GetCertificate == nil) {
		return nil, ErrMissingCertificates
	}
	hsTimeout := cfg.HandshakeTimeout
	if hsTimeout <= 0 {
		hsTimeout = defaultHandshakeTimeout
	}
	dialTimeout := cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = defaultDialTimeout
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	var serverTLS, upstreamTLS *tls.Config
	if cfg.StrictPurePQ {
		serverTLS = PurePQTLSConfig(cfg.ServerTLS)
		if cfg.UpstreamTLS != nil {
			upstreamTLS = PurePQTLSConfig(cfg.UpstreamTLS)
		}
	} else {
		serverTLS = PQTLSConfig(cfg.ServerTLS)
		if cfg.UpstreamTLS != nil {
			upstreamTLS = PQTLSConfig(cfg.UpstreamTLS)
		}
	}

	return &PQProxy{
		targetAddr:       cfg.TargetAddr,
		serverTLS:        serverTLS,
		upstreamTLS:      upstreamTLS,
		handshakeTimeout: hsTimeout,
		dialTimeout:      dialTimeout,
		requirePrimary:   cfg.RequirePrimary,
		logger:           logger,
		conns:            make(map[net.Conn]struct{}),
	}, nil
}

// Start binds listenAddr and begins accepting PQ TLS connections in the
// background. Call Close to stop cleanly.
func (p *PQProxy) Start(listenAddr string) error {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return err
	}
	return p.StartWithListener(ln)
}

// StartWithListener wraps rawLn with the proxy's PQ TLS config and starts the
// accept loop in the background.
func (p *PQProxy) StartWithListener(rawLn net.Listener) error {
	if rawLn == nil {
		return errors.New("quasarha: nil listener")
	}
	tlsLn := tls.NewListener(rawLn, p.serverTLS)
	p.mu.Lock()
	if p.closed.Load() {
		p.mu.Unlock()
		_ = tlsLn.Close()
		return errors.New("quasarha: proxy already closed")
	}
	p.ln = tlsLn
	p.mu.Unlock()

	p.wg.Add(1)
	go p.acceptLoop(tlsLn)
	return nil
}

// Addr returns the listener's bound address, or nil if not started.
func (p *PQProxy) Addr() net.Addr {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ln == nil {
		return nil
	}
	return p.ln.Addr()
}

// Close stops accepting new connections, closes active sessions, and waits for
// all proxy goroutines to exit.
func (p *PQProxy) Close() error {
	p.closed.Store(true)
	p.mu.Lock()
	ln := p.ln
	active := make([]net.Conn, 0, len(p.conns))
	for c := range p.conns {
		active = append(active, c)
	}
	p.mu.Unlock()
	var err error
	if ln != nil {
		err = ln.Close()
	}
	for _, c := range active {
		_ = c.Close()
	}
	p.wg.Wait()
	return err
}

// DrainActiveConns closes all currently active proxied connections without
// closing the listener. Useful as an OnDemote hook so deposed primaries
// immediately sever stale-epoch sessions.
func (p *PQProxy) DrainActiveConns() {
	p.mu.Lock()
	active := make([]net.Conn, 0, len(p.conns))
	for c := range p.conns {
		active = append(active, c)
	}
	p.mu.Unlock()
	for _, c := range active {
		_ = c.Close()
	}
}

func (p *PQProxy) trackConn(c net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed.Load() {
		return false
	}
	p.conns[c] = struct{}{}
	return true
}

func (p *PQProxy) untrackConn(c net.Conn) {
	p.mu.Lock()
	delete(p.conns, c)
	p.mu.Unlock()
}

func (p *PQProxy) acceptLoop(ln net.Listener) {
	defer p.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if p.closed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		p.wg.Add(1)
		go func(c net.Conn) {
			defer p.wg.Done()
			p.handleConn(c)
		}(conn)
	}
}

func (p *PQProxy) handleConn(c net.Conn) {
	if !p.trackConn(c) {
		_ = c.Close()
		return
	}
	defer func() {
		p.untrackConn(c)
		_ = c.Close()
	}()

	tlsConn, ok := c.(*tls.Conn)
	if !ok {
		return
	}
	hsCtx, cancel := context.WithTimeout(context.Background(), p.handshakeTimeout)
	err := tlsConn.HandshakeContext(hsCtx)
	cancel()
	if err != nil {
		p.logger.Debug("pure-PQ TLS handshake rejected", "remote", c.RemoteAddr(), "error", err)
		return
	}

	if p.requirePrimary != nil && !p.requirePrimary.IsPrimary() {
		p.logger.Warn("rejecting connection on non-primary node (fail-closed)", "remote", c.RemoteAddr())
		return
	}

	dialer := &net.Dialer{Timeout: p.dialTimeout}
	var upstream net.Conn
	if p.upstreamTLS != nil {
		upstream, err = tls.DialWithDialer(dialer, "tcp", p.targetAddr, p.upstreamTLS.Clone())
	} else {
		upstream, err = dialer.Dial("tcp", p.targetAddr)
	}
	if err != nil {
		p.logger.Warn("failed to dial proxy target", "target", p.targetAddr, "error", err)
		return
	}
	defer upstream.Close()

	var copyWG sync.WaitGroup
	copyWG.Add(2)
	go func() {
		defer copyWG.Done()
		_, _ = io.Copy(upstream, tlsConn)
		if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	go func() {
		defer copyWG.Done()
		_, _ = io.Copy(tlsConn, upstream)
		_ = tlsConn.CloseWrite()
	}()
	copyWG.Wait()
}
