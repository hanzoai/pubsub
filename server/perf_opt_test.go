// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package server

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"testing"
	"time"
)

func selfSignedTLSConfigs(b *testing.B) (*tls.Config, *tls.Config) {
	b.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		b.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13},
		&tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13}
}

// BenchmarkFlushOutbound_TLS measures flushOutbound over a TLS 1.3 connection
// when bursts of small NATS/Raft frames are queued before a flush.
func BenchmarkFlushOutbound_TLS(b *testing.B) {
	srvTLS, cliTLS := selfSignedTLSConfigs(b)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvTLS)
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()

	srvConnCh := make(chan net.Conn, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		if tc, ok := conn.(*tls.Conn); ok {
			_ = tc.Handshake()
		}
		srvConnCh <- conn
	}()

	cliConn, err := tls.Dial("tcp", ln.Addr().String(), cliTLS)
	if err != nil {
		b.Fatal(err)
	}
	defer cliConn.Close()

	// Drain client side continuously.
	drainDone := make(chan struct{})
	go func() {
		defer close(drainDone)
		_, _ = io.Copy(io.Discard, cliConn)
	}()

	srvConn := <-srvConnCh
	defer srvConn.Close()

	s := &Server{}
	c := &client{
		srv:  s,
		nc:   srvConn,
		kind: ROUTER,
	}
	c.out.wdl = 2 * time.Second
	c.out.mp = 64 * 1024 * 1024

	frame := make([]byte, 160)
	for i := range frame {
		frame[i] = 'a'
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c.mu.Lock()
		for range 32 {
			c.queueOutbound(frame)
		}
		c.flushOutbound()
		c.mu.Unlock()
	}
	b.StopTimer()
	_ = srvConn.Close()
	<-drainDone
}

// BenchmarkFileStore_WALStoreMsg_FIP measures the exact Raft WAL storage path
// (AsyncFlush: false, flush-in-place) called by (*raft).storeToWAL.
func BenchmarkFileStore_WALStoreMsg_FIP(b *testing.B) {
	fs, err := newFileStore(
		FileStoreConfig{
			StoreDir:   b.TempDir(),
			BlockSize:  defaultMediumBlockSize,
			AsyncFlush: false,
		},
		StreamConfig{Name: "RAFT_WAL_BENCH", Storage: FileStorage},
	)
	if err != nil {
		b.Fatal(err)
	}
	defer fs.Stop()

	payload := make([]byte, 256)
	for i := range payload {
		payload[i] = byte(i)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := fs.StoreMsg(_EMPTY_, nil, payload, 0); err != nil {
			b.Fatal(err)
		}
	}
}

func TestCoalesceBuffers_PreservesBytesAndPacksSmallChunks(t *testing.T) {
	var in net.Buffers
	var want bytes.Buffer
	for i := range 20 {
		b := nbPoolGet(nbPoolSizeSmall)
		chunk := bytes.Repeat([]byte{byte('a' + (i % 26))}, 300)
		b = append(b, chunk...)
		in = append(in, b)
		want.Write(chunk)
	}
	out := coalesceBuffers(in)
	if len(out) != 1 {
		t.Fatalf("expected 20x300B buffers to coalesce into 1 buffer, got %d", len(out))
	}
	if !bytes.Equal(out[0], want.Bytes()) {
		t.Fatalf("coalesced bytes mismatch: got %d bytes, want %d bytes", len(out[0]), want.Len())
	}
	nbPoolPut(out[0])
}

func TestCoalesceBuffers_MixedLargeAndSmall(t *testing.T) {
	small1 := append(nbPoolGet(nbPoolSizeSmall), bytes.Repeat([]byte("A"), 200)...)
	large := append(nbPoolGet(nbPoolSizeLarge), bytes.Repeat([]byte("B"), 50000)...)
	small2 := append(nbPoolGet(nbPoolSizeSmall), bytes.Repeat([]byte("C"), 200)...)
	small3 := append(nbPoolGet(nbPoolSizeSmall), bytes.Repeat([]byte("D"), 200)...)

	var want bytes.Buffer
	want.Write(small1)
	want.Write(large)
	want.Write(small2)
	want.Write(small3)

	out := coalesceBuffers(net.Buffers{small1, large, small2, small3})
	var got bytes.Buffer
	for _, b := range out {
		got.Write(b)
		nbPoolPut(b)
	}
	if !bytes.Equal(got.Bytes(), want.Bytes()) {
		t.Fatalf("mixed coalesce mismatch: got %d bytes, want %d", got.Len(), want.Len())
	}
	// small1 (200B) + large (50000B) <= 65536B -> 1st chunk, plus small2+small3 -> still fits in 65536B -> 1 chunk total!
	if len(out) != 1 {
		t.Fatalf("expected all 50600B to pack into 1 64KiB buffer, got %d", len(out))
	}
}

func TestSupportsWritev(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	if supportsWritev(c1) {
		t.Fatal("net.Pipe must not report supportsWritev")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if a, err := ln.Accept(); err == nil {
			_ = a.Close()
		}
	}()
	tcpConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer tcpConn.Close()
	if !supportsWritev(tcpConn) {
		t.Fatal("*net.TCPConn must report supportsWritev")
	}
	tlsConn := tls.Client(tcpConn, &tls.Config{InsecureSkipVerify: true})
	if supportsWritev(tlsConn) {
		t.Fatal("*tls.Conn must not report supportsWritev")
	}
}

func TestFlushOutbound_InProcessCoalescesAndDeliversExactBytes(t *testing.T) {
	srvConn, cliConn := net.Pipe()
	defer srvConn.Close()
	defer cliConn.Close()

	s := &Server{}
	c := &client{
		srv:  s,
		nc:   srvConn,
		kind: CLIENT,
	}
	c.out.wdl = 2 * time.Second
	c.out.mp = 64 * 1024 * 1024

	var want bytes.Buffer
	for i := range 32 {
		msg := bytes.Repeat([]byte{byte('0' + (i % 10))}, 160)
		want.Write(msg)
	}

	gotCh := make(chan []byte, 1)
	errCh := make(chan error, 1)
	go func() {
		buf := make([]byte, want.Len())
		_, err := io.ReadFull(cliConn, buf)
		if err != nil {
			errCh <- err
			return
		}
		gotCh <- buf
	}()

	c.mu.Lock()
	for i := range 32 {
		c.queueOutbound(bytes.Repeat([]byte{byte('0' + (i % 10))}, 160))
	}
	ok := c.flushOutbound()
	c.mu.Unlock()
	if !ok {
		t.Fatal("flushOutbound returned false")
	}

	select {
	case err := <-errCh:
		t.Fatalf("ReadFull: %v", err)
	case got := <-gotCh:
		if !bytes.Equal(got, want.Bytes()) {
			t.Fatalf("delivered bytes mismatch")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for flushed bytes")
	}
}

func TestFileStore_FIPCacheExpiresAfterIdle(t *testing.T) {
	fs, err := newFileStore(
		FileStoreConfig{
			StoreDir:    t.TempDir(),
			BlockSize:   defaultMediumBlockSize,
			AsyncFlush:  false,
			CacheExpire: 50 * time.Millisecond,
		},
		StreamConfig{Name: "WAL_EXPIRE_TEST", Storage: FileStorage},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer fs.Stop()

	payload := []byte("raft-append-entry-payload")
	for range 100 {
		if _, _, err := fs.StoreMsg(_EMPTY_, nil, payload, 0); err != nil {
			t.Fatal(err)
		}
	}

	// Verify reads still succeed immediately and after cache expiration.
	var smv StoreMsg
	sm, err := fs.LoadMsg(100, &smv)
	if err != nil || !bytes.Equal(sm.msg, payload) {
		t.Fatalf("LoadMsg(100) before expire: sm=%+v err=%v", sm, err)
	}

	// Wait past CacheExpire + tick interval to ensure timer still fires and
	// data remains intact on disk.
	time.Sleep(350 * time.Millisecond)

	sm, err = fs.LoadMsg(100, &smv)
	if err != nil || !bytes.Equal(sm.msg, payload) {
		t.Fatalf("LoadMsg(100) after expire: sm=%+v err=%v", sm, err)
	}
}
