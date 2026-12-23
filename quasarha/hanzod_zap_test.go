// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package quasarha

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"hanzo.ai/ha/kine"
	"hanzo.ai/ha/lease"
)

func encodeTestZAPLeaseResp(ok, exists bool, errCode uint8, modRev int64, val []byte, errMsg string) []byte {
	out := make([]byte, 1+1+1+8+4+len(val)+2+len(errMsg))
	if ok {
		out[0] = 1
	}
	if exists {
		out[1] = 1
	}
	out[2] = errCode
	binary.LittleEndian.PutUint64(out[3:11], uint64(modRev))
	binary.LittleEndian.PutUint32(out[11:15], uint32(len(val)))
	pos := 15
	copy(out[pos:pos+len(val)], val)
	pos += len(val)
	binary.LittleEndian.PutUint16(out[pos:pos+2], uint16(len(errMsg)))
	pos += 2
	copy(out[pos:], errMsg)
	return out
}

func startFakePurePQZAPLeaseServer(t *testing.T, srvTLS *tls.Config) (string, *atomic.Int32, func(), func()) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvTLS)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	var accepts atomic.Int32
	var mu sync.Mutex
	var activeConns []net.Conn
	type rec struct {
		rev int64
		val []byte
	}
	store := map[string]rec{}
	var rev int64

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepts.Add(1)
			mu.Lock()
			activeConns = append(activeConns, c)
			mu.Unlock()
			go func(conn net.Conn) {
				defer conn.Close()
				hs, err := zapReadLEFrame(conn)
				if err != nil {
					return
				}
				if _, ok := zapDecodeNodeIDHandshake(hs); !ok {
					return
				}
				if err := zapWriteLEFrame(conn, zapEncodeNodeIDHandshake("fake-hanzod")); err != nil {
					return
				}
				for {
					frame, err := zapReadLEFrame(conn)
					if err != nil {
						return
					}
					corrID, flag, inner, ok := zapUnwrapCorrelated(frame)
					if !ok || flag != zapReqFlagReq {
						return
					}
					op, pay, ok := zapDecodeRaw(inner)
					if !ok {
						return
					}
					var respOp uint16
					var respPay []byte
					mu.Lock()
					switch op {
					case zapOpLeaseGet:
						respOp = zapOpLeaseGetResp
						klen := int(binary.LittleEndian.Uint16(pay[0:2]))
						key := string(pay[2 : 2+klen])
						if r, ok := store[key]; ok {
							respPay = encodeTestZAPLeaseResp(true, true, zapLeaseErrOK, r.rev, r.val, "")
						} else {
							respPay = encodeTestZAPLeaseResp(true, false, zapLeaseErrOK, 0, nil, "")
						}
					case zapOpLeaseCreate:
						respOp = zapOpLeaseCreateResp
						klen := int(binary.LittleEndian.Uint16(pay[0:2]))
						key := string(pay[2 : 2+klen])
						pos := 2 + klen
						slen := int(binary.LittleEndian.Uint16(pay[pos : pos+2]))
						pos += 2 + slen
						vlen := int(binary.LittleEndian.Uint32(pay[pos : pos+4]))
						pos += 4
						val := append([]byte(nil), pay[pos:pos+vlen]...)
						if cur, exists := store[key]; exists {
							respPay = encodeTestZAPLeaseResp(false, true, zapLeaseErrConflict, cur.rev, cur.val, "exists")
						} else {
							rev++
							store[key] = rec{rev: rev, val: val}
							respPay = encodeTestZAPLeaseResp(true, true, zapLeaseErrOK, rev, val, "")
						}
					case zapOpLeaseCAS:
						respOp = zapOpLeaseCASResp
						klen := int(binary.LittleEndian.Uint16(pay[0:2]))
						key := string(pay[2 : 2+klen])
						pos := 2 + klen
						expRev := int64(binary.LittleEndian.Uint64(pay[pos : pos+8]))
						pos += 8
						slen := int(binary.LittleEndian.Uint16(pay[pos : pos+2]))
						pos += 2 + slen
						vlen := int(binary.LittleEndian.Uint32(pay[pos : pos+4]))
						pos += 4
						val := append([]byte(nil), pay[pos:pos+vlen]...)
						cur, exists := store[key]
						if !exists || cur.rev != expRev {
							respPay = encodeTestZAPLeaseResp(false, exists, zapLeaseErrConflict, cur.rev, cur.val, "conflict")
						} else {
							rev++
							store[key] = rec{rev: rev, val: val}
							respPay = encodeTestZAPLeaseResp(true, true, zapLeaseErrOK, rev, val, "")
						}
					}
					mu.Unlock()
					out := zapWrapCorrelated(corrID, zapReqFlagResp, zapEncodeRaw(respOp, respPay))
					if err := zapWriteLEFrame(conn, out); err != nil {
						return
					}
				}
			}(c)
		}
	}()

	dropAll := func() {
		mu.Lock()
		for _, c := range activeConns {
			_ = c.Close()
		}
		activeConns = nil
		mu.Unlock()
	}
	stop := func() {
		_ = ln.Close()
		dropAll()
	}
	return ln.Addr().String(), &accepts, dropAll, stop
}

func TestIsHanzodEndpointZAP(t *testing.T) {
	for _, ep := range []string{"zap+pq://10.0.0.19:9182", "zap+purepq://10.0.0.19:9182", "10.0.0.19:9182"} {
		if !IsHanzodEndpoint(ep) {
			t.Fatalf("expected %q to be detected as hanzod ZAP endpoint", ep)
		}
	}
}

func TestHanzodStoreZAPFailClosedWithoutTLS(t *testing.T) {
	_, err := NewHanzodStore(HanzodStoreConfig{
		Endpoints: []string{"zap+pq://127.0.0.1:9182"},
	})
	if !errors.Is(err, kine.ErrPQConfigRequired) {
		t.Fatalf("got err=%v, want %v", err, kine.ErrPQConfigRequired)
	}
}

func TestHanzodStoreZAPPersistentPoolAndReconnect(t *testing.T) {
	pki := newMLDSA65PKI(t)
	srvTLS := PurePQTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		ClientCAs:    pki.caPool,
	})
	cliTLS := PurePQTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{pki.clientCert},
		RootCAs:      pki.caPool,
		ServerName:   "localhost",
	})

	addr, accepts, dropAll, stop := startFakePurePQZAPLeaseServer(t, srvTLS)
	defer stop()

	st, err := NewHanzodStore(HanzodStoreConfig{
		Endpoints: []string{"zap+pq://" + addr},
		Service:   DefaultService,
		TLSConfig: cliTLS,
		RPCTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewHanzodStore: %v", err)
	}
	defer st.Close()

	ctx := context.Background()
	rec, err := st.Get(ctx, DefaultLeaseKey)
	if err != nil || rec.Exists {
		t.Fatalf("initial Get: rec=%+v err=%v", rec, err)
	}

	created, rec, err := st.Create(ctx, DefaultLeaseKey, lease.WriterLease{
		Epoch:  1,
		Node:  "cloud-a",
		Addr:  "10.42.0.1:4222",
	})
	if err != nil || !created || rec.ModRev != 1 {
		t.Fatalf("Create: created=%v rec=%+v err=%v", created, rec, err)
	}

	swapped, rec2, err := st.CompareAndSwap(ctx, DefaultLeaseKey, rec.ModRev, lease.WriterLease{
		Epoch:  1,
		Node:  "cloud-a",
		Addr:  "10.42.0.1:4222",
	})
	if err != nil || !swapped || rec2.ModRev != 2 {
		t.Fatalf("CAS: swapped=%v rec=%+v err=%v", swapped, rec2, err)
	}

	got, err := st.Get(ctx, DefaultLeaseKey)
	if err != nil || !got.Exists || got.ModRev != 2 || got.Lease.Node != "cloud-a" {
		t.Fatalf("Get after CAS: rec=%+v err=%v", got, err)
	}

	// All 4 RPCs MUST have reused the single persistent Pure-PQ TLS + ZAP connection!
	if n := accepts.Load(); n != 1 {
		t.Fatalf("expected exactly 1 persistent Pure-PQ ZAP connection for 4 RPCs, got %d accepts", n)
	}

	// Simulate server closing the idle persistent connection -> next RPC must transparently reconnect once.
	dropAll()
	time.Sleep(20 * time.Millisecond)

	got2, err := st.Get(ctx, DefaultLeaseKey)
	if err != nil || !got2.Exists || got2.ModRev != 2 {
		t.Fatalf("Get after reconnect: rec=%+v err=%v", got2, err)
	}
	if n := accepts.Load(); n != 2 {
		t.Fatalf("expected exactly 2 accepts after single transparent reconnect, got %d", n)
	}
}
