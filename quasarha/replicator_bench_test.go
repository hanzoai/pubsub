// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package quasarha

import (
	"context"
	"fmt"
	"testing"
	"time"

	"hanzo.ai/ha"
	"hanzo.ai/ha/lease"
	nats "hanzo.ai/pubsub-go"
	"hanzo.ai/pubsub-go/jetstream"
	"hanzo.ai/pubsub/server"
)

func startBenchServer(b *testing.B, name string) *server.Server {
	b.Helper()
	opts := &server.Options{
		ServerName: name,
		Host:       "127.0.0.1",
		Port:       -1,
		JetStream:  true,
		StoreDir:   b.TempDir(),
		NoLog:      true,
		NoSigs:     true,
	}
	ns, err := server.NewServer(opts)
	if err != nil {
		b.Fatalf("NewServer(%s): %v", name, err)
	}
	go ns.Start()
	if !ns.ReadyForConnections(10 * time.Second) {
		b.Fatalf("server %s not ready", name)
	}
	b.Cleanup(ns.Shutdown)
	return ns
}

func setupReplicatorBench(b *testing.B) (*server.Server, *server.Server, *StandbyReplicator, jetstream.JetStream) {
	b.Helper()
	primary := startBenchServer(b, "bench-primary")
	standby := startBenchServer(b, "bench-standby")

	store := lease.NewMemoryStore("bench")
	pMember := ha.Member{ID: "bench-primary", Addr: primary.ClientURL()}
	sMember := ha.Member{ID: "bench-standby", Addr: standby.ClientURL()}

	pSup, err := NewSupervisor(SupervisorConfig{
		Store:    store,
		LeaseKey: DefaultLeaseKey,
		Self:     pMember,
	})
	if err != nil {
		b.Fatalf("primary NewSupervisor: %v", err)
	}
	b.Cleanup(pSup.Close)

	sSup, err := NewSupervisor(SupervisorConfig{
		Store:    store,
		LeaseKey: DefaultLeaseKey,
		Self:     sMember,
	})
	if err != nil {
		b.Fatalf("standby NewSupervisor: %v", err)
	}
	b.Cleanup(sSup.Close)

	ctx := context.Background()
	if _, err := pSup.Step(ctx); err != nil {
		b.Fatalf("primary Step: %v", err)
	}
	if _, err := sSup.Step(ctx); err != nil {
		b.Fatalf("standby Step: %v", err)
	}
	if !pSup.IsPrimary() || sSup.IsPrimary() {
		b.Fatalf("unexpected roles: primary=%v standby=%v", pSup.IsPrimary(), sSup.IsPrimary())
	}

	pNC, err := nats.Connect(primary.ClientURL())
	if err != nil {
		b.Fatalf("connect primary: %v", err)
	}
	b.Cleanup(pNC.Close)
	pJS, err := jetstream.New(pNC)
	if err != nil {
		b.Fatalf("primary jetstream: %v", err)
	}
	if _, err := pJS.CreateStream(ctx, jetstream.StreamConfig{
		Name:     "BENCH",
		Subjects: []string{"bench.>"},
		Storage:  jetstream.MemoryStorage,
		Replicas: 1,
	}); err != nil {
		b.Fatalf("CreateStream: %v", err)
	}

	rep := NewStandbyReplicator(ReplicatorConfig{
		Server:       standby,
		Supervisor:   sSup,
		SyncInterval: time.Hour,
		MaxBatch:     500,
	})
	b.Cleanup(rep.Close)
	// Prime stream creation on standby.
	rep.SyncOnce(ctx)
	return primary, standby, rep, pJS
}

func totalConns(b *testing.B, ns *server.Server) uint64 {
	b.Helper()
	v, err := ns.Varz(nil)
	if err != nil {
		b.Fatalf("Varz: %v", err)
	}
	return v.TotalConnections
}

func BenchmarkStandbyReplicatorSyncIdle(b *testing.B) {
	primary, _, rep, _ := setupReplicatorBench(b)
	ctx := context.Background()
	beforeConns := totalConns(b, primary)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rep.SyncOnce(ctx)
	}
	b.StopTimer()

	newConns := totalConns(b, primary) - beforeConns
	b.ReportMetric(float64(newConns)/float64(b.N), "conns/op")
}

func BenchmarkStandbyReplicatorSyncBatch32(b *testing.B) {
	primary, _, rep, pJS := setupReplicatorBench(b)
	ctx := context.Background()
	payload := make([]byte, 256)
	beforeConns := totalConns(b, primary)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		for j := 0; j < 32; j++ {
			if _, err := pJS.Publish(ctx, fmt.Sprintf("bench.msg.%d", j), payload); err != nil {
				b.Fatalf("publish: %v", err)
			}
		}
		b.StartTimer()
		rep.SyncOnce(ctx)
	}
	b.StopTimer()

	newConns := totalConns(b, primary) - beforeConns
	b.ReportMetric(float64(newConns)/float64(b.N), "conns/op")
}

func TestStandbyReplicatorReusesConnectionsAndDropsOnClose(t *testing.T) {
	optsP := &server.Options{ServerName: "pool-p", Host: "127.0.0.1", Port: -1, JetStream: true, StoreDir: t.TempDir(), NoLog: true, NoSigs: true}
	primary, err := server.NewServer(optsP)
	if err != nil {
		t.Fatal(err)
	}
	go primary.Start()
	if !primary.ReadyForConnections(10 * time.Second) {
		t.Fatal("primary not ready")
	}
	t.Cleanup(primary.Shutdown)

	optsS := &server.Options{ServerName: "pool-s", Host: "127.0.0.1", Port: -1, JetStream: true, StoreDir: t.TempDir(), NoLog: true, NoSigs: true}
	standby, err := server.NewServer(optsS)
	if err != nil {
		t.Fatal(err)
	}
	go standby.Start()
	if !standby.ReadyForConnections(10 * time.Second) {
		t.Fatal("standby not ready")
	}
	t.Cleanup(standby.Shutdown)

	store := lease.NewMemoryStore("pool-test")
	pSup, err := NewSupervisor(SupervisorConfig{Store: store, LeaseKey: DefaultLeaseKey, Self: ha.Member{ID: "pool-p", Addr: primary.ClientURL()}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pSup.Close)
	sSup, err := NewSupervisor(SupervisorConfig{Store: store, LeaseKey: DefaultLeaseKey, Self: ha.Member{ID: "pool-s", Addr: standby.ClientURL()}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sSup.Close)

	ctx := context.Background()
	if _, err := pSup.Step(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := sSup.Step(ctx); err != nil {
		t.Fatal(err)
	}

	pNC, err := nats.Connect(primary.ClientURL())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pNC.Close)
	pJS, err := jetstream.New(pNC)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pJS.CreateStream(ctx, jetstream.StreamConfig{
		Name:     "POOL",
		Subjects: []string{"pool.>"},
		Storage:  jetstream.MemoryStorage,
		Replicas: 1,
	}); err != nil {
		t.Fatal(err)
	}

	rep := NewStandbyReplicator(ReplicatorConfig{Server: standby, Supervisor: sSup, SyncInterval: time.Hour})
	t.Cleanup(rep.Close)

	rep.SyncOnce(ctx)
	v1, err := primary.Varz(nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		if _, err := pJS.Publish(ctx, "pool.ev", []byte("data")); err != nil {
			t.Fatal(err)
		}
		rep.SyncOnce(ctx)
	}
	v2, err := primary.Varz(nil)
	if err != nil {
		t.Fatal(err)
	}
	if v2.TotalConnections != v1.TotalConnections {
		t.Fatalf("expected 0 new connections across 10 SyncOnce passes, got +%d", v2.TotalConnections-v1.TotalConnections)
	}
	if rep.SyncedMessages() != 10 {
		t.Fatalf("expected 10 synced messages, got %d", rep.SyncedMessages())
	}

	rep.Close()
	rep.sessMu.Lock()
	rem := len(rep.sessions)
	rep.sessMu.Unlock()
	if rem != 0 {
		t.Fatalf("expected 0 pooled sessions after Close, got %d", rem)
	}
}
