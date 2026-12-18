// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package quasarha

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"hanzo.ai/ha"
	"hanzo.ai/ha/lease"
	nats "hanzo.ai/pubsub-go"
	"hanzo.ai/pubsub-go/jetstream"
	"hanzo.ai/pubsub/server"
)

func TestSupervisorPlannedStepDownFailover(t *testing.T) {
	store := lease.NewMemoryStore("quasar-test")
	members := []ha.Member{
		{ID: "pubsub-dgx", Addr: "10.0.0.19:4222"},
		{ID: "pubsub-evo", Addr: "10.0.0.57:4222"},
		{ID: "pubsub-van", Addr: "10.0.0.235:4222"},
	}

	sups := make([]*Supervisor, 3)
	for i, m := range members {
		sup, err := NewSupervisor(SupervisorConfig{
			Store:             store,
			LeaseKey:          DefaultLeaseKey,
			Self:              m,
			Peers:             members,
			LeaseTTL:          15 * time.Second,
			RenewInterval:     4 * time.Second,
			ReconcileInterval: 50 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("NewSupervisor %d: %v", i, err)
		}
		t.Cleanup(sup.Close)
		sups[i] = sup
	}

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	for _, s := range sups {
		go s.Run(ctx)
	}

	waitPrimary := func(excludeID string) (*Supervisor, Status) {
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			for _, s := range sups {
				st := s.Status()
				if st.IsPrimary && st.NodeID != excludeID {
					return s, st
				}
			}
			time.Sleep(30 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for primary (excluding %q)", excludeID)
		return nil, Status{}
	}

	prim1, st1 := waitPrimary("")
	if st1.Epoch < 1 {
		t.Fatalf("expected epoch >= 1, got %d", st1.Epoch)
	}

	// Trigger planned stepdown via HTTP POST /stepdown.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/stepdown?cooldown=10s", nil)
	prim1.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /stepdown code = %d, want 200", rec.Code)
	}

	prim2, st2 := waitPrimary(st1.NodeID)
	if prim2 == prim1 {
		t.Fatal("expected a different node to become primary after stepdown")
	}
	if st2.Epoch != st1.Epoch+1 {
		t.Fatalf("expected monotonic epoch %d, got %d", st1.Epoch+1, st2.Epoch)
	}
	if prim1.IsPrimary() {
		t.Fatal("previous primary must remain demoted after stepdown")
	}
}

func TestPodRoleLabelerPatchesExpectedLabel(t *testing.T) {
	var (
		mu       sync.Mutex
		gotPath  string
		gotAuth  string
		gotRoles []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var patch struct {
			Metadata struct {
				Labels map[string]string `json:"labels"`
			} `json:"metadata"`
		}
		_ = json.Unmarshal(body, &patch)
		mu.Lock()
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		gotRoles = append(gotRoles, patch.Metadata.Labels[DefaultK8sLabelKey])
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	tokFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokFile, []byte("test-sa-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	labeler, err := NewPodRoleLabeler(PodRoleLabelerConfig{
		APIBase:   srv.URL,
		Namespace: "hanzo",
		PodName:   "pubsub-abc",
		TokenPath: tokFile,
		Client:    srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewPodRoleLabeler: %v", err)
	}
	if err := labeler.SetRole(context.Background(), "primary"); err != nil {
		t.Fatalf("SetRole(primary): %v", err)
	}
	if err := labeler.SetRole(context.Background(), "standby"); err != nil {
		t.Fatalf("SetRole(standby): %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if gotPath != "/api/v1/namespaces/hanzo/pods/pubsub-abc" {
		t.Fatalf("unexpected patch path %q", gotPath)
	}
	if gotAuth != "Bearer test-sa-token" {
		t.Fatalf("unexpected auth header %q", gotAuth)
	}
	if len(gotRoles) != 2 || gotRoles[0] != "primary" || gotRoles[1] != "standby" {
		t.Fatalf("unexpected patched roles %v", gotRoles)
	}
}

func TestStandaloneQuasarHAR3ToR1MigrationAndStandbyReplication(t *testing.T) {
	// Step 1: Boot a real 3-node JetStream Raft cluster, create an R3 stream
	// with durable R3 consumer, and publish 25 messages.
	storeDirs := []string{t.TempDir(), t.TempDir(), t.TempDir()}
	// Pick 3 free route ports explicitly for cluster bootstrap.
	routePorts := make([]int, 3)
	for i := 0; i < 3; i++ {
		l, err := netListenLocal(t)
		if err != nil {
			t.Fatal(err)
		}
		routePorts[i] = l
	}
	routes := server.RoutesFromStr(fmt.Sprintf(
		"nats-route://127.0.0.1:%d,nats-route://127.0.0.1:%d,nats-route://127.0.0.1:%d",
		routePorts[0], routePorts[1], routePorts[2],
	))

	clusterNodes := make([]*server.Server, 3)
	for i := 0; i < 3; i++ {
		opts := &server.Options{
			ServerName: fmt.Sprintf("raft-node-%d", i),
			Host:       "127.0.0.1",
			Port:       -1,
			JetStream:  true,
			StoreDir:   storeDirs[i],
			Cluster: server.ClusterOpts{
				Name: "hanzo-lan-test",
				Host: "127.0.0.1",
				Port: routePorts[i],
			},
			Routes: routes,
		}
		ns, err := server.NewServer(opts)
		if err != nil {
			t.Fatalf("NewServer raft %d: %v", i, err)
		}
		go ns.Start()
		if !ns.ReadyForConnections(10 * time.Second) {
			t.Fatalf("raft node %d not ready", i)
		}
		clusterNodes[i] = ns
	}

	// Wait for Raft meta leader election.
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		jsz, err := clusterNodes[0].Jsz(&server.JSzOptions{})
		if err == nil && jsz.Meta != nil && jsz.Meta.Leader != "" {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}

	nc, err := nats.Connect(clusterNodes[0].ClientURL())
	if err != nil {
		t.Fatalf("connect raft cluster: %v", err)
	}
	js, err := jetstream.New(nc)
	if err != nil {
		t.Fatalf("jetstream.New: %v", err)
	}

	ctx := context.Background()
	st, err := js.CreateStream(ctx, jetstream.StreamConfig{
		Name:     "EVENT",
		Subjects: []string{"event.>"},
		Storage:  jetstream.FileStorage,
		Replicas: 3,
	})
	if err != nil {
		t.Fatalf("CreateStream R3: %v", err)
	}
	if _, err := st.CreateOrUpdateConsumer(ctx, jetstream.ConsumerConfig{
		Durable:  "event-sink",
		Replicas: 3,
	}); err != nil {
		t.Fatalf("CreateConsumer R3: %v", err)
	}

	const initialMsgs = 25
	for i := 1; i <= initialMsgs; i++ {
		if _, err := js.Publish(ctx, "event.test", []byte(fmt.Sprintf("msg-%d", i))); err != nil {
			t.Fatalf("Publish %d: %v", i, err)
		}
	}
	nc.Close()

	// Wait briefly for R3 replication to flush across all 3 Raft peers, then shut down Raft cluster.
	time.Sleep(500 * time.Millisecond)
	for _, ns := range clusterNodes {
		ns.Shutdown()
		ns.WaitForShutdown()
	}

	// Step 2: Reopen node 0 and node 1 in standalone QuasarHA mode (ZERO Cluster config / ZERO Raft!).
	primaryOpts := &server.Options{
		ServerName: "pubsub-dgx",
		Host:       "127.0.0.1",
		Port:       -1,
		JetStream:  true,
		StoreDir:   storeDirs[0],
		QuasarHA:   true,
	}
	primaryNS, err := server.NewServer(primaryOpts)
	if err != nil {
		t.Fatalf("NewServer primary standalone: %v", err)
	}
	go primaryNS.Start()
	if !primaryNS.ReadyForConnections(10 * time.Second) {
		t.Fatal("primary standalone not ready")
	}
	t.Cleanup(func() { primaryNS.Shutdown(); primaryNS.WaitForShutdown() })

	// Verify ZERO JetStream Raft (meta_cluster == nil) AND all 25 messages preserved!
	jsz, err := primaryNS.Jsz(&server.JSzOptions{Streams: true, Config: true})
	if err != nil {
		t.Fatalf("primary Jsz: %v", err)
	}
	if jsz.Meta != nil {
		t.Fatalf("expected ZERO JetStream Raft meta_cluster in standalone QuasarHA mode, got %+v", jsz.Meta)
	}
	if jsz.Messages != initialMsgs {
		t.Fatalf("expected %d preserved messages after R3->R1 migration, got %d", initialMsgs, jsz.Messages)
	}

	// Verify R3 client requests (like hanzo-cloud CLOUD_PUBSUB_REPLICAS=3) succeed seamlessly!
	pnc, err := nats.Connect(primaryNS.ClientURL())
	if err != nil {
		t.Fatalf("connect primary: %v", err)
	}
	t.Cleanup(pnc.Close)
	pjs, err := jetstream.New(pnc)
	if err != nil {
		t.Fatalf("pjs: %v", err)
	}

	evStream, err := pjs.Stream(ctx, "EVENT")
	if err != nil {
		t.Fatalf("lookup migrated EVENT stream: %v", err)
	}
	evInfo, err := evStream.Info(ctx)
	if err != nil {
		t.Fatalf("EVENT info: %v", err)
	}
	if evInfo.Config.Replicas != 1 || evInfo.State.Msgs != initialMsgs {
		t.Fatalf("migrated EVENT replicas=%d msgs=%d, want 1/%d", evInfo.Config.Replicas, evInfo.State.Msgs, initialMsgs)
	}

	// Create a new stream & consumer requesting Replicas: 3 -> must normalize to Replicas: 1 without error!
	commStream, err := pjs.CreateStream(ctx, jetstream.StreamConfig{
		Name:     "COMMERCE",
		Subjects: []string{"commerce.>"},
		Storage:  jetstream.FileStorage,
		Replicas: 3,
	})
	if err != nil {
		t.Fatalf("CreateStream(Replicas:3) under QuasarHA failed: %v", err)
	}
	if _, err := commStream.CreateOrUpdateConsumer(ctx, jetstream.ConsumerConfig{
		Durable:  "commerce-worker",
		Replicas: 3,
	}); err != nil {
		t.Fatalf("CreateConsumer(Replicas:3) under QuasarHA failed: %v", err)
	}
	if _, err := pjs.Publish(ctx, "commerce.order", []byte("order-1")); err != nil {
		t.Fatalf("publish commerce: %v", err)
	}
	for i := initialMsgs + 1; i <= initialMsgs+5; i++ {
		if _, err := pjs.Publish(ctx, "event.test", []byte(fmt.Sprintf("msg-%d", i))); err != nil {
			t.Fatalf("publish new event %d: %v", i, err)
		}
	}

	// Step 3: Boot standby node 1 in standalone QuasarHA mode and run StandbyReplicator.
	standbyOpts := &server.Options{
		ServerName: "pubsub-evo",
		Host:       "127.0.0.1",
		Port:       -1,
		JetStream:  true,
		StoreDir:   storeDirs[1],
		QuasarHA:   true,
	}
	standbyNS, err := server.NewServer(standbyOpts)
	if err != nil {
		t.Fatalf("NewServer standby standalone: %v", err)
	}
	go standbyNS.Start()
	if !standbyNS.ReadyForConnections(10 * time.Second) {
		t.Fatal("standby standalone not ready")
	}
	t.Cleanup(func() { standbyNS.Shutdown(); standbyNS.WaitForShutdown() })

	haStore := lease.NewMemoryStore("repl-test")
	primSup, err := NewSupervisor(SupervisorConfig{
		Store:    haStore,
		LeaseKey: DefaultLeaseKey,
		Self:     ha.Member{ID: "pubsub-dgx", Addr: primaryNS.ClientURL()},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(primSup.Close)
	if _, err := primSup.Step(ctx); err != nil {
		t.Fatal(err)
	}

	stbySup, err := NewSupervisor(SupervisorConfig{
		Store:    haStore,
		LeaseKey: DefaultLeaseKey,
		Self:     ha.Member{ID: "pubsub-evo", Addr: standbyNS.ClientURL()},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stbySup.Close)
	if _, err := stbySup.Step(ctx); err != nil {
		t.Fatal(err)
	}

	repl := NewStandbyReplicator(ReplicatorConfig{
		Server:     standbyNS,
		Supervisor: stbySup,
	})
	repl.SyncOnce(ctx)

	snc, err := nats.Connect(standbyNS.ClientURL())
	if err != nil {
		t.Fatalf("connect standby: %v", err)
	}
	t.Cleanup(snc.Close)
	sjs, err := jetstream.New(snc)
	if err != nil {
		t.Fatal(err)
	}
	sev, err := sjs.Stream(ctx, "EVENT")
	if err != nil {
		t.Fatalf("standby EVENT stream: %v", err)
	}
	sevInfo, err := sev.Info(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if sevInfo.State.Msgs != initialMsgs+5 {
		t.Fatalf("standby EVENT msgs = %d, want %d", sevInfo.State.Msgs, initialMsgs+5)
	}
	scomm, err := sjs.Stream(ctx, "COMMERCE")
	if err != nil {
		t.Fatalf("standby COMMERCE stream not replicated: %v", err)
	}
	scommInfo, err := scomm.Info(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if scommInfo.State.Msgs != 1 {
		t.Fatalf("standby COMMERCE msgs = %d, want 1", scommInfo.State.Msgs)
	}

	// Verify DisconnectExternalClients drops external TCP connections cleanly.
	dropped := primaryNS.DisconnectExternalClients(ReplicatorClientPrefix)
	if dropped < 1 {
		t.Fatalf("expected DisconnectExternalClients >= 1, got %d", dropped)
	}
}

func TestReplicatorAccountsFromMultiAccountConfig(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "server.conf")
	cfgText := `
accounts {
  hanzo {
    users: [{user: cloud, password: "secret-cloud-pass"}]
    jetstream { max_file: 1GB, max_mem: 64MB }
  }
  qual {
    users: [{user: qual, password: "secret-qual-pass"}]
    jetstream { max_file: 128MB, max_mem: 16MB }
  }
}
`
	if err := os.WriteFile(conf, []byte(cfgText), 0o600); err != nil {
		t.Fatal(err)
	}
	opts, err := server.ProcessConfigFile(conf)
	if err != nil {
		t.Fatalf("ProcessConfigFile: %v", err)
	}
	accs := ReplicatorAccountsFromOptions(opts)
	if len(accs) != 2 {
		t.Fatalf("expected 2 replicator accounts from multi-account config, got %d (%+v)", len(accs), accs)
	}
}

func netListenLocal(t *testing.T) (int, error) {
	t.Helper()
	opts := &server.Options{Host: "127.0.0.1", Port: -1}
	ns, err := server.NewServer(opts)
	if err != nil {
		return 0, err
	}
	go ns.Start()
	ns.ReadyForConnections(5 * time.Second)
	addr := ns.Addr().String()
	ns.Shutdown()
	ns.WaitForShutdown()
	var port int
	_, err = fmt.Sscanf(addr, "127.0.0.1:%d", &port)
	return port, err
}
