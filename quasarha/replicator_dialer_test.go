package quasarha

import (
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"

	nats "hanzo.ai/pubsub-go"
)

type spyReplicatorDialer struct {
	called atomic.Bool
	addr   string
}

func (s *spyReplicatorDialer) Dial(_, address string) (net.Conn, error) {
	s.called.Store(true)
	s.addr = address
	return nil, errors.New("spy replicator dialer intercepted")
}

func TestStandbyReplicator_ForwardsRemoteOptsCustomDialer(t *testing.T) {
	spy := &spyReplicatorDialer{}
	rep := NewStandbyReplicator(ReplicatorConfig{
		RemoteOpts: []nats.Option{nats.SetCustomDialer(spy)},
	})
	defer rep.Close()

	_, err := rep.getSession("nats://pubsub-primary.zt:4222", "standby-1", ReplicatorAccount{Name: "$G"})
	if err == nil {
		t.Fatal("expected spy dialer error")
	}
	if !spy.called.Load() {
		t.Fatalf("getSession did not invoke custom RemoteOpts dialer; err=%v", err)
	}
	if spy.addr != "pubsub-primary.zt:4222" {
		t.Fatalf("dialer addr = %q, want pubsub-primary.zt:4222", spy.addr)
	}
	if strings.Contains(err.Error(), "no such host") {
		t.Fatalf("unexpected DNS fallback error: %v", err)
	}
}
