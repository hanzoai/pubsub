package mgmt

import (
	"errors"
	"net"
	"sync/atomic"
	"testing"

	nats "hanzo.ai/pubsub-go"
)

type spyMgmtDialer struct {
	called atomic.Bool
}

func (s *spyMgmtDialer) Dial(_, _ string) (net.Conn, error) {
	s.called.Store(true)
	return nil, errors.New("spy mgmt dialer")
}

func TestInProcessNATSOptionsForwardsCustomNATSOpts(t *testing.T) {
	spy := &spyMgmtDialer{}
	srv := New(Config{
		NATSOpts: []nats.Option{
			nats.SetCustomDialer(spy),
		},
	})
	opts, unresolved := srv.inProcessNATSOptions()
	if unresolved {
		t.Fatal("expected unresolved=false when custom NATSOpts are provided")
	}
	var applied nats.Options
	for _, opt := range opts {
		if err := opt(&applied); err != nil {
			t.Fatalf("apply option: %v", err)
		}
	}
	if applied.CustomDialer != spy {
		t.Fatalf("CustomDialer = %T, want spyMgmtDialer", applied.CustomDialer)
	}
}
