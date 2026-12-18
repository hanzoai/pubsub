// Copyright 2026 Hanzo AI Inc.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"testing"
	"time"
)

func TestQuasarConsumerProposalRejection(t *testing.T) {
	for _, tc := range []struct {
		name  string
		split bool
	}{
		{"final batch", false},
		{"full batch before trailing ACK", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, _ := newQuasarFenceNode(t)
			// Exercise the real queue limit without allocating a 32 MiB payload.
			n.queued = quasarMaxQueued
			o := &consumer{node: n, pch: make(chan struct{}, 1), qch: make(chan struct{})}
			if tc.split {
				// The small ACK would fit if the first rejection were ignored.
				n.queued -= 16
				o.propose(make([]byte, (256<<10)+1))
			}
			o.updateAcks(1, 1, "reply")
			done := make(chan struct{})
			go func() {
				defer close(done)
				o.loopAndForwardProposals(o.qch, n.Term())
			}()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				close(o.qch)
				<-done
				t.Fatal("proposal loop kept serving after a rejected consumer batch")
			}
			if n.Leader() || !n.yield || len(n.pending) != 0 || n.apply.len() != 0 || n.applied != 0 {
				t.Fatal("writer retained authority or advanced past a rejected consumer batch")
			}
			select {
			case leader := <-n.LeadChangeC():
				if leader {
					t.Fatal("expected consumer demotion")
				}
			default:
				t.Fatal("consumer monitor never received the demotion")
			}
			if err := n.tick(); err != nil {
				t.Fatal(err)
			}
			if n.h.Owner != "" || n.h.Index != 0 {
				t.Fatal("writer failed to yield a clean committed head")
			}
		})
	}
}

func TestQuasarConsumerStaleProposalLoop(t *testing.T) {
	n, _ := newQuasarFenceNode(t)
	stale := make(chan struct{})
	close(stale)
	pch := make(chan struct{}, 1)
	o := &consumer{node: n, pch: pch, qch: make(chan struct{})}
	o.updateAcks(1, 1, "reply")
	o.loopAndForwardProposals(stale, n.Term())
	if o.pch != pch || o.phead == nil || len(n.pending) != 0 || !n.Leader() {
		t.Fatal("previous proposal loop consumed or disconnected the successor's work")
	}
}

func TestQuasarConsumerRejectedStaleEpoch(t *testing.T) {
	n, _ := newQuasarFenceNode(t)
	o := &consumer{node: n, pch: make(chan struct{}, 1), qch: make(chan struct{})}
	o.updateAcks(1, 1, "reply")
	epoch := consumerProposalEpoch(n)
	n.h.Epoch++
	// Force the old loop to exit even if it incorrectly admitted the ACK.
	close(o.qch)
	o.loopAndForwardProposals(o.qch, epoch)
	if !n.Leader() || len(n.pending) != 0 || n.yield {
		t.Fatal("old ACK reached the successor epoch or displaced its writer")
	}
}
