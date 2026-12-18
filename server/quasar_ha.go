// Copyright 2026 Hanzo AI Inc.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"time"

	"hanzo.ai/pubsub/quasarha"
)

type QuasarHAStatus = quasarha.Status

const quasarBackend = "hanzod-quasar"

// QuasarHAStatus projects the metadata writer from the same conditional
// register used by JetStream. This probe can never acquire a separate lease.
// Stream and consumer group owners may differ from the metadata owner.
func (s *Server) QuasarHAStatus() QuasarHAStatus {
	if s == nil {
		return QuasarHAStatus{}
	}
	meta, ok := s.lookupRaftNode(defaultMetaGroupName).(*quasarNode)
	if !ok {
		return QuasarHAStatus{}
	}
	meta.mu.Lock()
	defer meta.mu.Unlock()
	st := QuasarHAStatus{Enabled: true, Backend: quasarBackend, Epoch: meta.h.Epoch}
	owner := meta.groupLeaderLocked()
	if owner == "" {
		return st
	}
	st.Leader = s.serverNameForNode(owner)
	if st.Leader == "" {
		st.Leader = owner
	}
	st.Healthy = !meta.paused && !meta.observer && !meta.recovering && meta.applied == meta.h.Index && meta.delivered == meta.h.Index
	st.Primary = st.Healthy && owner == meta.id
	return st
}

// A remote writer must have advanced the authoritative head. An old value
// read at startup and messages received on the broker mesh prove nothing.
func (n *quasarNode) groupLeaderLocked() string {
	if !n.live() {
		return ""
	}
	if n.h.Owner == n.id {
		if !n.isLeader() {
			return ""
		}
	} else if time.Since(n.ownerSeen) >= quasarExpiry {
		return ""
	}
	return n.h.Owner
}

// A single eligible broker can serve a placement while the external Quasar
// quorum accepts commits. Upstream reference tests retain their original rule.
func (cc *jetStreamCluster) minOnlineForPlacement(replicas int) int {
	if _, ok := cc.meta.(*quasarNode); ok {
		return 1
	}
	return replicas/2 + 1
}
