// Copyright 2026 Hanzo AI Inc.
// SPDX-License-Identifier: Apache-2.0

package server

// Only upstream regression tests install a reference group factory.
// server/legacy_raft_test.go is never compiled into the broker or SDK.
var referenceGroupForTest func(*Server, string, *RaftConfig, []string, StorageType, pprofLabels) (ConsensusNode, error)

func (s *Server) startConsensusNode(account string, cfg *RaftConfig, peers []string, storage StorageType, labels pprofLabels) (ConsensusNode, error) {
	if referenceGroupForTest != nil && s.getOpts().QuasarStore == nil {
		return referenceGroupForTest(s, account, cfg, peers, storage, labels)
	}
	return s.startQuasarNode(account, cfg, peers)
}
