// Copyright 2026 Hanzo AI Inc.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"time"
)

var _ ConsensusNode = (*quasarNode)(nil)

func (n *quasarNode) ID() string                        { return n.id }
func (n *quasarNode) Group() string                     { return n.group }
func (n *quasarNode) Created() time.Time                { return n.created }
func (n *quasarNode) ApplyQ() *ipQueue[*CommittedEntry] { return n.apply }
func (n *quasarNode) LeadChangeC() <-chan bool          { return n.lead }
func (n *quasarNode) QuitC() <-chan struct{}            { return n.quit }
func (n *quasarNode) IsSystemAccount() bool             { return true }
func (n *quasarNode) GetTrafficAccountName() string     { return n.system }
func (n *quasarNode) assetAccountName() string          { return n.account }
func (n *quasarNode) live() bool {
	return n.ctx.Err() == nil && n.writeErr == nil && time.Since(n.lastContact) < quasarExpiry
}
func (n *quasarNode) isLeader() bool {
	return n.live() && n.active && n.h.Owner == n.id && n.h.Session == n.session && !n.observer && !n.paused && !n.yield
}
func (n *quasarNode) Leader() bool { n.mu.Lock(); defer n.mu.Unlock(); return n.isLeader() }
func (n *quasarNode) State() RaftState {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.ctx.Err() != nil {
		return Closed
	}
	if n.isLeader() {
		return Leader
	}
	return Follower
}
func (n *quasarNode) GroupLeader() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.groupLeaderLocked()
}
func (n *quasarNode) LeaderSince() *time.Time {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.isLeader() {
		return nil
	}
	t := n.leaderSince
	return &t
}
func (n *quasarNode) Leaderless() bool { return n.GroupLeader() == "" }
func (n *quasarNode) HadPreviousLeader() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.h.Epoch != 0
}
func (n *quasarNode) Term() uint64 { n.mu.Lock(); defer n.mu.Unlock(); return n.h.Epoch }
func (n *quasarNode) Quorum() bool { n.mu.Lock(); defer n.mu.Unlock(); return n.live() }
func (n *quasarNode) Current() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.live() && !n.paused && !n.recovering && n.applied == n.h.Index
}
func (n *quasarNode) Healthy() bool      { return n.Current() && n.Quorum() && !n.Leaderless() }
func (n *quasarNode) GetWriteErr() error { n.mu.Lock(); defer n.mu.Unlock(); return n.writeErr }

func (n *quasarNode) StepDown(preferred ...string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.isLeader() {
		return errNotLeader
	}
	if len(preferred) > 1 {
		return errTooManyPrefs
	}
	if len(preferred) == 1 {
		if !slices.Contains(n.h.Members, preferred[0]) {
			return errPeerNotFound
		}
		n.preferred = preferred[0]
	}
	n.yield = true
	n.setActive(false)
	n.wakeUp()
	return nil
}
func (n *quasarNode) SetObserver(v bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.observer = v
	if v {
		n.setActive(false)
	}
	n.wakeUp()
}
func (n *quasarNode) setObserver(v bool, _ extensionState) { n.SetObserver(v) }
func (n *quasarNode) IsObserver() bool                     { n.mu.Lock(); defer n.mu.Unlock(); return n.observer }
func (n *quasarNode) Campaign() error {
	if n.ctx.Err() != nil {
		return errNodeClosed
	}
	n.wakeUp()
	return nil
}
func (n *quasarNode) CampaignImmediately() error { return n.Campaign() }
func (n *quasarNode) Peers() []*Peer {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]*Peer, 0, len(n.h.Members))
	for _, id := range n.h.Members {
		p := n.peers[id]
		if id == n.id {
			p.Applied = n.applied
			p.observed = n.lastContact
		}
		lag := n.h.Index - min(p.Applied, n.h.Index)
		out = append(out, &Peer{ID: id, Current: n.live() && time.Since(p.observed) < quasarExpiry && lag == 0, Lag: lag, Last: p.observed})
	}
	return out
}
func (n *quasarNode) currentPeerState() *peerState {
	n.mu.Lock()
	defer n.mu.Unlock()
	return &peerState{slices.Clone(n.h.Members), len(n.h.Members), extNotExtended}
}
func (n *quasarNode) ClusterSize() int { n.mu.Lock(); defer n.mu.Unlock(); return len(n.h.Members) }

// This backend deliberately supports fixed placement only. Never shrink the
// configured set in response to transient network visibility.
func (n *quasarNode) AdjustClusterSize(size int) error {
	if size != n.ClusterSize() {
		return errQuasarMembership
	}
	return nil
}
func (n *quasarNode) AdjustBootClusterSize(size int) error { return n.AdjustClusterSize(size) }
func (n *quasarNode) ProposeAddPeer(string) error          { return errQuasarMembership }
func (n *quasarNode) ProposeRemovePeer(string) error       { return errQuasarMembership }
func (n *quasarNode) MembershipChangeInProgress() bool     { return false }
func (n *quasarNode) ProposeKnownPeers(ids []string)       { n.UpdateKnownPeers(ids) }
func (n *quasarNode) UpdateKnownPeers(ids []string) {
	want := slices.Clone(ids)
	slices.Sort(want)
	if !slices.Equal(want, n.currentPeerState().knownPeers) {
		n.s.Errorf("Quasar group %q placement changed without migration; fencing", n.group)
		n.SetObserver(true)
	}
}

// Followers may request work from the active writer. A forwarded message
// has no commit authority. Only the authenticated system account carries it.
func (n *quasarNode) forwardSubject() string { return "$QJS.F." + quasarDigest([]byte(n.log.prefix)) }
func (n *quasarNode) ForwardProposal(data []byte) error {
	if n.Leader() {
		return n.Propose(data)
	}
	leader := n.GroupLeader()
	if leader == "" {
		return errNotLeader
	}
	n.s.sendInternalMsgLocked(n.forwardSubject()+"."+leader, "", nil, bytes.Clone(data))
	return nil
}
func (n *quasarNode) progressSubject() string { return "$QJS.P." + quasarDigest([]byte(n.log.prefix)) }

func (n *quasarNode) observeProgress(data []byte) {
	var p quasarProgress
	if len(data) > 256 || json.Unmarshal(data, &p) != nil || p.Peer == n.id {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if slices.Contains(n.h.Members, p.Peer) {
		n.peers[p.Peer] = quasarSeen{p, time.Now()}
	}
}

func (n *quasarNode) RecreateInternalSubs() error {
	if n.ctx.Err() != nil {
		return errNodeClosed
	}
	sub, err := n.s.sysSubscribe(n.forwardSubject()+"."+n.id, func(_ *subscription, _ *client, _ *Account, _, _ string, data []byte) {
		if n.Leader() {
			_ = n.Propose(data)
		}
	})
	if err != nil {
		return err
	}
	progress, err := n.s.sysSubscribe(n.progressSubject(), func(_ *subscription, _ *client, _ *Account, _, _ string, data []byte) {
		n.observeProgress(data)
	})
	if err != nil {
		n.s.sysUnsubscribe(sub)
		return err
	}
	n.mu.Lock()
	if n.ctx.Err() != nil {
		n.mu.Unlock()
		n.s.sysUnsubscribe(sub)
		n.s.sysUnsubscribe(progress)
		return errNodeClosed
	}
	old, oldProgress := n.sub, n.progressSub
	n.sub, n.progressSub = sub, progress
	n.mu.Unlock()
	n.s.sysUnsubscribe(old)
	n.s.sysUnsubscribe(oldProgress)
	return nil
}

func (n *quasarNode) Applied(index uint64) (uint64, uint64) { return n.Processed(index, index) }
func (n *quasarNode) Processed(index, applied uint64) (uint64, uint64) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if applied <= index && index <= n.delivered {
		n.applied = max(n.applied, applied)
	}
	return n.applied, 0
}
func (n *quasarNode) Progress() (uint64, uint64, uint64) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.h.Index, n.h.Index, n.applied
}
func (n *quasarNode) Size() (uint64, uint64) { n.mu.Lock(); defer n.mu.Unlock(); return n.h.Index, 0 }
func (n *quasarNode) PauseApply() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.isLeader() {
		return errAlreadyLeader
	}
	n.paused = true
	return nil
}
func (n *quasarNode) ResumeApply() { n.mu.Lock(); n.paused = false; n.mu.Unlock(); n.wakeUp() }

// A retained append-only history is the recovery source. Never compact
// Quasar records on a local JetStream snapshot or pretend to have done so.
func (n *quasarNode) NeedSnapshot() bool           { return false }
func (n *quasarNode) DrainAndReplaySnapshot() bool { return false }
func (n *quasarNode) CreateSnapshotCheckpoint(bool) (RaftNodeCheckpoint, error) {
	return nil, errNoSnapAvailable
}
func (n *quasarNode) InstallSnapshot([]byte, bool) error { return errNoSnapAvailable }
func (n *quasarNode) SendSnapshot(data []byte) error {
	return n.ProposeMulti([]*Entry{{Type: EntrySnapshot, Data: data}})
}

func (n *quasarNode) Stop() {
	n.mu.Lock()
	defer n.mu.Unlock()
	select {
	case <-n.quit:
		return
	default:
	}
	n.cancel()
	close(n.quit)
}
func (n *quasarNode) WaitForStop() {
	if n.ctx.Err() != nil {
		<-n.done
	}
}
func (n *quasarNode) IsDeleted() bool { n.mu.Lock(); defer n.mu.Unlock(); return n.deleted }
func (n *quasarNode) Delete() {
	n.Stop()
	n.WaitForStop()
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.deleted {
		n.deleted = true
		// Only remove our own marker. Never recursively remove a directory
		// that may have been reused or mounted by another group.
		marker := filepath.Join(n.dir, quasarMarker)
		if b, err := os.ReadFile(marker); err == nil && string(b) == n.log.prefix {
			if err = os.Remove(marker); err == nil {
				_ = os.Remove(n.dir)
			}
		}
	}
}
func (n *quasarNode) Reset() { n.Delete() }
