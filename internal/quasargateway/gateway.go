// Copyright 2026 Hanzo AI Inc.
// SPDX-License-Identifier: Apache-2.0

// Package quasargateway exposes the two Kine operations needed for JetStream
// on the existing hanzod Quasar quorum. It has no local state or voting role.
package quasargateway

import (
	"bytes"
	"context"
	"regexp"
	"time"

	pb "go.etcd.io/etcd/api/v3/etcdserverpb"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	groupPath = "^/hanzo/data[.]pubsub/v1/[0-9a-f]{64}/"
	maxHead   = 64 << 10
	maxChunk  = (512 << 10) + 1 // includes the terminal-chunk flag
)

var (
	headKey = regexp.MustCompile(groupPath + "head$")
	logKey  = regexp.MustCompile(groupPath + "log/[0-9a-f]{64}/(0|[1-9][0-9]?|1[0-9]{2}|2[0-4][0-9]|25[0-5])$")
	denied  = status.Error(codes.PermissionDenied, "operation outside PubSub Quasar scope")
)

type gateway struct {
	pb.UnimplementedKVServer // Put, DeleteRange and Compact are never forwarded.
	upstream                 pb.KVClient
}

// New returns a narrow KV adapter. Register only this service on a listener
// that authenticates the PubSub workload. Keep the upstream private.
func New(upstream pb.KVClient) pb.KVServer {
	return &gateway{upstream: upstream}
}

// Accept the exact fresh point read produced by clientv3.Get. Reject range,
// projection, history, serializable and extension fields even on the Else arm.
func point(r *pb.RangeRequest) bool {
	return r != nil && len(r.XXX_unrecognized) == 0 && len(r.RangeEnd) == 0 &&
		r.Limit == 0 && r.Revision == 0 && r.SortOrder == 0 && r.SortTarget == 0 &&
		!r.Serializable && !r.KeysOnly && !r.CountOnly && r.MinModRevision == 0 &&
		r.MaxModRevision == 0 && r.MinCreateRevision == 0 && r.MaxCreateRevision == 0
}

func (g *gateway) Range(ctx context.Context, r *pb.RangeRequest) (*pb.RangeResponse, error) {
	if !point(r) || (!headKey.Match(r.Key) && !logKey.Match(r.Key)) {
		return nil, denied
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return g.upstream.Range(ctx, &pb.RangeRequest{Key: bytes.Clone(r.Key)})
}

func (g *gateway) Txn(ctx context.Context, in *pb.TxnRequest) (*pb.TxnResponse, error) {
	if in == nil || len(in.XXX_unrecognized) != 0 || len(in.Compare) != 1 || len(in.Success) != 1 {
		return nil, denied
	}
	c, op := in.Compare[0], in.Success[0]
	if c == nil || len(c.XXX_unrecognized) != 0 || c.Target != pb.Compare_MOD ||
		c.Result != pb.Compare_EQUAL || len(c.RangeEnd) != 0 || op == nil || len(op.XXX_unrecognized) != 0 {
		return nil, denied
	}
	// GetModRevision defaults to zero for other oneof arms. Require an
	// explicit revision, including the zero used for create-if-absent.
	mod, ok := c.TargetUnion.(*pb.Compare_ModRevision)
	if !ok || mod == nil || mod.ModRevision < 0 {
		return nil, denied
	}
	write, ok := op.Request.(*pb.RequestOp_RequestPut)
	if !ok || write == nil || write.RequestPut == nil {
		return nil, denied
	}
	p := write.RequestPut
	if len(p.XXX_unrecognized) != 0 || !bytes.Equal(c.Key, p.Key) || p.Lease != 0 ||
		p.PrevKv || p.IgnoreValue || p.IgnoreLease || len(p.Value) == 0 {
		return nil, denied
	}
	rev := mod.ModRevision
	if headKey.Match(c.Key) {
		if len(p.Value) > maxHead {
			return nil, denied
		}
	} else if !logKey.Match(c.Key) || rev != 0 || len(p.Value) > maxChunk {
		return nil, denied
	}

	// Rebuild the request from allowed fields. Always leave the compare and
	// write together in one upstream transaction. Only existing heads get an
	// Else arm, and that arm may read only the key being compared.
	key := bytes.Clone(c.Key)
	out := &pb.TxnRequest{
		Compare: []*pb.Compare{{
			Key: key, Result: pb.Compare_EQUAL, Target: pb.Compare_MOD,
			TargetUnion: &pb.Compare_ModRevision{ModRevision: rev},
		}},
		Success: []*pb.RequestOp{{Request: &pb.RequestOp_RequestPut{
			RequestPut: &pb.PutRequest{Key: key, Value: bytes.Clone(p.Value)},
		}}},
	}
	if rev == 0 {
		if len(in.Failure) != 0 {
			return nil, denied
		}
	} else {
		if len(in.Failure) != 1 || in.Failure[0] == nil || len(in.Failure[0].XXX_unrecognized) != 0 {
			return nil, denied
		}
		read, ok := in.Failure[0].Request.(*pb.RequestOp_RequestRange)
		if !ok || read == nil || !point(read.RequestRange) || !bytes.Equal(key, read.RequestRange.Key) {
			return nil, denied
		}
		out.Failure = []*pb.RequestOp{{Request: &pb.RequestOp_RequestRange{
			RequestRange: &pb.RangeRequest{Key: key},
		}}}
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return g.upstream.Txn(ctx, out)
}
