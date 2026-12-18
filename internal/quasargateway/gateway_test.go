// Copyright 2026 Hanzo AI Inc.
// SPDX-License-Identifier: Apache-2.0

package quasargateway

import (
	"bytes"
	"context"
	"reflect"
	"strings"
	"testing"

	pb "go.etcd.io/etcd/api/v3/etcdserverpb"
	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var (
	group   = "/hanzo/data.pubsub/v1/" + strings.Repeat("a0", 32)
	head    = group + "/head"
	logBase = group + "/log/" + strings.Repeat("bf", 32) + "/"
	unknown = []byte{0x80, 0x06, 0x01}
)

// Use a fake upstream, and also use it to capture canonical clientv3 requests.
// Embedded methods panic if the gateway calls any unexpected RPC.
type capture struct {
	pb.KVClient
	reads []*pb.RangeRequest
	txns  []*pb.TxnRequest
}

func (c *capture) Range(_ context.Context, r *pb.RangeRequest, _ ...grpc.CallOption) (*pb.RangeResponse, error) {
	c.reads = append(c.reads, r)
	return &pb.RangeResponse{Header: &pb.ResponseHeader{Revision: 8}}, nil
}
func (c *capture) Txn(_ context.Context, r *pb.TxnRequest, _ ...grpc.CallOption) (*pb.TxnResponse, error) {
	c.txns = append(c.txns, r)
	// An unsuccessful CAS must pass through unchanged without retries.
	return &pb.TxnResponse{Header: &pb.ResponseHeader{Revision: 9}, Succeeded: false}, nil
}

func makeCAS(t *testing.T, key string, rev int64) *pb.TxnRequest {
	t.Helper()
	wire := &capture{}
	kv := clientv3.NewKVFromKVClient(wire, nil)
	tx := kv.Txn(t.Context()).If(clientv3.Compare(clientv3.ModRevision(key), "=", rev)).Then(clientv3.OpPut(key, "\x01payload"))
	if rev != 0 {
		tx = tx.Else(clientv3.OpGet(key))
	}
	if _, err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	// The create case must preserve an explicit MOD=0 oneof after
	// serialization, even though zero would be a default scalar value.
	b, err := wire.txns[0].Marshal()
	if err != nil {
		t.Fatal(err)
	}
	req := new(pb.TxnRequest)
	if err := req.Unmarshal(b); err != nil {
		t.Fatal(err)
	}
	return req
}

func TestGatewayCanonicalWire(t *testing.T) {
	ctx := t.Context()
	for _, key := range []string{head, logBase + "0", logBase + "99", logBase + "100", logBase + "249", logBase + "255"} {
		wire, up := &capture{}, &capture{}
		g := New(up)
		if _, err := clientv3.NewKVFromKVClient(wire, nil).Get(ctx, key); err != nil {
			t.Fatal(err)
		}
		in := wire.reads[0]
		out, err := g.Range(ctx, in)
		if err != nil || out.Header.Revision != 8 || len(up.reads) != 1 || up.reads[0] == in || !reflect.DeepEqual(in, up.reads[0]) {
			t.Fatalf("range %s: %v", key, err)
		}
		in.Key[0] = '!'
		if string(up.reads[0].Key) != key {
			t.Fatal("forwarded mutable key")
		}
		revs := []int64{0}
		if key == head {
			revs = append(revs, 8)
		}
		for i, rev := range revs {
			req := makeCAS(t, key, rev)
			res, err := g.Txn(ctx, req)
			if err != nil || res.Succeeded || res.Header.Revision != 9 || len(up.txns) != i+1 || len(up.reads) != 1 {
				t.Fatalf("CAS %s rev %d: %v", key, rev, err)
			}
			got := up.txns[i]
			if got == req || !reflect.DeepEqual(got, req) {
				t.Fatalf("did not rebuild exact CAS at revision %d", rev)
			}
			req.Compare[0].Key[0] = '!'
			req.Success[0].GetRequestPut().Value[0] = '!'
			if string(got.Compare[0].Key) != key || !bytes.Equal(got.Success[0].GetRequestPut().Value, []byte("\x01payload")) {
				t.Fatal("upstream request aliases untrusted input")
			}
		}
	}
}

func TestGatewayScope(t *testing.T) {
	ctx := t.Context()
	up := &capture{}
	g := New(up)
	reject := func(e error) {
		t.Helper()
		if status.Code(e) != codes.PermissionDenied {
			t.Fatalf("expected scope denial, got %v", e)
		}
	}
	for _, key := range []string{"", "/registry/foo", "/hanzo/ha/pubsub/leader", group, group + "/progress/a",
		strings.ToUpper(group) + "/head", strings.Replace(head, "data.pubsub", "dataXpubsub", 1),
		strings.Replace(head, "a0", "A0", 1), strings.Replace(head, "a0", "", 1), head + "/", head + "\n", head + "\x00",
		logBase + "256", logBase + "00", logBase + "-1", logBase + "01", logBase + "1/", logBase + "1\n", logBase + "../head",
		strings.Replace(logBase, "bf", "z9", 1) + "0"} {
		_, err := g.Range(ctx, &pb.RangeRequest{Key: []byte(key)})
		reject(err)
		_, err = g.Txn(ctx, makeCAS(t, key, 0))
		reject(err)
	}
	k := []byte(head)
	for _, r := range []*pb.RangeRequest{nil, {Key: k, RangeEnd: []byte{0}}, {Key: k, Limit: 1}, {Key: k, Revision: 1},
		{Key: k, Serializable: true}, {Key: k, KeysOnly: true}, {Key: k, CountOnly: true}, {Key: k, SortOrder: pb.RangeRequest_ASCEND},
		{Key: k, SortTarget: pb.RangeRequest_VALUE}, {Key: k, MinModRevision: 1}, {Key: k, MaxModRevision: 1},
		{Key: k, MinCreateRevision: 1}, {Key: k, MaxCreateRevision: 1}, {Key: k, XXX_unrecognized: unknown}} {
		_, err := g.Range(ctx, r)
		reject(err)
	}
	_, err := g.Txn(ctx, makeCAS(t, logBase+"1", 9))
	reject(err)
	r := makeCAS(t, logBase+"1", 0)
	r.Success[0].GetRequestPut().Value = make([]byte, maxChunk+1)
	_, err = g.Txn(ctx, r)
	reject(err)
	for _, mutate := range []func(*pb.TxnRequest){
		func(x *pb.TxnRequest) { x.Compare = nil },
		func(x *pb.TxnRequest) { x.Compare[0] = nil },
		func(x *pb.TxnRequest) { x.Compare[0].Key = []byte(logBase + "1") },
		func(x *pb.TxnRequest) { x.Compare[0].Target = pb.Compare_VALUE },
		func(x *pb.TxnRequest) { x.Compare[0].TargetUnion = nil },
		func(x *pb.TxnRequest) { x.Compare[0].TargetUnion = &pb.Compare_Version{} },
		func(x *pb.TxnRequest) { x.Compare[0].TargetUnion = &pb.Compare_ModRevision{ModRevision: -1} },
		func(x *pb.TxnRequest) { x.Compare[0].Result = pb.Compare_NOT_EQUAL },
		func(x *pb.TxnRequest) { x.Compare[0].RangeEnd = []byte{0} },
		func(x *pb.TxnRequest) { x.Success = nil },
		func(x *pb.TxnRequest) { x.Success[0] = nil },
		func(x *pb.TxnRequest) { x.Success = append(x.Success, x.Success[0]) },
		func(x *pb.TxnRequest) { x.Success[0].Request = &pb.RequestOp_RequestTxn{RequestTxn: &pb.TxnRequest{}} },
		func(x *pb.TxnRequest) { x.Success[0].GetRequestPut().Key = []byte("/registry/other") },
		func(x *pb.TxnRequest) { x.Success[0].GetRequestPut().Lease = 1 },
		func(x *pb.TxnRequest) { x.Success[0].GetRequestPut().PrevKv = true },
		func(x *pb.TxnRequest) { x.Success[0].GetRequestPut().IgnoreLease = true },
		func(x *pb.TxnRequest) { x.Success[0].GetRequestPut().IgnoreValue = true },
		func(x *pb.TxnRequest) { x.Success[0].GetRequestPut().Value = nil },
		func(x *pb.TxnRequest) { x.Success[0].GetRequestPut().Value = make([]byte, maxHead+1) },
		func(x *pb.TxnRequest) { x.Failure = nil },
		func(x *pb.TxnRequest) { x.Failure[0] = nil },
		func(x *pb.TxnRequest) { x.Failure = x.Success },
		func(x *pb.TxnRequest) { x.Failure[0].GetRequestRange().Key = []byte("/registry/other") },
		func(x *pb.TxnRequest) { x.Failure[0].GetRequestRange().RangeEnd = []byte{0} },
		func(x *pb.TxnRequest) { x.XXX_unrecognized = unknown },
		func(x *pb.TxnRequest) { x.Compare[0].XXX_unrecognized = unknown },
		func(x *pb.TxnRequest) { x.Success[0].XXX_unrecognized = unknown },
		func(x *pb.TxnRequest) { x.Success[0].GetRequestPut().XXX_unrecognized = unknown },
		func(x *pb.TxnRequest) { x.Failure[0].XXX_unrecognized = unknown },
		func(x *pb.TxnRequest) { x.Failure[0].GetRequestRange().XXX_unrecognized = unknown },
		func(x *pb.TxnRequest) { x.Compare[0].TargetUnion = &pb.Compare_ModRevision{} },
	} {
		r := makeCAS(t, head, 9)
		mutate(r)
		_, e := g.Txn(ctx, r)
		reject(e)
	}
	if _, e := g.Put(ctx, &pb.PutRequest{Key: k}); status.Code(e) != codes.Unimplemented {
		t.Fatal(e)
	}
	if _, e := g.DeleteRange(ctx, &pb.DeleteRangeRequest{Key: k}); status.Code(e) != codes.Unimplemented {
		t.Fatal(e)
	}
	if _, e := g.Compact(ctx, &pb.CompactionRequest{}); status.Code(e) != codes.Unimplemented {
		t.Fatal(e)
	}
	if len(up.reads)+len(up.txns) != 0 {
		t.Fatal("denied request reached hanzod")
	}
}
