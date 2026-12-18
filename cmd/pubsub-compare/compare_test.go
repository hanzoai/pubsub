// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
)

const secret = "fixture-sensitive-value"

type fields = map[string]any

// Serve wire-format fixtures. Any request outside this allowlist is a failure.
type fixture struct {
	t               *testing.T
	streams         []string
	consumers       []string
	state, consumer fields
	messages        []fields
	read            int
	after           func(*fixture)
}

func sample(t *testing.T) *fixture {
	const ts = "2026-12-18T12:00:00.123456789Z"
	var msgs []fields
	for i, seq := range []uint64{3, 5, 6} {
		msgs = append(msgs, fields{"seq": seq, "subject": "events." + secret, "time": ts,
			"hdrs": []byte("NATS/1.0\r\nX-A: 1\r\nX-A: 2\r\n\r\n"), "data": []byte(fmt.Sprintf("%s%d", secret, i))})
	}
	return &fixture{t: t, streams: []string{"DATA", "EMPTY"}, consumers: []string{"A", "B"},
		state: fields{"messages": 3, "bytes": 200, "first_seq": 3, "last_seq": 7, "first_ts": ts, "last_ts": ts, "consumer_count": 2, "num_deleted": 2},
		consumer: fields{"stream_name": "DATA", "created": ts,
			"config":          fields{"ack_policy": "explicit", "ack_wait": json.Number("9007199254740993")},
			"delivered":       fields{"consumer_seq": 3, "stream_seq": 6},
			"ack_floor":       fields{"consumer_seq": 1, "stream_seq": 3},
			"num_ack_pending": 2, "num_redelivered": 1, "num_pending": 0, "num_waiting": 0},
		messages: msgs}
}

func (f *fixture) Request(subj string, body []byte, timeout time.Duration) (*nats.Msg, error) {
	f.t.Helper()
	if timeout <= 0 {
		f.t.Fatal("no request timeout")
	}
	send := func(kind string, value fields) (*nats.Msg, error) {
		value["type"] = "io.nats.jetstream.api.v1." + kind + "_response"
		b, err := json.Marshal(value)
		if err != nil {
			f.t.Fatal(err)
		}
		return &nats.Msg{Data: b}, nil
	}
	page := func(kind, key string, entries []string) (*nats.Msg, error) {
		var req struct{ Offset int }
		if err := json.Unmarshal(body, &req); err != nil {
			f.t.Fatal(err)
		}
		// One result per page to exercise pagination of both inventories.
		return send(kind, fields{key: entries[req.Offset:min(req.Offset+1, len(entries))], "offset": req.Offset, "total": len(entries)})
	}
	switch subj {
	case "$JS.API.STREAM.NAMES":
		if f.read > 0 && f.after != nil {
			f.after(f)
			f.after = nil
		}
		return page("stream_names", "streams", f.streams)
	case "$JS.API.STREAM.INFO.DATA", "$JS.API.STREAM.INFO.EMPTY":
		st := f.state
		name := strings.TrimPrefix(subj, "$JS.API.STREAM.INFO.")
		if name == "EMPTY" {
			st = fields{"messages": 0, "consumer_count": 0, "first_seq": 1, "last_seq": 0}
		}
		return send("stream_info", fields{"created": f.consumer["created"], "config": fields{"name": name, "num_replicas": 3}, "state": st})
	case "$JS.API.CONSUMER.NAMES.DATA":
		return page("consumer_names", "consumers", f.consumers)
	case "$JS.API.CONSUMER.NAMES.EMPTY":
		return page("consumer_names", "consumers", nil)
	case "$JS.API.CONSUMER.INFO.DATA.A", "$JS.API.CONSUMER.INFO.DATA.B":
		name := strings.TrimPrefix(subj, "$JS.API.CONSUMER.INFO.DATA.")
		f.consumer["name"] = name
		f.consumer["config"].(fields)["durable_name"] = name
		return send("consumer_info", f.consumer)
	case "$JS.API.STREAM.MSG.GET.DATA":
		var req struct {
			Seq  uint64
			Next string `json:"next_by_subj"`
		}
		if err := json.Unmarshal(body, &req); err != nil || req.Next != ">" || req.Seq == 0 {
			f.t.Fatal("bad next message request")
		}
		f.read++
		for _, m := range f.messages {
			if m["seq"].(uint64) >= req.Seq {
				return send("stream_msg_get", fields{"message": m})
			}
		}
		return send("stream_msg_get", fields{"error": fields{"code": 404, "err_code": 10037, "description": secret}})
	default:
		f.t.Fatalf("unexpected endpoint: %s", subj)
		return nil, errors.New("unexpected endpoint")
	}
}

func (f *fixture) store() store { return store{f, time.Second} }

func TestComparePagedAndSparse(t *testing.T) {
	a, b := sample(t), sample(t)
	got, err := compare(a.store(), b.store(), true)
	if err != nil || got != (counts{streams: 2, durables: 2, messages: 3, holes: 2}) || a.read != 4 || b.read != 4 {
		t.Fatalf("counts %+v error %v reads %d,%d", got, err, a.read, b.read)
	}
}

func TestCompareRejects(t *testing.T) {
	for name, change := range map[string]func(*fixture){
		"understated count": func(f *fixture) {
			f.messages = append(f.messages, fields{"seq": uint64(7), "subject": "events", "time": f.consumer["created"]})
		},
		"stream dropped":  func(f *fixture) { f.streams = f.streams[:1] },
		"no streams":      func(f *fixture) { f.streams = nil },
		"duplicate page":  func(f *fixture) { f.streams[1] = "DATA" },
		"dropped payload": func(f *fixture) { f.messages = f.messages[:2] },
		"changed payload": func(f *fixture) { f.messages[1]["data"] = []byte(secret) },
		"reordered payload": func(f *fixture) {
			f.messages[0]["data"], f.messages[1]["data"] = f.messages[1]["data"], f.messages[0]["data"]
		},
		"header":           func(f *fixture) { f.messages[1]["hdrs"] = []byte("NATS/1.0\r\nX-A: 2\r\nX-A: 1\r\n\r\n") },
		"subject":          func(f *fixture) { f.messages[1]["subject"] = "other" },
		"timestamp":        func(f *fixture) { f.messages[1]["time"] = "2026-12-18T12:00:00.123456788Z" },
		"hole moved":       func(f *fixture) { f.messages[1]["seq"] = uint64(4) },
		"last sequence":    func(f *fixture) { f.state["last_seq"] = 8 },
		"durable dropped":  func(f *fixture) { f.consumers = f.consumers[:1]; f.state["consumer_count"] = 1 },
		"consumer missing": func(f *fixture) { f.consumers = f.consumers[:1] },
		"consumer config":  func(f *fixture) { f.consumer["config"].(fields)["ack_wait"] = json.Number("9007199254740992") },
		"delivered":        func(f *fixture) { f.consumer["delivered"].(fields)["stream_seq"] = 5 },
		"ack floor":        func(f *fixture) { f.consumer["ack_floor"].(fields)["consumer_seq"] = 0 },
		"pending":          func(f *fixture) { f.consumer["num_pending"] = 7 },
		"ack pending":      func(f *fixture) { f.consumer["num_ack_pending"] = 1 },
		"redelivered":      func(f *fixture) { f.consumer["num_redelivered"] = 0 },
		"active pull":      func(f *fixture) { f.consumer["num_waiting"] = 1 },
		"active push":      func(f *fixture) { f.consumer["push_bound"] = true },
		"missing counter":  func(f *fixture) { delete(f.consumer, "num_pending") },
		"consumer moved":   func(f *fixture) { f.after = func(f *fixture) { f.consumer["num_pending"] = 1 } },
		"stream moved":     func(f *fixture) { f.after = func(f *fixture) { f.state["last_seq"] = 8 } },
		"inventory moved":  func(f *fixture) { f.after = func(f *fixture) { f.streams = f.streams[:1] } },
	} {
		t.Run(name, func(t *testing.T) {
			a, b := sample(t), sample(t)
			change(b)
			_, err := compare(a.store(), b.store(), true)
			if err == nil || strings.Contains(err.Error(), secret) {
				t.Errorf("expected redacted failure, got %v", err)
			}
		})
	}
}

func TestBothSidesMoveOrEmpty(t *testing.T) {
	for _, mode := range []string{"empty streams", "empty messages", "empty durables", "movement", "lost"} {
		t.Run(mode, func(t *testing.T) {
			a, b := sample(t), sample(t)
			for _, f := range []*fixture{a, b} {
				switch mode {
				case "empty streams":
					f.streams = nil
				case "empty messages":
					f.streams = []string{"EMPTY"}
				case "empty durables":
					f.consumers = nil
					f.state["consumer_count"] = 0
				case "movement":
					f.after = func(f *fixture) { f.consumer["num_pending"] = 1 }
				case "lost":
					f.state["lost"] = fields{"msgs": []int{1}}
				}
			}
			if _, err := compare(a.store(), b.store(), true); err == nil {
				t.Fatal("expected failure")
			}
		})
	}
}
