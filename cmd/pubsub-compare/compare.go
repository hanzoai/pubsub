// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"time"

	"github.com/nats-io/nats.go"
)

type requester interface {
	Request(string, []byte, time.Duration) (*nats.Msg, error)
}

type store struct {
	conn    requester
	timeout time.Duration
}

// Keep raw header bytes, rather than a parsed Header map that can lose
// duplicates, whitespace, order, or casing. UseNumber preserves large config
// values, including fields unknown to the local version of the Go client.
type message struct {
	Seq     uint64
	Time    time.Time
	Subject string
	Headers []byte `json:"hdrs"`
	Data    []byte
}

type state struct {
	Messages  uint64
	Bytes     uint64
	First     uint64    `json:"first_seq"`
	Last      uint64    `json:"last_seq"`
	FirstTime time.Time `json:"first_ts"`
	LastTime  time.Time `json:"last_ts"`
	Consumers int       `json:"consumer_count"`
	Deleted   uint64    `json:"num_deleted"`
	Lost      *json.RawMessage
}

type floor struct {
	Consumer *uint64 `json:"consumer_seq"`
	Stream   *uint64 `json:"stream_seq"`
}

type consumer struct {
	Stream      string `json:"stream_name"`
	Name        string
	Config      map[string]any
	Created     time.Time
	Delivered   floor
	AckFloor    floor   `json:"ack_floor"`
	AckPending  *uint64 `json:"num_ack_pending"`
	Redelivered *uint64 `json:"num_redelivered"`
	Pending     *uint64 `json:"num_pending"`
	Waiting     int     `json:"num_waiting"`
	PushBound   bool    `json:"push_bound"`
	Paused      bool
}

type stream struct {
	Name     string
	Config   map[string]any
	State    state
	Created  time.Time
	Durables []consumer
}

type counts struct {
	streams, durables int
	messages, holes   uint64
}

// These are the only JetStream endpoints used. API errors, JSON failures and
// transport errors are deliberately redacted. No server text is printed.
type response struct {
	Type               string
	Error              *nats.APIError
	Total              *int
	Offset             int
	Streams, Consumers []string
	State              *state
	Message            *message
	consumer
}

func (s store) read(subject, body, kind string) (response, error) {
	var r response
	m, err := s.conn.Request("$JS.API."+subject, []byte(body), s.timeout)
	if err != nil || m == nil {
		return r, fmt.Errorf("%s request failed", kind)
	}
	d := json.NewDecoder(bytes.NewReader(m.Data))
	d.UseNumber()
	if d.Decode(&r) != nil || d.Decode(new(any)) != io.EOF || r.Type != "io.nats.jetstream.api.v1."+kind+"_response" {
		return r, fmt.Errorf("invalid %s response", kind)
	}
	if r.Error != nil {
		if kind == "stream_msg_get" && r.Error.Code == 404 && r.Error.ErrorCode == nats.JSErrCodeMessageNotFound && r.Message == nil {
			return r, nats.ErrMsgNotFound
		}
		return r, fmt.Errorf("%s API error %d", kind, r.Error.ErrorCode)
	}
	return r, nil
}

// NAMES includes offline entries, which must fail the following INFO request.
// Never treat a truncated result, duplicate or changed page total as success.
func (s store) names(parent string) ([]string, error) {
	subject, kind := "STREAM.NAMES", "stream_names"
	if parent != "" {
		subject, kind = "CONSUMER.NAMES."+parent, "consumer_names"
	}
	var names []string
	total := -1
	for {
		r, err := s.read(subject, fmt.Sprintf(`{"offset":%d}`, len(names)), kind)
		if err != nil {
			return nil, err
		}
		page := r.Streams
		if parent != "" {
			page = r.Consumers
		}
		if r.Total == nil || r.Offset != len(names) || (total >= 0 && *r.Total != total) ||
			len(names)+len(page) > *r.Total || (len(page) == 0 && len(names) != *r.Total) {
			return nil, errors.New("incomplete or moving inventory")
		}
		total = *r.Total
		for _, name := range page {
			if name == "" || strings.ContainsAny(name, ".*> \t\r\n") || (len(names) > 0 && name <= names[len(names)-1]) {
				return nil, errors.New("invalid or repeated inventory entry")
			}
			names = append(names, name)
		}
		if len(names) == total {
			return names, nil
		}
	}
}

func (s store) snapshot() ([]stream, error) {
	names, err := s.names("")
	if err != nil {
		return nil, err
	}
	if len(names) == 0 {
		return nil, errors.New("no streams visible")
	}
	var streams []stream
	for i, name := range names {
		r, err := s.read("STREAM.INFO."+name, "", "stream_info")
		if err != nil {
			return nil, err
		}
		if r.Config["name"] != name || r.Created.IsZero() || r.State == nil || r.State.Lost != nil {
			return nil, fmt.Errorf("stream %d missing information or reporting lost data", i+1)
		}
		st := stream{Name: name, Created: r.Created, Config: r.Config, State: *r.State}
		cs, err := s.names(name)
		if err != nil {
			return nil, err
		}
		if len(cs) != st.State.Consumers {
			return nil, fmt.Errorf("stream %d incomplete consumer inventory", i+1)
		}
		for j, cn := range cs {
			ci, err := s.read("CONSUMER.INFO."+name+"."+cn, "", "consumer_info")
			if err != nil {
				return nil, err
			}
			c := ci.consumer
			if c.Stream != name || c.Name != cn || c.Config == nil || c.Created.IsZero() ||
				c.Delivered.Consumer == nil || c.Delivered.Stream == nil || c.AckFloor.Consumer == nil ||
				c.AckFloor.Stream == nil || c.AckPending == nil || c.Redelivered == nil || c.Pending == nil {
				return nil, fmt.Errorf("stream %d incomplete consumer %d", i+1, j+1)
			}
			if c.PushBound || c.Waiting != 0 {
				return nil, errors.New("active consumer, quiesce both stores")
			}
			if durable, ok := c.Config["durable_name"]; ok && durable != "" {
				if durable != cn {
					return nil, errors.New("invalid durable identity")
				}
				st.Durables = append(st.Durables, c)
			}
		}
		streams = append(streams, st)
	}
	return streams, nil
}

// Request the next retained sequence across all subjects. Comparing each exact
// sequence, count and both range boundaries covers interior and trailing holes
// without a round trip per deleted sequence or retaining the data in memory.
func (s store) next(name string, seq uint64) (*message, error) {
	r, err := s.read("STREAM.MSG.GET."+name, fmt.Sprintf(`{"seq":%d,"next_by_subj":">"}`, seq), "stream_msg_get")
	if err != nil {
		return nil, err
	}
	m := r.Message
	if m == nil || m.Seq < seq || m.Time.IsZero() || m.Subject == "" {
		return nil, errors.New("invalid stored message")
	}
	return m, nil
}

func scan(src, dst store, st stream) error {
	s := st.State
	if s.Messages == 0 {
		return nil
	}
	if s.First == 0 || s.Last < s.First || s.Last-s.First+1 < s.Messages || s.Last-s.First+1-s.Messages != s.Deleted {
		return errors.New("inconsistent stream sequence range")
	}
	seq := s.First
	for i := uint64(0); i < s.Messages; i++ {
		a, err := src.next(st.Name, seq)
		if err != nil {
			return fmt.Errorf("source from sequence %d: %w", seq, err)
		}
		b, err := dst.next(st.Name, seq)
		if err != nil {
			return fmt.Errorf("target from sequence %d: %w", seq, err)
		}
		if a.Seq != b.Seq || a.Seq > s.Last || (i == 0 && a.Seq != s.First) ||
			(a.Seq == s.Last && i != s.Messages-1) {
			return fmt.Errorf("sequence or hole mismatch at or after %d", seq)
		}
		if a.Subject != b.Subject || !a.Time.Equal(b.Time) || !bytes.Equal(a.Headers, b.Headers) || !bytes.Equal(a.Data, b.Data) {
			return fmt.Errorf("message mismatch at sequence %d", a.Seq)
		}
		if a.Seq == s.Last {
			return nil
		}
		seq = a.Seq + 1
	}
	// LastSeq can be a tombstone. Check that neither endpoint returned an
	// understated count, and accept only the explicit no-message response.
	for _, side := range []store{src, dst} {
		if _, err := side.next(st.Name, seq); !errors.Is(err, nats.ErrMsgNotFound) {
			return errors.New("unverified trailing sequence gap")
		}
	}
	return nil
}

func compare(src, dst store, requireDurables bool) (counts, error) {
	var result counts
	a, err := src.snapshot()
	if err != nil {
		return result, fmt.Errorf("source: %w", err)
	}
	b, err := dst.snapshot()
	if err != nil {
		return result, fmt.Errorf("target: %w", err)
	}
	if len(a) != len(b) {
		return result, errors.New("stream count mismatch")
	}
	for i, st := range a {
		if !reflect.DeepEqual(st, b[i]) {
			return result, fmt.Errorf("stream %d metadata, state, or durable mismatch", i+1)
		}
		result.streams++
		result.messages += st.State.Messages
		result.holes += st.State.Deleted
		result.durables += len(st.Durables)
	}
	if result.messages == 0 {
		return result, errors.New("no retained messages")
	}
	if requireDurables && result.durables == 0 {
		return result, errors.New("no durable consumers")
	}
	for i, st := range a {
		if err := scan(src, dst, st); err != nil {
			return result, fmt.Errorf("stream %d: %w", i+1, err)
		}
	}
	// Reverse the order so both metadata checks bracket the entire data scan.
	for _, side := range []struct {
		name  string
		store store
	}{{"target", dst}, {"source", src}} {
		after, err := side.store.snapshot()
		if err != nil {
			return result, fmt.Errorf("%s closing snapshot: %w", side.name, err)
		}
		if !reflect.DeepEqual(a, after) {
			return result, fmt.Errorf("%s changed during scan", side.name)
		}
	}
	return result, nil
}
