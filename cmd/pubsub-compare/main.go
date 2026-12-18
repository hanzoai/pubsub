// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

// Command pubsub-compare checks two isolated, quiesced JetStream accounts.
// It never creates a consumer, acknowledges a delivery, or modifies a stream.
// Freeze writes and deliveries externally. Matching boundaries cannot rule out
// transient changes between observations, or prove two stores are independent.
package main

import (
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/nats-io/nats.go"
)

func main() {
	timeout := flag.Duration("timeout", 10*time.Second, "timeout per NATS request")
	requireDurables := flag.Bool("require-durables", false, "fail if no durable consumers are visible")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "Read-only comparison of isolated, quiesced JetStream accounts.")
		fmt.Fprintln(os.Stderr, "Set PUBSUB_SOURCE_URL and PUBSUB_TARGET_URL, optionally PUBSUB_SOURCE_CREDS and PUBSUB_TARGET_CREDS (credential files).")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() != 0 || *timeout <= 0 {
		flag.Usage()
		os.Exit(2)
	}
	result, err := run(*timeout, *requireDurables)
	if err != nil {
		fmt.Fprintln(os.Stderr, "pubsub-compare: FAIL:", err)
		os.Exit(1)
	}
	fmt.Printf("PASS streams=%d messages=%d holes=%d durables=%d\n",
		result.streams, result.messages, result.holes, result.durables)
}

func connect(prefix string, timeout time.Duration) (*nats.Conn, error) {
	addr := os.Getenv(prefix + "_URL")
	u, err := url.Parse(addr)
	if err != nil || (u.Scheme != "nats" && u.Scheme != "tls") || u.Hostname() == "" || strings.Contains(addr, ",") {
		return nil, fmt.Errorf("set %s_URL to one nats:// or tls:// endpoint", prefix)
	}
	// Never let discovery or a reconnect switch the store being examined.
	opts := []nats.Option{nats.Timeout(timeout), nats.NoReconnect(), nats.IgnoreDiscoveredServers(),
		nats.ErrorHandler(func(*nats.Conn, *nats.Subscription, error) {})}
	if path := os.Getenv(prefix + "_CREDS"); path != "" {
		opts = append(opts, nats.UserCredentials(path))
	}
	nc, err := nats.Connect(addr, opts...)
	if err != nil {
		// The wrapped error may include endpoint credentials or server text.
		return nil, fmt.Errorf("%s connection failed", prefix)
	}
	return nc, nil
}

func run(timeout time.Duration, requireDurables bool) (counts, error) {
	src, err := connect("PUBSUB_SOURCE", timeout)
	if err != nil {
		return counts{}, err
	}
	defer src.Close()
	dst, err := connect("PUBSUB_TARGET", timeout)
	if err != nil {
		return counts{}, err
	}
	defer dst.Close()
	a, b := src.ConnectedServerId(), dst.ConnectedServerId()
	if a == "" || b == "" || a == b || (src.ConnectedClusterName() != "" && src.ConnectedClusterName() == dst.ConnectedClusterName()) {
		return counts{}, errors.New("expected distinct server identities and isolated clusters")
	}
	return compare(store{src, timeout}, store{dst, timeout}, requireDurables)
}
