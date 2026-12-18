// Copyright 2026 Hanzo AI Inc.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"testing"
)

func TestOnlyLocalHanzod(t *testing.T) {
	for _, bad := range []string{"", "localhost:2379", "0.0.0.0:2379", "127.0.0.1:0", "[::]:2379", "[::1%lo]:2379", "10.0.0.19:2379", "passthrough:///localhost:2379"} {
		if _, err := localTarget(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	for _, good := range []string{"127.0.0.1:2379", "[::1]:2379"} {
		if _, err := localTarget(good); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRequireVerifiedBrokerSAN(t *testing.T) {
	var policyErr error
	cfg := &tls.Config{ClientCAs: x509.NewCertPool(), ClientAuth: tls.RequireAndVerifyClientCert, VerifyConnection: func(tls.ConnectionState) error { return policyErr }}
	if authorize(&tls.Config{}, "a") == nil {
		t.Fatal("accepted unchecked TLS policy")
	}
	for _, list := range []string{"", "*", "*.example", "a,,b", "a,b,"} {
		if authorize(cfg, list) == nil {
			t.Fatalf("accepted broker list %q", list)
		}
	}
	if err := authorize(cfg, "js-a.example,js-b.example"); err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{DNSNames: []string{"JS-B.EXAMPLE"}}
	cs := tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
	if cfg.VerifyConnection(cs) == nil {
		t.Fatal("accepted unverified SAN")
	}
	cs.VerifiedChains = [][]*x509.Certificate{{cert}}
	if err := cfg.VerifyConnection(cs); err != nil {
		t.Fatal(err)
	}
	policyErr = errors.New("wrong suite")
	if !errors.Is(cfg.VerifyConnection(cs), policyErr) {
		t.Fatal("bypassed suite check")
	}
	policyErr = nil
	for _, name := range []string{"js-x.example", "*.example", "js-a.example.invalid"} {
		cert.DNSNames = []string{name}
		if cfg.VerifyConnection(cs) == nil {
			t.Fatalf("authenticated %q", name)
		}
	}
}
