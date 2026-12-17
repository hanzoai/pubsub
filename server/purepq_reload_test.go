// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package server

import (
	"crypto/tls"
	"errors"
	"testing"
)

func TestReloadPreservesTLSPolicyBeforePublishing(t *testing.T) {
	old := &Options{}
	refusal := errors.New("refuse replacement")
	if err := old.SetTLSPolicy(func(candidate *Options) error {
		if candidate != old {
			return refusal
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	s := &Server{}
	if err := s.reloadOptions(old, &Options{}); !errors.Is(err, refusal) {
		t.Fatalf("reloaded without checking the startup policy: %v", err)
	}
}

func TestOCSPRetainsTransportChecks(t *testing.T) {
	policyErr := errors.New("denied by TLS policy")
	ocspErr := errors.New("denied by OCSP")
	deny := func(tls.ConnectionState) error { return policyErr }
	allow := func(tls.ConnectionState) error { return nil }
	check := func(tls.ConnectionState) error { return ocspErr }
	if err := withOCSPCheck(deny, check)(tls.ConnectionState{}); err != policyErr {
		t.Fatalf("lost TLS policy %v", err)
	}
	if err := withOCSPCheck(allow, check)(tls.ConnectionState{}); err != ocspErr {
		t.Fatalf("lost OCSP policy %v", err)
	}
}
