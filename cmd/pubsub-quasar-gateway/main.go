// Copyright 2026 Hanzo AI Inc.
// SPDX-License-Identifier: Apache-2.0

// Command pubsub-quasar-gateway exposes a restricted mTLS view of the
// existing local hanzod Quasar backend. It owns no data and has no votes.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	pb "go.etcd.io/etcd/api/v3/etcdserverpb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"

	"hanzo.ai/pubsub/internal/quasargateway"
	"hanzo.ai/pubsub/quasarha"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:9233", "address for the restricted mTLS listener")
	upstream := flag.String("hanzod", "127.0.0.1:2379", "local hanzod Kine endpoint (loopback IP only)")
	cert := flag.String("cert", "", "gateway certificate PEM")
	key := flag.String("key", "", "gateway key PEM")
	ca := flag.String("client-ca", "", "dedicated PubSub client CA PEM")
	clients := flag.String("brokers", "", "comma-separated exact DNS SANs of authorized broker certificates")
	flag.Parse()
	if flag.NArg() != 0 || *cert == "" || *key == "" || *ca == "" {
		flag.Usage()
		os.Exit(2)
	}
	tlsConfig, err := quasarha.LoadPQTLSConfig(quasarha.TLSFiles{
		CertFile: *cert, KeyFile: *key, CAFile: *ca, RequireClientCert: true, StrictPurePQ: true,
	})
	if err != nil {
		log.Fatal(err)
	}
	if err := authorize(tlsConfig, *clients); err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := serve(ctx, *listen, *upstream, tlsConfig); err != nil {
		log.Fatal(err)
	}
}

// Require an explicit broker SAN in addition to chain and suite checks.
// Wildcards and common-name matching cannot expand the allowlist.
func authorize(config *tls.Config, names string) error {
	if config == nil || config.ClientAuth != tls.RequireAndVerifyClientCert || config.ClientCAs == nil || config.VerifyConnection == nil {
		return errors.New("a verified Quasar mTLS policy is required")
	}
	allow := map[string]bool{}
	for _, name := range strings.Split(names, ",") {
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "" || strings.ContainsAny(name, "*/: \\?#\t\r\n") {
			return errors.New("require explicit DNS names for broker identities")
		}
		allow[name] = true
	}
	check := config.VerifyConnection
	config.VerifyConnection = func(state tls.ConnectionState) error {
		if err := check(state); err != nil {
			return err
		}
		if len(state.VerifiedChains) > 0 && len(state.VerifiedChains[0]) > 0 {
			for _, san := range state.VerifiedChains[0][0].DNSNames {
				if allow[strings.ToLower(san)] {
					return nil
				}
			}
		}
		return errors.New("unauthorized PubSub broker identity")
	}
	return nil
}

// Kine's local listener has no TLS. Never resolve hostnames or proxy this
// hop to another host. Only the scoped gateway is reachable by brokers.
func localTarget(address string) (string, error) {
	addr, err := netip.ParseAddrPort(address)
	if err != nil || !addr.Addr().IsLoopback() || addr.Addr().Zone() != "" || addr.Port() == 0 {
		return "", errors.New("hanzod must be a loopback IP and port")
	}
	return addr.String(), nil
}

func serve(ctx context.Context, listen, upstream string, cfg *tls.Config) error {
	address, err := localTarget(upstream)
	if err != nil {
		return err
	}
	dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, err := grpc.DialContext(dialCtx, "passthrough:///"+address,
		grpc.WithNoProxy(), grpc.WithDisableRetry(), grpc.WithBlock(),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", address)
		}))
	if err != nil {
		return fmt.Errorf("local hanzod: %w", err)
	}
	defer conn.Close()
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	defer ln.Close()
	s := grpc.NewServer(grpc.Creds(credentials.NewTLS(cfg)), grpc.MaxRecvMsgSize(1<<20), grpc.MaxSendMsgSize(1<<20),
		grpc.MaxConcurrentStreams(128), grpc.ConnectionTimeout(5*time.Second))
	pb.RegisterKVServer(s, quasargateway.New(pb.NewKVClient(conn)))
	stop := context.AfterFunc(ctx, s.Stop)
	defer stop()
	log.Printf("serving scoped Quasar reads and transactions on %s", ln.Addr())
	if err := s.Serve(ln); err != nil && ctx.Err() == nil {
		return err
	}
	return nil
}
