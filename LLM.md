# Hanzo PubSub

## Overview

Hanzo PubSub (`hanzo.ai/pubsub`) is a NATS server fork with JetStream,
ZAP management, and optional zapdb storage. The broker ships without a
Raft engine. Upstream regression tests retain a test-only reference.

## Architecture

- NATS and JetStream clients use port 4222.
- ZAP management uses port 9222 and HTTP management uses port 9280.
- Replicated JetStream groups use one existing hanzod Quasar quorum through
  scoped mTLS gateways. Metadata probes read the broker's authoritative
  group. No separate validator listener, majority or lease is needed.
- The embedded standalone broker uses a local file store.

Follow [Quasar HA setup and qualification](doc/quasar-jetstream.md) for
deployment, failover, comparison and rollback. Never point a new broker
at a live Raft-backed directory.

## Security
- HTTP: bearer token auth (`PUBSUB_HTTP_TOKEN`), constant-time comparison
- ZAP mgmt: shared secret auth (`PUBSUB_ZAP_SECRET`), peer-allowlist on first message
- Quasar log payloads use AES-256-GCM and content-addressed immutable chunks.
- The gateway accepts current point reads and conditional writes in the PubSub namespace.
- HTTP body: capped at 1MB
- Health: minimal response without auth, full details with auth
- zapdb: AES encryption enforced for disk stores (key length validated: 16/24/32)
- Backups: 0o600 file permissions

## ZAP Opcodes

### Management (0x01-0x06, HMAC auth)
- 0x01: CreateStream
- 0x02: DeleteStream
- 0x03: ListStreams
- 0x04: Publish
- 0x05: GetStreamInfo
- 0x06: HealthCheck (unauthenticated)

### Quasar HA

0x11 reads the same metadata owner and epoch as the HA probes. Retired
submit, verify and rotate opcodes return errors. Use JetStream for writes.

## Environment variables

See [the cluster guide](doc/quasar-jetstream.md) for mTLS, fixed membership
and the shared data key. Set `PUBSUB_ZAP_SECRET` and `PUBSUB_HTTP_TOKEN`
for authenticated management. Optional zapdb uses `PUBSUB_STORE_ENABLED`
and `PUBSUB_STORE_DIR`.

## Build and test

```bash
go build ./...
go vet ./...
go test -race -tags quasar -run '^TestQuasar' ./server
go test . ./internal/... ./cmd/... ./quasarha/...
```
