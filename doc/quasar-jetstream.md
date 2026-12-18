# Qualifying clustered JetStream on Quasar

**Staging only. Production cutover remains unapproved.** Clustered brokers use
Quasar for metadata and replicated stream and consumer groups by default.
Missing configuration or an unavailable authoritative store blocks startup or
fences the affected group. There is no runtime Raft fallback. A standalone
broker or a single-replica stream cannot demonstrate replicated failover.

## Isolated deployment

Use a dedicated **Quasar-backed hanzod Kine quorum**. All endpoints must serve
the same durable, linearizable keyspace and support atomic revision comparisons.
Exclude the shared k3s datastore, plaintext listeners and standalone etcd.
The v3 client implements the wire protocol. Verify the actual backend and
quorum membership independently before testing.

Configure a new JetStream cluster with its own name, routes, authenticated
system account and empty per-broker store directories. Keep legacy brokers
and volumes isolated. Never roll a mixed cluster, reuse a legacy WAL, or
create or remove a `quasar-v1` marker by hand.

Example broker environment for a three-member staging cluster

```sh
export PUBSUB_QUASAR_MEMBERS=js-a,js-b,js-c
export PUBSUB_HA_ENDPOINTS=https://q1.example.test:2379,https://q2.example.test:2379,https://q3.example.test:2379
export PUBSUB_HA_STORE_TLS_CA=/run/secrets/quasar/ca.pem
export PUBSUB_HA_STORE_TLS_CERT=/run/secrets/quasar/client.pem
export PUBSUB_HA_STORE_TLS_KEY=/run/secrets/quasar/client.key
export PUBSUB_HA_STORE_REQUIRE_PQ=true
export PUBSUB_PQ_TLS_STRICT=true
export PUBSUB_QUASAR_KEY_FILE=/run/secrets/quasar/log.key
```

- List at least three distinct stable broker `server_name` values, including
  the local name, identically on every broker. Keep group placement fixed.
  Peer changes, scale-up and observer extension require a separate migration.
- Give each broker a client identity under the dedicated CA. Require mutual
  TLS 1.3 with HTTP/2, ML-KEM-1024, ML-DSA-65 leaves and ML-DSA-65/87 issuers.
  Check endpoint names against certificate SANs and enforce client identity
  at hanzod. Secure NATS client and route listeners separately.
- Mount the same protected **32 raw bytes** as the log key on every broker.
  Preserve the key with a separate, tested recovery path. Cold starts verify
  and replay full group history. Budget storage, I/O and recovery time for
  cumulative writes and orphaned staged chunks. Local snapshots do not
  compact this history. Never prune chunks or rotate the key in place.

## Restore and compare

1. Record expected accounts, streams, replica assignments and durables.
   Drain producers, consumers, outstanding acknowledgements and management
   changes. Check mirrors, sources and expiry policies for continued movement.
2. Take verified JetStream backups with consumer state. Preserve the source
   unchanged. Restore into the isolated target, wait for every replica to
   catch up and keep both sides quiescent. Recreating consumers from config
   alone loses their progress.
3. Run the read-only comparison from the repository root for each account.
   Grant only the default JetStream stream/consumer names and info requests,
   stream message reads and reply inbox access.

```sh
export PUBSUB_SOURCE_URL=tls://source.example.test:4222
export PUBSUB_TARGET_URL=tls://target.example.test:4222
export PUBSUB_SOURCE_CREDS=/run/secrets/source.creds
export PUBSUB_TARGET_CREDS=/run/secrets/target.creds
go run ./cmd/pubsub-compare -timeout 10s -require-durables
```

The timeout applies per request. The scan reads every retained message on
both sides. It checks sequences and holes, subjects, raw headers, bytes,
timestamps, stream and durable configuration, creation times, delivery and
acknowledgement floors, pending counts and redeliveries. It rejects empty
inventories, zero retained messages overall, active waits or push bindings,
and observed changes between opening and closing snapshots. Omit
`-require-durables` only for accounts known to have none.

A pass covers visible state only. Different server IDs and cluster names
cannot prove isolation. The scan cannot guarantee atomicity, compare hidden
pending sequence identities or establish ephemeral consumer parity. Verify
empty accounts separately and exercise pending redelivery on a disposable copy.

## Qualification and rollback

In staging, record the revision, inventory, comparison counts, acknowledged
sequences, replica lag and recovery time. Exercise broker loss, stale-writer
rejection, loss and restoration of hanzod quorum, and full cold restart.
Require one writer per group, no successful writes without quorum and no
missing acknowledged records. Recheck durable progress and holes against
the expected post-test state. Fixture tests alone cannot qualify hanzod.

**Stop on any discrepancy.** Return to the preserved source only while
drained and before the target accepts any new writes or consumer progress.
After divergence, fence traffic, perform a full reverse migration into a
fresh isolated destination and verify parity before restoring service.
Never reactivate the stale source directly.
