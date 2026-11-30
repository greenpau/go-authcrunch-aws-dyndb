---
name: dynamodb-backends
description: Maintain DynamoDB transaction, data layout, expiry, authorization and lifecycle guarantees across AuthCrunch backend categories.
---

# DynamoDB Backends

The table uses two string keys `pk` and `sk`. `dynamo.Client.Scope` separates
deployment namespace, category, and instance. The connector hashes the
partition components with unambiguous boundaries. Sort keys retain UTF-8 byte
ordering. Both point reads and base-table queries are strongly consistent.
Query cursors advance over sorted records and do not represent a snapshot.
DynamoDB requests stay on the endpoint selected by the SDK and connector.
Preserve the SDK's transport settings, including custom CA bundles and
timeouts, when enforcing the redirect policy.
Expose SDK request bodies to `net/http` through `io.ReadCloser`. Smithy can
close a fully sent body after receiving response headers, while Go still
checks for trailing request bytes. The ordinary `Read` path treats EOF at
that point as successful completion and allows the response to finish.

Write conditional transactions against the observed revision. An absent
revision is a create-if-absent condition. Preserve atomic index/count and
protected-state transitions. A transaction has one idempotency token for SDK
retries, and a later business operation requires its own reconciliation.
Treat ambiguous writes as uncertain, withholding credentials and any result
dependent on that commit. A later rejected SDK attempt cannot clear an earlier
uncertain attempt. A successful acknowledgement using the same token can.
Preserve uncertainty on HTTP server failures and request timeouts, including
responses whose body names a conditional rejection.
Evaluate changed evidence before retrying contention. When a confirmed
transaction cancellation omits structured reasons, classify it as contention
only if a strong read shows a stale precondition.

DynamoDB TTL is asynchronous cleanup. Only set `expires_at` on records whose
independent deletion is safe. Authorization enforces deadlines from stored
evidence. Expiry indexes must preserve counted admission even if TTL removes a
payload first. One AWS region is authoritative; avoid Global Tables and external
mutators. Coordinate backups and restores with AuthCrunch revocation history.
Transient record updates preserve the admitted lifetime and fence the read
of that lifetime with the observed record revision.
Transient deletion distinguishes missing metadata from an already-removed
record. A missing counter or a missing expiry index with the same live
revision returns unavailable. Re-read the record after a missing index to
recognize concurrent retirement or readmission.
Transient capacity metadata requires an explicit limit and count. Treat a
missing or zero count as empty only after checking for records and expiry
indexes. Recheck the counter if a peer may have initialized and admitted
records concurrently.

| Package | Contract to preserve |
| --- | --- |
| `credentials` | Digest-only API-key storage, realm and expiry check on every authorization |
| `documentsstore` | Immutable File Vault ownership, transactional quotas and access, verified S3 chunks and durable retirement |
| `identitystore` | Immutable account ID and credential revision, uniqueness indexes, password-only portal/profile proof and serialized refresh callbacks |
| `messaging` | FIFO claims, bounded capacity, expiring ownership leases and explicit acknowledgement after delivery |
| `oauthlogin` | Exact callback and browser binding, single claim, exact-claim completion and namespace isolation |
| `refreshstore` | Atomic token family changes, replay revocation, generation fencing and scope capacity |
| `registration` | Bounded immutable registration history, durable wrong-code attempts and idempotent account provisioning recovery |
| `secrets` | Bounded typed JSON, safe lookup metadata and explicit consumer reload for adoption |
| `ticket` | Trusted issuance and one browser-bound HTTPS callback, with attachment owned by the consumer |

Use [File Vault persistence](references/file-vault.md) to change the
DynamoDB/S3 boundary, uploads, key epochs, cleanup, or cross-service tests.

API-key revocation shares one configured DynamoDB timeout across the key
lookup and conditional deletion.

Identity lock recovery is an offline trusted operation. Fence previous account
runtimes first, then clear only the revision observed for the exact account.
If callback-lock acquisition has an uncertain outcome, cleanup removes only
its own lock or fences the exact unlocked revision it tried to acquire. A
strong read of the original unlocked revision leaves the acquisition unresolved.
Management retries keep the account UUID resolved by the initial lookup.
Registration validates the borrowed identity store and outbox names before
opening pending storage. The outbox identifies itself in `AsMap()["name"]`.
A new signup atomically creates its lifetime ledger entry and its proof item.
Only the proof item has TTL. A claim or attempt conditions its write on the
proof revision it verified. Terminal transitions conditionally delete the
proof while retaining the ID. A read that misses the proof rechecks the ledger
revision to recognize concurrent terminal transitions. A pending ledger with
no proof denies confirmation and remains cancellable. Keep readers compatible
with older inline records and upgrade shared runtimes before accepting new
signups.
Refresh terminal operations remove family payloads and expiry indexes in the
same transaction whenever the affected records fit the bound. Bulk replacements
record retirement atomically before bounded cleanup. Require explicit capacity
counts and the retirement ledger field. When settings are absent, check all
refresh state partitions before initializing a new scope. Keep digest evidence
fenced by family instance through absolute expiry. Retain the 64 KiB limit for issued
refresh session records and allow bounded growth of the mutable JSON fields on
rotation. OAuth claims, completion, and cancellation share a single configured
DynamoDB deadline across their reads and writes. Ticket issuance and redemption
apply the same rule. Ticket attachment has its own context bounded by the
consumed ticket's expiration and the active callback. Require browser-canonical HTTPS authorities
for the ticket origin and issuer so host binding and self-redirect checks agree
with the browser.
Outbox constructors check the shared queue metadata before returning a handle.
When the outbox counter is missing or zero, check the configured queue's own
partition for pending work before treating it as empty. Retry if the counter
revision changes while checking. Reject absent or null fields in an existing
outbox counter. In the secrets admission and deletion paths,
reject a present null counter. First-use secrets admission verifies that a
missing or zero counter agrees with an empty record partition, retrying if its
revision changed. Rejecting corrupt metadata must preserve prior work.
The mail worker validates TLS before launching. It uses verified SMTPS or an
unauthenticated numeric loopback relay and adds Bcc to the SMTP envelope only.
Preserve literal subjects and sender display names through MIME decoding and
fold long header fields. The final positive DATA response establishes
acceptance. Keep best-effort QUIT independently bounded so it cannot consume
the full delivery deadline. Use `StartSMTPWorkerContext` for a worker attached
to a host lifetime. Cancellation stops claims and SMTP I/O, while `Close`
joins any bounded acknowledgement for already accepted mail.
Use `secrets.DecodeRecord` for serialized input. It rejects duplicate object
keys at every level and unpaired Unicode surrogates. Stored objects pass the
same checks before their values are returned.

Use the [operator guide](../../../USER_GUIDE.md) for table setup and category
configuration. The scope owners should preserve published names and durable
payload semantics. SQLite files require an explicit migration and review of
credential lifecycle. AuthCrunch v1.7.1 opens File Vault through the
configured Documents backend factory.
