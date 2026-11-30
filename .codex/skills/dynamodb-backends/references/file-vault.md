# File Vault persistence

`documentsstore.Config.Factory` opens one portal-owned `documents.Backend`.
The portal verifies browser session and identity evidence and binds the exact
account UUID and source before issuing any backend operation. Use the existing
AuthCrunch validators for key, manifest and envelope encodings. Preserve the
same config snapshot and persistent portal ID across replicas. Only open
fully verified DynamoDB and S3 resources before initializing the vault row.

Each logical metadata mutation advances the conditional vault revision. Bind
accounts, reserve and release quotas, publish upload state, and modify visibility
and grants under that revision. Verify it after bounded reads, including after
reading a chunk from S3. A reset retires the old key epoch and releases its
quota without deleting immutable source binding. A new registration can use
the same key fingerprint with a different epoch, so compare both authority
and generation. Required counters and boolean roles must be present in stored
records. Return unavailable on malformed state.

Stage an upload intent and its ciphertext checksum before writing any S3 bytes.
Use the unique intent key, conditional PutObject and verified SHA-256 to
reconcile a conflicting or uncertain response. Advance completion counters
once when the intent is confirmed. Never publish a chunk or finalize a file
after the owning epoch or allocation is retired. DynamoDB does not store
chunk payloads. Verify the recorded version, ciphertext length and checksum on
download. The authenticated list response contains summaries, and the
descriptor carries only the caller's envelope.

Retirement makes access and quota changes atomic in DynamoDB. A durable job
conditionally installs a current zero-byte S3 marker, then removes prior
ciphertext versions by exact key and explicit version. The marker blocks a
late writer. Preserve it across retries, restarts and bucket lifecycle changes.
`Sweep` is bounded and repeats after interruption. Close stops the portal's
worker and waits for its completion. DynamoDB TTL cannot retire vault metadata
independently. Use the [operator guide](../../../../USER_GUIDE.md) for bucket
permissions and deployment requirements.

Keep race-enabled tests for allocation, idempotent writes, uncertain commits,
quota release, key reset, grant revalidation after a blob read, and a delayed
S3 write losing to the fence. The SDK wire tests cover object versions, conditional
headers and checksums. The companion's Caddy TLS E2E uses DynamoDB Local and a
signed S3 fixture with version cleanup.
