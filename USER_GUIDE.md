# AuthCrunch on DynamoDB

This module provides Go backends for AuthCrunch. Use the Go APIs in
an embedding application. For Caddyfile and native JSON configuration, build
Caddy with the [Caddy Security DynamoDB companion](https://github.com/greenpau/caddy-security-aws-dyndb).

| Backend | What it stores | AuthCrunch integration |
| --- | --- | --- |
| [`credentials`](credentials) | Revocable, realm-bound API keys and their subject, email and roles | `Gatekeeper.AddAuthenticators` with a policy selecting the API-key realm |
| [`identitystore`](identitystore) | Password accounts, roles, immutable IDs and credential versions | `Config.ExternalIdentityStores` and `ServerOptions.IdentityStores`, or direct `PortalParameters.IdentityStores` |
| [`ticket`](ticket) | Single-use application login requests, browser bindings and issued tickets | `Config.ExternalIdentityProviders` and `ServerOptions.IdentityProviders`, or direct `PortalParameters.IdentityProviders` |
| [`oauthlogin`](oauthlogin) | Upstream OAuth/OIDC login state, including browser binding, nonce and verifier | `ServerOptions.OAuthLoginStores` plus the OAuth provider's named `login_store` |
| [`secrets`](secrets) | Bound JSON records for private configuration values | Resolve the requested typed values before constructing or reloading the consumer |
| [`messaging`](messaging) | Durable outgoing messages and delivery leases | `messaging.Config.AddProvider` plus a caller-owned worker |
| [`registration`](registration) | Pending and spent email-confirmation enrollments | `Config.ExternalUserRegistries` and `ServerOptions.UserRegistries`, or `Portal.AddUserRegistry` |
| [`refreshstore`](refreshstore) | Refresh-token families, spent digests and generation state | `Config.ExternalRefreshStores` and `ServerOptions.RefreshStores`, or the standalone refresh engine |
| [`documentsstore`](documentsstore) | File Vault metadata in DynamoDB and encrypted chunks in private S3 | A named `ServerOptions.DocumentsFactories` entry, or `PortalParameters.DocumentsFactory` |

Upstream Caddy Security reserves its built-in ticket attachment wiring and its named SMTP delivery worker for
bundled modules. Use explicit Go root bindings for ticket attachment and a
DynamoDB delivery worker for outbox delivery. The [Caddy companion guide](https://github.com/greenpau/caddy-security-aws-dyndb/blob/main/USER_GUIDE.md)
covers the available Caddy integration.

## Create a table

Use a regular DynamoDB table in one AWS Region. Set the string partition key
to `pk` and the string sort key to `sk`. The plugins use the base table with
strongly consistent reads and transactional writes. Secondary indexes are
unnecessary. Replicated Global Tables are rejected. A provisioning identity
creates the table before applications start. The example uses on-demand
billing and deletion protection.

```sh
aws dynamodb create-table \
  --region us-east-1 \
  --table-name authcrunch-prod \
  --attribute-definitions AttributeName=pk,AttributeType=S AttributeName=sk,AttributeType=S \
  --key-schema AttributeName=pk,KeyType=HASH AttributeName=sk,KeyType=RANGE \
  --billing-mode PAY_PER_REQUEST \
  --deletion-protection-enabled

aws dynamodb wait table-exists --region us-east-1 --table-name authcrunch-prod
```

The same table can serve multiple plugin categories and instances. Each
deployment namespace separates record keys. Give replicas that should share
data the same table, namespace and backend configuration. Use separate tables
and IAM roles for workloads that need separate access to stored data.
Different namespaces inside a table do not independently restrict IAM access.

For physical cleanup of items with expiring records, optionally enable TTL on
`expires_at`. Plugins enforce expiry themselves and maintain their own capacity
and replay state. DynamoDB TTL is asynchronous. Keep TTL disabled on any other
attribute used by this module.

```sh
aws dynamodb update-time-to-live \
  --region us-east-1 \
  --table-name authcrunch-prod \
  --time-to-live-specification Enabled=true,AttributeName=expires_at
```

[Amazon DynamoDB TTL documentation](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/TTL.html)

## Grant application access

Assign the process an IAM role through the AWS SDK's default credential chain,
such as an EC2 instance role, ECS task role or web identity. For a developer
session, use an AWS profile with short-lived credentials. Keep AWS access keys
and SMTP passwords out of versioned configuration. Set `region` in plugin
configuration or supply it through `AWS_REGION` or an AWS profile. [AWS SDK for
Go configuration](https://docs.aws.amazon.com/sdk-for-go/v2/developer-guide/configure-gosdk.html)

The following policy grants the data plane used by the DynamoDB backends in the
specified table. Under a read-only secrets consumer role, use
`DescribeTable` and `GetItem` only. Grant provisioning or mutation permissions
to the processes that actually perform those operations. Replace the example
account, Region and table name.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "dynamodb:DescribeTable",
        "dynamodb:GetItem",
        "dynamodb:Query",
        "dynamodb:PutItem",
        "dynamodb:DeleteItem",
        "dynamodb:ConditionCheckItem"
      ],
      "Resource": "arn:aws:dynamodb:us-east-1:123456789012:table/authcrunch-prod"
    }
  ]
}
```

DynamoDB authorizes transaction operations through their underlying item
permissions. Table creation, deletion, backup, and TTL management belong to
separate provisioning permissions. [DynamoDB transaction IAM reference](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/transaction-apis-iam.html)

Secret record values, notification bodies, OAuth state and identity metadata
are sensitive data visible to authorized table readers. Use access-controlled
backups, and choose the table's encryption key to fit your deployment.
Restoring an earlier table can restore superseded account and credential state.
Before directing traffic to a restored table, reconcile identity and secret
changes and start fresh authentication state for obsolete API keys,
login transactions, and refresh families. [DynamoDB encryption at rest](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/encryption.howitworks.html)

## Configure a Go application

Import the backend packages your application uses and run `go mod tidy` to
resolve them. The File Vault backend uses the Documents factory contract in
AuthCrunch v1.7.1.

A shared connection configuration carries these settings.

| Go field | Parser directive | Meaning |
| --- | --- | --- |
| `Table` | `table` | Required table name |
| `Namespace` | `namespace` | Deployment scope. Default `authcrunch` |
| `Region` | `region` | Region override. Omit to use AWS SDK configuration |
| `Endpoint` | `endpoint` | Optional endpoint that serves DynamoDB requests directly. Use HTTPS or HTTP on a numeric loopback IP for local development |
| `Timeout` | `timeout` | Go duration. Default `5s`, allowed range `1ms` to `1m` |

Set the existing AWS table in `dynamo.Config` and pass it as the backend
configuration's `DynamoDB` field. A backend's `New` constructor validates the configuration and checks table readiness. Call `dynamo.Open` once
and use backends' `NewWithClient` constructors to share a connection to the same
table and namespace. Give writes and reads request contexts. Drain requests
before closing borrowed handles. The root server does not own handles created
by its embedding host.

Each backend ships a pure `parser` package for directives. Pass one setting per
string and quote a value containing spaces. Duplicate settings fail validation.
Use the constructor in the table below for each package's specific fields.

| Parser package | Constructor | Additional settings |
| --- | --- | --- |
| `credentials/parser` | `NewDynamoDBCredentialsConfigFromDirectives` | `name`, `realm` |
| `identitystore/parser` | `NewDynamoDBIdentityStoreConfigFromDirectives` | `name`, `realm` |
| `ticket/parser` | `NewDynamoDBTicketProviderConfigFromDirectives` | `name`, `realm`, `public_origin`, `issuer_url`, optional `base_path`, `cookie_name`, and `attach to local identity store <name>` |
| `oauthlogin/parser` | `NewDynamoDBOAuthLoginStoreConfigFromDirectives` | `name`, optional `capacity` |
| `secrets/parser` | `NewDynamoDBSecretsConfigFromDirectives` | `name`, `record` |
| `messaging/parser` | `NewDynamoDBMessagingConfigFromDirectives` | `name` |
| `registration/parser` | `NewDynamoDBRegistrationConfigFromDirectives` | `name`, `identity_store`, `realm`, `email_provider`, `public_origin`, optional `base_path` |
| `refreshstore/parser` | `NewDynamoDBRefreshStorageConfigFromDirectives` | `name`, optional `max_sessions`, `max_rotations` |
| `documentsstore/parser` | `NewDynamoDBDocumentsStoreConfigFromDirectives` | `name`, `s3_bucket`, optional `s3_prefix`, `s3_region`, `s3_timeout`, `s3_endpoint`, `s3_expected_bucket_owner` |

### File Vault with DynamoDB and S3

Create an AWS S3 general-purpose bucket with Block Public Access and private
ownership. Dedicate an object prefix to File Vault. Qualify the runtime role
in the bucket owner's AWS account for versioning checks. In the IAM policy,
use the bucket ARN for `s3:ListBucket` and `s3:GetBucketVersioning` and the
prefix ARN (`arn:aws:s3:::YOUR_BUCKET/YOUR_PREFIX/*`) for `s3:PutObject` and
`s3:GetObject`. For versioned or versioning-suspended buckets, also give the
runtime `s3:ListBucketVersions` on the bucket and `s3:GetObjectVersion` and
`s3:DeleteObjectVersion` on the prefix. If the bucket uses SSE-KMS, grant the
runtime `kms:GenerateDataKey` and `kms:Decrypt` on the encryption key.
If you enforce conditional writes in a bucket policy, allow both
`If-None-Match` for creation and `If-Match` for retirement.
[S3 IAM actions](https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-with-s3-policy-actions.html)

DynamoDB stores the vault ID, immutable account bindings, quotas, encrypted
manifests, key envelopes, access grants, and chunk checksums. S3 stores the
encrypted chunks. All access still goes through the authenticated File Vault
API. Use the same table, namespace, configured store name, portal, HTTPS
origin, mount, quota settings, and S3 location on each replica. Use a distinct
named store for each portal. The durable binding includes quota and upload
expiration settings, so changing them requires a coordinated migration. The
S3 region defaults to the SDK's region and the prefix to `authcrunch-documents`.
S3 calls default to `10s`; custom endpoints must support the S3 conditional
writes and checksum operations. Use trusted HTTPS, or numeric loopback HTTP
for local testing. Supply `ExpectedBucketOwner` for an AWS deployment.

Deleting a file or resetting a vault revokes access and releases quota in
DynamoDB immediately. A background worker processes expired uploads and
retirement jobs with bounded batches. In S3 it replaces the ciphertext with
a zero-byte marker and removes older ciphertext versions. The current marker
blocks delayed retries. Exempt this prefix from lifecycle expiration and
external mutation, including rules that remove live objects or current
retirement markers. Drain replicas before changing bucket versioning mode.
When enabling versioning for the first time, AWS recommends waiting 15 minutes
before resuming writes. [S3 versioning](https://docs.aws.amazon.com/AmazonS3/latest/userguide/Versioning.html)
Use a bucket without MFA Delete or retention rules that prevent cleanup.
Back up the table and bucket as one deployment. A restore must preserve the
matching portal binding, ciphertext versions and revocation state. To switch
an existing SQLite vault, first export files in the client, then set up and
import them into the new vault, including any sharing arrangements.

Set `API.DocumentsEnabled` on the portal and name the factory in its
`documents.Config`. Set the realm to one with transactional identity
revalidation, such as a local, SQLite, or DynamoDB identity store.

```go
vaultFactory, err := (documentsstore.Config{
    Name: "staff-vault",
    DynamoDB: dynamo.Config{Table: "authcrunch-prod", Region: "us-east-1"},
    S3: documentsstore.S3Config{
        Bucket: "example-private-vault",
        Region: "us-east-1",
        Prefix: "staff",
        ExpectedBucketOwner: "123456789012",
    },
}).Factory()
if err != nil {
    return err
}
if err := portal.ConfigureDocumentsAPI(&authn.DocumentsAPIConfig{
    Enabled: true,
    Storage: &documents.Config{
        Store: "staff-vault", PublicOrigin: "https://auth.example.com",
        BasePath: "/auth", Realms: []string{"staff"},
    },
}); err != nil {
    return err
}
options.DocumentsFactories = map[string]documents.Factory{"staff-vault": vaultFactory}
```

`portal` and `options` in this example are the existing portal configuration
and `authcrunch.ServerOptions`. The server opens the selected factory after
identity configuration is verified, and the portal owns the resulting handle.
Standalone portals can pass the same factory as `PortalParameters.DocumentsFactory`.

### Password identities and API keys

Open an identity store with `identitystore.New(ctx, &identitystore.Config{...})`
and provision accounts through `store.Create(ctx, account, password)`. Supply
the password through your trusted provisioning channel. Retain the returned
account metadata for administration. Use `SetPassword`, `DisableUser`,
`EnableUser`, `DeleteUser`, `OverwriteUserRoles` and `AddUserRoles` for
management. The store enforces unique username and email and retains up to
10,000 lifetime enrollments per configured store and realm, including
tombstones. It supports password authentication,
identity-bound profile reads and password changes, and current-account checks
used in token issuance. Passwords use bcrypt. Passkeys, TOTP, account credential
collections and attached external accounts are outside this password store's
capabilities.

For root composition, obtain the descriptor with `store.ExternalConfig()`,
append it to the root config's `ExternalIdentityStores`, and bind `store` by
its exact name in `ServerOptions.IdentityStores` before calling
`authcrunch.NewServerWithOptions`. Select that identity store in the portal.
The following helper starts an application-owned AuthCrunch server using a
previously prepared configuration containing a portal that selects `staff`.
Call the returned cleanup function after HTTP requests drain.

```go
package config

import (
	"context"

	"github.com/greenpau/go-authcrunch"
	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/identitystore"
	"github.com/greenpau/go-authcrunch/pkg/ids"
	"go.uber.org/zap"
)

func OpenStaffPortal(ctx context.Context, config *authcrunch.Config, logger *zap.Logger) (*authcrunch.Server, func(), error) {
	db := dynamo.Config{Table: "authcrunch-prod", Namespace: "production", Region: "us-east-1"}
	store, err := identitystore.New(ctx, &identitystore.Config{DynamoDB: db, Name: "staff", Realm: "staff"})
	if err != nil {
		return nil, nil, err
	}
	descriptor, err := store.ExternalConfig()
	if err != nil {
		_ = store.Close()
		return nil, nil, err
	}
	config.ExternalIdentityStores = append(config.ExternalIdentityStores, descriptor)
	srv, err := authcrunch.NewServerWithOptions(config, logger, authcrunch.ServerOptions{
		IdentityStores: map[string]ids.IdentityStore{"staff": store},
	})
	if err != nil {
		_ = store.Close()
		return nil, nil, err
	}
	return srv, func() {
		srv.Close()
		_ = store.Close()
	}, nil
}
```

For API keys, use `credentials.New`, then
`authenticator.Issue(ctx, subject, email, roles, expires)` and
`authenticator.Revoke(ctx, key)`. Set an expiry within 30 days. Deliver the key
once through a protected channel. The backend persists a digest and checks the
current record on each use. Revocation shares one configured DynamoDB timeout
across the lookup and conditional deletion. In the embedding host, attach the authenticator to
the gatekeeper before publishing and configure the policy to use its matching
name and API-key realm. This backend supplies API-key authentication only.

### Application-issued tickets and upstream OAuth

For a ticket provider, supply the portal's canonical HTTPS origin and the
trusted application's HTTPS issuer URL. For both addresses, omit the default
port `443` and use canonical host and port spelling. The portal base path defaults to
`/auth`. The login starts on `provider.CallbackURL()` and redirects to the
issuer with `request` and `callback`. The issuer independently authenticates
its user, then passes trusted `idp.LoginIdentity` claims and the request value
to `provider.Issue(ctx, request, identity)`. Return the browser to the known
callback with `state` set to the request and `ticket` set to the issued value.
The callback verifies the initiating browser cookie, consumes the ticket once,
and leaves principal and token issuance policy to AuthCrunch. Keep the ticket,
state and cookie out of logs. The pending request lasts five minutes, and a
ticket can be redeemed for up to two minutes within that request lifetime. The
provider holds up to 1,024 live requests per configured provider and realm.
Ticket issuance and redemption share one configured DynamoDB timeout across
their reads and writes. Any local attachment then uses the caller's deadline
and the ticket's remaining lifetime.

Obtain the provider descriptor from `ticket.Config.ExternalConfig()`, then
bind the initialized handle through `ServerOptions.IdentityProviders`. To opt
into a root-owned local account attachment in a Go host, set the provider's
attachment config and supply the matching
`ServerOptions.IdentityProviderAttachmentStores` entry. Serve real HTTPS
traffic at the configured portal origin and path.

For an upstream OAuth/OIDC provider, bind `oauthlogin.New` in
`ServerOptions.OAuthLoginStores` under the selected store name. Set the OAuth
provider's `login_store.name` and `login_store.namespace`; the latter
distinguishes deployments within the store. Callback claims and cancellation are
conditional and enforce the browser and callback binding. Each claim,
completion, and cancellation shares one configured DynamoDB timeout across its
reads and writes. The named store defaults to 10,000 live entries and accepts a capacity from 1 to 100,000.
Use the same capacity on connected replicas. A missing configured store
fails startup. This backend covers upstream login transactions. Downstream
OIDC provider sessions and upstream access-token storage have separate owners.

### Secret records

This example prepares a reader from a parser result. The application uses the
returned value in its own TLS, signing or other verified configuration.

```go
package config

import (
	"context"

	"github.com/greenpau/go-authcrunch-aws-dyndb/secrets"
	secretparser "github.com/greenpau/go-authcrunch-aws-dyndb/secrets/parser"
)

func LoadSigningKey(ctx context.Context) (string, error) {
	cfg, err := secretparser.NewDynamoDBSecretsConfigFromDirectives([]string{
		"name portal-signing",
		"table authcrunch-prod",
		"namespace production",
		"region us-east-1",
		"record portal-signing-v1",
	})
	if err != nil {
		return "", err
	}
	client, err := secrets.New(ctx, cfg)
	if err != nil {
		return "", err
	}
	defer client.Close()
	return client.GetString(ctx, "signing_key")
}
```

A trusted provisioning process calls `client.Put(ctx, values)` to replace the
entire record atomically, or `client.Delete(ctx)` to remove it. Use
`GetSecrets(ctx)` when related fields must share a snapshot. `GetSecret`
matches an exact top-level key. `GetString` requires a nonempty string. JSON
numbers read back as `json.Number`. Trusted Go provisioners that receive raw
JSON can call `secrets.DecodeRecord` before calling `Put`. It rejects duplicate
object keys and malformed Unicode escapes. Records are limited to 64 KiB and 128
top-level keys, with at most 1,024 bound records per namespace. A configured
`name` is a consumer alias. Two aliases with the same `record`, table and
namespace see the same data. Rebuild or reload the final consumer to apply
changes already present in DynamoDB. Initial provisioning in an empty
namespace requires `dynamodb:Query` to verify that a zero or missing quota
counter agrees with the stored records.

### Messaging and registration

Open the outbox with `messaging.New`, which checks queue metadata before
returning. When the shared counter is missing or zero, the outbox checks its
configured queue for pending work before treating it as empty. Attach it to
the AuthCrunch `messaging.Config` through `AddProvider(name, outbox)`. `Send` and
`SendContext` confirm acceptance into the queue. Named queues share a limit of
1,000 outstanding messages per namespace. Messages preserve recipient
addresses and AuthCrunch's quoted-printable HTML body. Supply transport
credentials separately.

Use `messaging.StartSMTPWorker(outbox, transport, credential, logger)`, where
`transport` is an AuthCrunch `*messaging.EmailProvider` and `credential` is
its matching in-memory `*credentials.GenericCredential`, or `nil` for a
passwordless transport. Use verified implicit TLS (`smtps`) for remote
delivery. Plain `smtp` is available for passwordless relays on numeric loopback
addresses. Set `BlindCarbonCopy` only for recipients trusted to read the full
notification, including any confirmation link or code. The worker sends blind
copies through the SMTP envelope and omits their addresses from the headers.
It preserves the literal subject and sender display name when MIME encoding
and folding headers.

The worker claims messages for one minute and bounds socket I/O and
acknowledgement within the lease. A caller-owned worker can also use `Claim`,
`Acknowledge` and `Release`. Acknowledgement requires the current lease.
The relay's final successful SMTP DATA response establishes acceptance. The
worker waits at most one second for the QUIT response before acknowledging.
SMTP acceptance followed by an interrupted acknowledgement can result in a
repeat delivery. Use `messaging.StartSMTPWorkerContext` to stop new claims
and interrupt SMTP when the application context is canceled. Call `Close`
on the worker before closing the outbox so an accepted message can finish its
bounded acknowledgement.

Create the email-confirmed workflow with
`registration.New(ctx, config, identityStore, outbox)`. Match the identity
store name and realm and the outbox's configured name to the workflow. An
outbox implementation reports its configured name as `AsMap()["name"]`.
Set the canonical HTTPS portal origin and mount. The registration
configuration's base path defaults to `/auth`. Bind the descriptor from
`workflow.ExternalConfig()` and the
workflow in the AuthCrunch root, then explicitly select it in the portal's
`UserRegistries`. Start mail delivery for confirmation emails. The workflow
expires pending confirmation after 45 minutes or five wrong-code attempts and
requires durable account creation before it returns success. New entries keep
the password verifier and confirmation-code digest in a separate item that
DynamoDB TTL can remove after expiry. Confirmation, cancellation, and attempt
exhaustion remove that item in the same transaction as the state change.
The 10,000 enrollment limit counts retained registration IDs, including IDs
whose proof item has expired. The workflow borrows its account store and outbox.
Close it before its dependencies.

Older pending records with inline proof remain readable. Upgrade all registration
runtimes sharing the same storage before accepting new signups so every runtime
can read the separate proof item.

### Managed and standalone refresh

Use `refreshstore.New` with a configured name and DynamoDB settings. The
`refreshstore.Config` sets `MaxSessions` and `MaxRotations`, with defaults of
10,000 sessions and 1,024 rotations. Both limits accept values from 1 to
100,000. Configure identical limits for replicas sharing a named store.
Obtain the descriptor from `refreshstore.Config.ExternalConfig()`, append it
to `Config.ExternalRefreshStores`, and supply the handle in
`ServerOptions.RefreshStores`. Set the portal's `refresh_tokens.store` to the
configured name. Root and standalone portal composition activate an immutable
generation. Application code using the standalone refresh engine directly
can pass the store to `tokenrefresh.NewManager` with its own policy, binding,
identity verifier and signer.

Refresh settings and generation records require explicit session counts.
Settings also require the retirement ledger, which can be empty. An occupied
scope with missing or incomplete settings fails to open. Restore settings,
generation records, families, and their indexes from the same backup.

Rotation checks the current family and retains spent digests while a family
can authorize refresh. A known spent credential for a matching binding
revokes that family and deletes its private payload. The spent digest retains
its original TTL and cannot authorize a new family. A generation change retires
previous views. Sharing DynamoDB alone does not share AuthCrunch runtime state
that coordinates portal generations, keys, and unrelated sessions. Configure compatible root
state and signing keys for replicas.

## Operate and troubleshoot

- **Startup failure**. Verify the table name, Region, `pk` and `sk` key
  types, table status and runtime IAM. Confirm the application can describe
  the table and perform its item operations.
- **Denied or expired**. Compare the configured store name, realm, deployment
  namespace, and canonical portal origin across consumers. Synchronize
  clocks on hosts that use the same backend.
- **Transient capacity metadata**. If startup fails after a partial table
  restore, verify that the capacity counter, records, and expiry indexes came
  from the same backup. Existing records and indexes prevent the plugin from
  recreating a missing counter. Revocation and redemption can also return
  unavailable when this metadata is missing. Verify that a revocation
  succeeded after restoring the matching records and indexes.
- **Uncertain write**. Treat `dynamo.ErrUncertain` as a possible commit.
  Reconcile through the relevant API or operator workflow. Blind retries
  of an issuance or enqueue can leave untracked credentials or duplicate
  work. An interrupted identity-bound check can leave an account write lock.
  After stopping and fencing all runtimes for that store, use the trusted
  `store.RecoverAbandonedLock(ctx, username, email)` operation for the exact
  affected account. Reconcile the prior operation before resuming traffic.
- **Migrating from SQLite**. Start with a provisioned DynamoDB table. The module
  has no SQLite import or format compatibility layer. Reprovision verified
  accounts and secret values, reissue active API keys, drain outgoing mail,
  and require login again for transient authentication state.

Exercise IAM, network timeouts, encryption key access and backup procedures
in your AWS deployment. See the [developer guide](DEVELOPER.md) for testing,
CI, and releases.
