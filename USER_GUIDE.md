# AuthCrunch on DynamoDB

This module provides eight Go backends for AuthCrunch 1.6.0. Use the Go APIs in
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

AuthCrunch's File Vault currently opens a concrete SQLite store. Its portal APIs
have no external storage binding. Upstream Caddy Security also reserves its
built-in ticket attachment wiring and its named SMTP delivery worker for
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

The following policy grants the data plane used by all eight backends in the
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

From your application's module directory, point Go at a sibling checkout while
developing against unpublished source.

```sh
go mod edit -require=github.com/greenpau/go-authcrunch-aws-dyndb@v0.0.0
go mod edit -replace=github.com/greenpau/go-authcrunch-aws-dyndb=../go-authcrunch-aws-dyndb
# Add your imports before resolving dependencies.
go mod tidy
```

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

## Local development and CI

Run the following from this repository. Go 1.26.0 is the module's minimum.
Use a patched Go compiler for deployment and race-enabled tests.

```sh
make version-check
make test-tools
make test-unit
```

For the same DynamoDB Local version used by CI, run the official image on
loopback. The in-memory database is discarded when the container stops.
[Running DynamoDB Local](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/DynamoDBLocal.DownloadingAndRunning.html)

```sh
docker run --rm --name authcrunch-dynamodb-test \
  --publish 127.0.0.1:8000:8000 \
  amazon/dynamodb-local:3.3.2@sha256:6ada631ec7aa5fc83446855eb17233e3dad184fec47477e8140c6c569cfe0c86 \
  -jar DynamoDBLocal.jar -inMemory -sharedDb -disableTelemetry
```

In another terminal, use a numeric loopback endpoint and the fixed dummy
credentials expected by the test harness. It creates isolated disposable
tables and removes them at cleanup. Without `DYNAMODB_TEST_ENDPOINT`, the
DynamoDB Local tests skip.

```sh
env -u AWS_SESSION_TOKEN -u AWS_PROFILE \
  AWS_ACCESS_KEY_ID=local AWS_SECRET_ACCESS_KEY=local \
  DYNAMODB_TEST_ENDPOINT=http://127.0.0.1:8000 \
  make test-e2e
```

The end-to-end tests qualify application boundaries with DynamoDB Local.
Exercise IAM, network timeouts, encryption key access and backup procedures
in your AWS deployment.

`make test-unit` uses the pinned `tested` tool and requires weighted Go
statement coverage above 95% across production packages. It unsets
`DYNAMODB_TEST_ENDPOINT`, so the unit score excludes DynamoDB Local journeys.
`make test-e2e` runs the full suite with DynamoDB Local enabled and produces
its own coverage report. Test fixture helper packages are outside both
profiles. `make ci-check` runs version validation, release fixtures, vet, and
both suites.

Open `.coverage/unit/index.html` or `.coverage/e2e/index.html` for annotated
source coverage and test results. GitHub Actions uploads both reports with
raw coverage, JSON, and JUnit evidence for 14 days. The artifact names include
the module version read by `versioned` and the tested Git commit.


## Maintainer releases

Use a full, clean `main` checkout that contains `origin/main`. Clear any
`assume-unchanged` or `skip-worktree` entries before running release targets.
The release gate reads the original Git tree. If your local status looks clean
and the gate reports edits, check `git --no-replace-objects status --short`.
Start DynamoDB Local with the test settings above. Run `make release-git-check` to verify
the branch, version, and module dependencies.

| Target | Effect |
| --- | --- |
| `make initial-release` | Publish the existing `VERSION` for the first release |
| `make release` | Validate and publish the next patch version |
| `make minor-release` | Validate and publish the next minor version |
| `make release-push` | Recheck a prepared release and retry its atomic push when needed |

Each release runs `make ci-check` before pushing `main` and its annotated
tag together. GitHub Actions repeats the test gate and publishes a source
release with generated notes. The tag is the version used by Go and xcaddy.

Use `make test-release` to rehearse versioning, tagging, and push recovery
against disposable local repositories. If a real push fails, compare local
and remote refs before retrying. `make release-push` reuses the exact prepared
tag and verifies its commit is on `origin/main`. If only the tag arrived, the
command validates and advances `origin/main`. Rerun the existing tag's Release
workflow after that repair or after a GitHub publication failure.
