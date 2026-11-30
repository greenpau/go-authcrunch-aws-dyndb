# Develop AuthCrunch DynamoDB backends

For table setup and application configuration, see the [user guide](USER_GUIDE.md).

## Local development and CI

Run the following from this repository. Go 1.26.0 is the module's minimum.
Use a patched Go compiler for deployment and race-enabled tests.

```sh
make version-check
make test-tools
make test-unit
```

### Test unreleased changes together

The released AuthCrunch v1.7.1 dependency provides the File Vault storage
contract. When changing it alongside this backend, use an ignored Go workspace.

```sh
mkdir -p tmp/file-vault
(
  cd tmp/file-vault
  GOWORK=off go work init ../.. ../../../go-authcrunch
)
export GOWORK="$PWD/tmp/file-vault/go.work"
make version-check test-tools test-unit
```

For an embedding application under development, add it to that workspace
with `go work use /path/to/application`. Before publishing the backend, update
its AuthCrunch pin and checksums and run the tests with `GOWORK=off` to validate
the released dependency.

### Test with DynamoDB Local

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
File Vault tests also use a signed S3 HTTP fixture for conditional writes,
checksums and object versions. Running the suite requires no AWS account.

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
Start DynamoDB Local with the test settings above. Run `make release-git-check`
to verify the branch, version, and module dependencies.

| Target | Effect |
| --- | --- |
| `make initial-release` | Publish the existing `VERSION` for the first release |
| `make release` | Validate and publish the next patch version |
| `make minor-release` | Validate and publish the next minor version |
| `make release-push` | Recheck a prepared release and retry its atomic push when needed |

Each release runs `make ci-check` before pushing `main` and its annotated
tag together. GitHub Actions repeats the test gate and verifies the exact
annotated tag before GoReleaser publishes release notes, a tagged source
archive, and its SHA-256 checksum. The tag is the version used by Go and
xcaddy.

Use `make test-release` to rehearse versioning, tagging, and push recovery
against disposable local repositories. Install GoReleaser v2.18.1 on
`PATH` to include the archive and checksum test. If a real push fails, compare
local and remote refs before retrying. `make release-push` reuses the exact prepared
tag and verifies its commit is on `origin/main`. If only the tag arrived, the
command validates and advances `origin/main`. Rerun the existing tag's Release
workflow after that repair or after a GitHub publication failure.
