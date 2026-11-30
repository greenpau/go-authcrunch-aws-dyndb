---
name: testing-and-ci
description: Run this module's unit, DynamoDB Local integration, TLS consumer, race and static validation for backend changes.
---

# Testing and CI

Run `make test-unit` with the pinned `go tool tested` runner. It unsets `DYNAMODB_TEST_ENDPOINT` and enforces weighted unit
statement coverage above 95%. Count every production Go package, including
adapters and command logic. The dedicated `internal/testdynamo` and
`internal/testunit` packages contain test fixtures and stay outside the
coverage denominator. A synthetic DynamoDB service response lets unit tests
exercise storage contracts without the DynamoDB Local process.

The synthetic service uses one SDK attempt so fault-injection tests observe
the scripted outcome. Exercise bulk refresh retirement against both the
fixture and DynamoDB Local. Exercise File Vault revision and quota handling
against DynamoDB Local and S3 conditional requests and checksums through the
SDK against a signed HTTP fixture. The Caddy companion tests both together
over a real portal TLS connection.

Run `make test-e2e` with a numeric loopback `DYNAMODB_TEST_ENDPOINT` and
synthetic AWS credentials `local` / `local`. It runs the full race-enabled
suite, including actual DynamoDB Local and TLS journeys. `make ci-check` adds
version validation, `make test-release`, and `go vet` before both test runs. The unit gate only
uses the unit profile.

CI checks `.goreleaser.yaml` with the pinned release executable. Use that
executable on `PATH` when running `make test-release` locally to exercise the
tagged source archive and its checksum in a disposable Git repository.

GitHub Actions uploads the two tested evidence bundles independently, including
coherent reports from failed tests or a missed coverage target. Find them
locally in `.coverage/unit` and `.coverage/e2e`. Start with `index.html`,
`summary.json`, or the authoritative `run.json`. Use synthetic credentials
and claims in all test fixtures because raw evidence and annotated source are
included.

When adding a feature, test pure configuration, ordinary operations, conflicts,
failure outcomes, and the relevant AuthCrunch public consumer. Exercise writes
with independent clients and verify at most one result for single-use proofs.
DynamoDB Local implements the AWS protocol and schema constraints. Add
fault-injection unit tests where the emulator cannot generate specific SDK
outcomes. Record which validations ran and any cloud or host scope they omit.

The local workflow and CI use a real DynamoDB Local process. Keep emulator
downloads and reports under ignored paths, and never point tests at an AWS
account. Use the [developer guide](../../../DEVELOPER.md) when changing
reproducible test or release instructions.
The CI readiness step retries signed loopback requests during container
startup and prints the container logs if the probe fails.
