---
name: release-and-versioning
description: Maintain the published module pins, compatibility verification, and release order for this AuthCrunch DynamoDB repository.
---

# Release and Versioning

The Go backend module uses Go module version tags. The backend and companion
have independent versions. Publish and verify a resolvable backend tag
before publishing a companion that requires it. Download that exact tag
without the development workspace, synchronize its Go module checksums, and
then run the companion's unit, DynamoDB Local, and compiled host checks.

`VERSION` is the module's planned semantic version. `make version-check`
reads it through the pinned `go tool versioned` and requires canonical
MAJOR.MINOR.PATCH with a newline. GitHub Actions validates matching version
tags and includes the version and workflow commit SHA in coverage artifact
names. Version validation does not edit files.

Use the `go.mod` pins as dependency authority. The stock host and AuthCrunch
versions are independent from the DynamoDB modules. Keep local workspace
overrides out of published module requirements. Validate the linked modules
with `go version -m` on the built Caddy executable. Publishing a tag or
pushing a commit requires an explicit release request.


## Release targets

| Target | Behavior |
| --- | --- |
| `make release-git-check` | Check `VERSION`, clean main, origin ancestry, and the released module graph |
| `make initial-release` | Publish the current `VERSION` after the full gate, when origin has no canonical version tag |
| `make release` | Use `versioned` to increment the patch version, validate, and publish |
| `make minor-release` | Use `versioned` to increment the minor version, reset the patch version, validate, and publish |
| `make release-push` | Reconcile a previously prepared tag after checking origin, then retry the exact atomic push if needed |

Publishing requires an explicit release request. All publishing targets make a
clean `main` preflight and run `make ci-check` with `GOWORK=off` and
`GOFLAGS=-mod=readonly` so local Go overrides cannot select other source.
Publication and recovery check the single effective push destination on `origin`.
Check index visibility before invoking the release gate. Assume-unchanged and
skip-worktree entries can hide differences between tested and committed source.
Inspect original Git objects during validation so a local replacement ref
cannot substitute a tree that the push will never transfer.
Start a DynamoDB Local service and use the documented synthetic credentials. Patch and
minor releases require the current `VERSION` to match the latest annotated
release on origin. Only their new version file is included in the release
commit. The first release tags the already committed initial `VERSION`.
The release script pushes the validated commit and annotated tag object to
their exact refs in one atomic update. A local ref move cannot substitute
different objects after validation.

If the candidate gate fails, the script restores only the version it wrote
when the file and index still match that invocation. Inspect any remaining
edits. If push did not acknowledge the release, inspect the local and remote
refs before running `make release-push`. The original tag and commit provide
the retry inputs. A completed push requires the exact annotated tag object
and its commit in `origin/main`. If origin received only the exact tag,
`make release-push` validates and fast-forwards main. Rerun the existing tag
workflow after reconciling a tag-only push.
The per-worktree lock prevents simultaneous release commands. If an
interrupted process left a stale lock, confirm it has exited before removing the
empty lock directory printed by the failure.

## Tag pipeline and qualification

The push-tag workflow calls the ordinary CI workflow with the event commit.
Release verification requires a clean checkout, the exact remote annotated
tag, matching `VERSION`, and ancestry from `origin/main`. Restore only the
runner's exact annotated tag when checkout left a lightweight local ref.
The reusable quality job checks the pinned GoReleaser configuration and
uploads unit and E2E evidence. A separate job rechecks the remote tag and
passes the event's exact tag to GoReleaser with job-scoped `contents: write`.

Use the same immutable GoReleaser action and binary version as AuthCrunch.
`.goreleaser.yaml` packages the tagged source, SHA-256 checksums, and Git
release notes. GoReleaser completes uploads before publishing its draft.
An exact draft can reuse its managed asset names after an interrupted run.
Skip publication on rerun only when the exact stable release already has both
uploaded assets. The Go module tag is available when Git accepts the push.

Run `make test-release` for disposable worktrees and bare Git remotes. The
initial-release fixture also qualifies the current repository `VERSION`. With
the pinned GoReleaser executable on `PATH`, the fixture checks the exact-tag
source archive and checksum without GitHub credentials. Keep the release tool
out of the module dependency graph. Run
`make ci-check` for that fixture suite plus vet, the unit gate, and DynamoDB
Local E2E tests. Use isolated module fixtures to qualify a pre-publication
dependency. Release tests do not connect to GitHub to publish anything.
