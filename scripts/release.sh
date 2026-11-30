#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "$0")/.."
# Use the objects a Git push actually transfers and the repository's module graph.
export GIT_NO_REPLACE_OBJECTS=1 GOWORK=off GOFLAGS=-mod=readonly

fail() { printf 'Release stopped: %s\n' "$*" >&2; exit 1; }
release_make() { make GOWORK="$GOWORK" GOFLAGS="$GOFLAGS" "$@"; }

[[ $# == 1 ]] || fail 'expected check, initial, patch, minor, push, or verify'
mode=$1
case "$mode" in check|initial|patch|minor|push|verify) ;; *) fail 'unknown release operation' ;; esac

# An atomic push can qualify only a single destination. Use its address for
# every publisher-side read, including recovery with a separately set push URL.
release_remote=origin
if [[ "$mode" != verify ]]; then
    release_remote=$(git remote get-url --push --all origin) || fail 'cannot read the origin push destination'
    [[ -n "$release_remote" && "$release_remote" != *$'\n'* ]] || fail 'release requires exactly one origin push destination'
fi

check_index_visibility() {
    local hidden
    # Lowercase status marks assume-unchanged. S marks skip-worktree.
    hidden=$(git ls-files -v | awk '/^[a-zS] / { hidden = 1 } END { if (hidden) print "yes" }') ||
        fail 'cannot inspect the Git index'
    [[ -z "$hidden" ]] || fail 'release requires a full checkout without assume-unchanged or skip-worktree entries'
}

clean_tree() {
    local changes
    check_index_visibility
    changes=$(git status --porcelain --untracked-files=all) || fail 'cannot inspect worktree'
    [[ -z "$changes" ]] || fail 'working tree and index must be clean'
}

remote_tag() {
    git ls-remote --tags -- "$release_remote" "refs/tags/$1" "refs/tags/$1^{}"
}

check_module_graph() {
    local replacements
    replacements=$(go list -mod=readonly -m -f '{{if .Replace}}{{.Path}}{{end}}' all) ||
        fail 'resolve and record the released module dependencies before release'
    [[ -z "${replacements//[[:space:]]/}" ]] || fail 'module replacements are not permitted in a release'
    go mod verify
}

check_release_tag() {
    local commit=$1 refs=$2 expected_object=${3:-} direct peeled
    direct=$(awk -v ref="refs/tags/$tag" '$2 == ref {print $1}' <<< "$refs")
    peeled=$(awk -v ref="refs/tags/$tag^{}" '$2 == ref {print $1}' <<< "$refs")
    [[ -n "$direct" && "$peeled" == "$commit" ]] || fail "$tag is missing, lightweight, or points to a different commit"
    [[ -z "$expected_object" || "$direct" == "$expected_object" ]] || fail "$tag differs from the prepared annotated tag object"
}

read_origin_main() {
    local advertised
    advertised=$(git ls-remote --exit-code --refs -- "$release_remote" refs/heads/main) ||
        fail 'cannot read origin/main'
    remote_main=$(awk '$2 == "refs/heads/main" {print $1}' <<< "$advertised")
    if ! git cat-file -e "$remote_main^{commit}" 2>/dev/null; then
        git fetch --no-tags --no-recurse-submodules --no-write-fetch-head --refmap= -- "$release_remote" refs/heads/main
        git cat-file -e "$remote_main^{commit}" || fail 'origin/main changed during the fetch'
    fi
}

require_fast_forward() {
    git merge-base --is-ancestor "$remote_main" "$head" || fail 'main is behind or diverged from origin/main'
}

clean_tree
version=$(release_make --no-print-directory version-check) || fail 'VERSION is invalid'
tag="v$version"
version_tag='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'

if [[ "$mode" == verify ]]; then
    [[ "${GITHUB_REF_TYPE:-}" == tag && "${GITHUB_REF_NAME:-}" == "$tag" ]] ||
        fail "release event must select $tag"
    commit=$(git rev-parse HEAD)
    [[ "$commit" == "${GITHUB_SHA:-}" ]] || fail 'checked-out commit differs from the workflow commit'
    refs=$(remote_tag "$tag")
    check_release_tag "$commit" "$refs"
    read_origin_main
    git merge-base --is-ancestor "$commit" "$remote_main" || fail "$tag is outside origin/main"
    check_module_graph
    git diff --quiet HEAD -- go.mod go.sum || fail 'module manifests differ from the tagged commit'
    # Checkout can leave the local event tag pointing directly to the commit.
    # Restore only the remote annotation that GoReleaser needs for this release.
    tag_ref="refs/tags/$tag"
    remote_object=$(awk -v ref="$tag_ref" '$2 == ref {print $1}' <<< "$refs")
    if [[ "$(git rev-parse --verify --quiet "$tag_ref^{tag}" || true)" != "$remote_object" ]]; then
        git fetch --no-tags --no-recurse-submodules --no-write-fetch-head --refmap= -- \
            "$release_remote" "+$tag_ref:$tag_ref"
    fi
    [[ "$(git rev-parse --verify --quiet "$tag_ref^{tag}")" == "$remote_object" ]] ||
        fail "$tag annotation changed during verification"
    printf 'Verified %s at %s\n' "$tag" "$commit"
    exit 0
fi

branch=$(git symbolic-ref --quiet --short HEAD) || fail 'detached HEAD'
[[ "$branch" == main ]] || fail 'releases require main'

scratch=
if [[ "$mode" != check ]]; then
    lock=$(git rev-parse --git-path dynamodb-release.lock)
    mkdir "$lock" 2>/dev/null || fail "another release holds $lock"
    cleanup() {
        if [[ -n "$scratch" ]]; then
            unlink "$scratch"
        fi
        rmdir "$lock"
    }
    trap cleanup EXIT
fi

clean_tree
[[ "$(release_make --no-print-directory version-check)" == "$version" ]] ||
    fail 'VERSION changed before release preflight'

head=$(git rev-parse HEAD)
for state in MERGE_HEAD CHERRY_PICK_HEAD REVERT_HEAD rebase-apply rebase-merge sequencer; do
    [[ ! -e "$(git rev-parse --git-path "$state")" ]] || fail 'finish the in-progress Git operation first'
done
read_origin_main
if [[ "$mode" != push ]]; then
    require_fast_forward
fi
check_module_graph
clean_tree
[[ "$(git rev-parse HEAD)" == "$head" ]] || fail 'HEAD changed during release preflight'
if [[ "$mode" == check ]]; then
    printf 'Release preflight passed for %s\n' "$tag"
    exit 0
fi

tag_ref="refs/tags/$tag"
tag_already_exists=false
if [[ "$mode" == push ]]; then
    tag_object=$(git rev-parse --verify --quiet "$tag_ref^{tag}") || fail "no prepared annotated tag $tag"
    [[ "$(git rev-parse "$tag_object^{commit}")" == "$head" ]] || fail "$tag does not identify HEAD"
    refs=$(remote_tag "$tag")
    if [[ -n "$refs" ]]; then
        check_release_tag "$head" "$refs" "$tag_object"
        if git merge-base --is-ancestor "$head" "$remote_main"; then
            printf '%s is already published to origin\n' "$tag"
            exit 0
        fi
        tag_already_exists=true
    fi
    require_fast_forward
else
    tags=$(git ls-remote --refs --sort=-version:refname --tags -- "$release_remote" 'refs/tags/v*')
    latest=
    while read -r _ ref; do
        candidate=${ref#refs/tags/}
        if [[ "$candidate" =~ $version_tag ]]; then
            latest=$candidate
            break
        fi
    done <<< "$tags"

    if [[ "$mode" == initial ]]; then
        [[ -z "$latest" ]] || fail 'origin already has a version tag'
    else
        [[ "$latest" == "$tag" ]] ||
            fail "VERSION must match the latest version on origin (found ${latest:-none})"
        prior_refs=$(remote_tag "$tag")
        prior_commit=$(awk -v ref="$tag_ref^{}" '$2 == ref {print $1}' <<< "$prior_refs")
        [[ -n "$prior_commit" ]] && git merge-base --is-ancestor "$prior_commit" "$head" ||
            fail "$tag must be annotated on origin and identify an ancestor of main"

        mkdir -p tmp
        scratch=$(mktemp tmp/release-version.XXXXXXXX)
        cp -- VERSION "$scratch"
        go tool versioned -source "$scratch" "-$mode" -silent
        next=$(go tool versioned -source "$scratch") || fail 'cannot compute next version'
        [[ "v$next" =~ $version_tag && "${next%%.*}" == "${version%%.*}" ]] ||
            fail 'versioned produced an invalid version'
        newest=$(printf '%s\n' "$next" "$version" | sort -t. -k1,1nr -k2,2nr -k3,3nr | head -1)
        [[ "$next" != "$version" && "$newest" == "$next" ]] || fail 'version did not increase'
        # versioned writes the version without a final newline.
        printf '%s\n' "$next" > "$scratch"
        tag="v$next"
        tag_ref="refs/tags/$tag"
    fi
    if git show-ref --verify --quiet "$tag_ref"; then
        fail "$tag already exists locally"
    fi
    refs=$(remote_tag "$tag")
    [[ -z "$refs" ]] || fail "$tag already exists on origin"
fi

if [[ "$mode" == patch || "$mode" == minor ]]; then
    cp -- "$scratch" VERSION
    # Restore only the version this invocation wrote. Leave any other edits
    # visible and let the maintainer inspect them before retrying.
    if ! release_make ci-check; then
        if [[ -f VERSION && ! -L VERSION ]] && cmp -s "$scratch" VERSION && git diff --cached --quiet -- VERSION; then
            printf '%s\n' "$version" > VERSION
        fi
        fail 'ci-check failed before commit or tag'
    fi
    [[ "$(git rev-parse HEAD)" == "$head" ]] || fail 'HEAD changed during validation'
    check_index_visibility
    git diff --cached --quiet || fail 'validation changed the index'
    git diff --quiet -- . ':(exclude)VERSION' || fail 'validation changed files outside VERSION'
    [[ -z "$(git ls-files --others --exclude-standard)" ]] || fail 'validation left untracked files'
    [[ "$(release_make --no-print-directory version-check)" == "$next" ]] ||
        fail 'VERSION changed during validation'
    git commit --only -m "ops: released $tag" -m "Before this commit: The module declared v$version.

After this commit: The module declares $tag.

Tests: make ci-check passed.

More info: This release advances the $mode version." -- VERSION
    release_commit=$(git rev-parse HEAD)
    [[ "$(git rev-parse "$release_commit^")" == "$head" ]] || fail 'release commit has an unexpected parent'
    [[ "$(git diff-tree --no-commit-id --name-only -r "$release_commit")" == VERSION ]] ||
        fail 'release commit changes files outside VERSION'
    git show "$release_commit:VERSION" | cmp -s "$scratch" - ||
        fail 'release commit does not contain the validated VERSION'
    head=$release_commit
    git tag -a "$tag" -m "$tag" "$head"
else
    release_make ci-check
    [[ "$(git rev-parse HEAD)" == "$head" ]] || fail 'HEAD changed during validation'
    clean_tree
    if [[ "$mode" == initial ]]; then
        git tag -a "$tag" -m "$tag" "$head"
    fi
fi

clean_tree
prepared_tag=$(git rev-parse --verify --quiet "$tag_ref^{tag}") || fail "no prepared annotated tag $tag"
[[ "$prepared_tag" == "${tag_object:-$prepared_tag}" ]] || fail 'release tag changed during validation'
[[ "$(git rev-parse "$prepared_tag^{commit}")" == "$head" && "$(git rev-parse HEAD)" == "$head" ]] ||
    fail 'release tag no longer matches the validated commit and HEAD'
# Pass immutable object IDs as sources so ref movement cannot swap in unchecked content.
if ! git push --atomic --no-follow-tags --recurse-submodules=no -- "$release_remote" "$head:refs/heads/main" "$prepared_tag:$tag_ref"; then
    fail "push did not acknowledge $tag. Inspect origin and use make release-push to reconcile."
fi
if [[ "$tag_already_exists" == true ]]; then
    printf 'origin/main now contains %s. Rerun the existing tag workflow in GitHub Actions.\n' "$tag"
else
    printf 'Pushed %s. GitHub Actions verifies the tag and publishes the release.\n' "$tag"
fi
