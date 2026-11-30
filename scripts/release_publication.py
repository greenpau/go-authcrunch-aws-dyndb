"""Classify the exact GitHub release before allowing GoReleaser to write."""

import json
import sys


def is_published(pages, project, tag):
    # GoReleaser finds existing drafts by title, so title collisions matter.
    matches = [
        release
        for page in pages
        for release in page
        if release["tag_name"] == tag or (release["draft"] and release["name"] == tag)
    ]
    if not matches:
        return False
    release = matches[0]
    if len(matches) != 1 or release["tag_name"] != tag or release["prerelease"]:
        raise ValueError(f"Conflicting release for {tag}")
    if release["draft"]:
        if release["name"] != tag:
            raise ValueError(f"Draft title must match {tag}")
        return False

    stem = f"{project}_{tag.removeprefix('v')}"
    expected = {f"{stem}_source.tar.gz", f"{stem}_SHA256SUMS"}
    uploaded = {
        asset["name"] for asset in release["assets"]
        if asset["state"] == "uploaded" and asset["size"] > 0
    }
    if missing := expected - uploaded:
        raise ValueError(f"Published release {tag} is missing {', '.join(sorted(missing))}")
    return True


if __name__ == "__main__":
    try:
        print("true" if is_published(json.load(sys.stdin), *sys.argv[1:]) else "false")
    except ValueError as error:
        sys.exit(str(error))
