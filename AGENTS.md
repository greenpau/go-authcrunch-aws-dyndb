# Repository Guidelines

This module supplies AWS DynamoDB backends for AuthCrunch. Compiled Caddy
module registration and host composition live in the separate Caddy companion.

Use [skill-authoring](.codex/skills/skill-authoring/SKILL.md) to create, route, or validate repository skills.
Use [source-code-management](.codex/skills/source-code-management/SKILL.md) to write or review commit messages.
Use [plugin-development](.codex/skills/plugin-development/SKILL.md) to choose backend boundaries, implement storage, or verify AuthCrunch integration.
Use [coding-directives](.codex/skills/coding-directives/SKILL.md) to maintain public Go APIs, typed configuration, parsers, and security behavior.
Use [release-and-versioning](.codex/skills/release-and-versioning/SKILL.md) to validate module versions and coordinate a requested release.
Use [testing-and-ci](.codex/skills/testing-and-ci/SKILL.md) to validate changes locally and in CI.

The upstream source and engineering guidance are pinned to AuthCrunch
`v1.7.1` (commit `b458c95cc4a7f5d10228755b906ee0ae630b76a0`). Resolve any
linked upstream references in that repository and revision. Use [the user
guide](USER_GUIDE.md) for operator workflows and deployment. Use [the developer
guide](DEVELOPER.md) for local development, CI and release instructions.
