---
name: coding-directives
description: Maintain this module's public Go APIs, typed config and parser contracts, secure errors, and application lifecycle.
---

# Coding Directives

Read the [AuthCrunch coding contracts](https://github.com/greenpau/go-authcrunch/blob/b458c95cc4a7f5d10228755b906ee0ae630b76a0/.codex/skills/coding-directives/SKILL.md)
at the pinned upstream revision. Apply applicable API, security, and test
conventions here. Use [configuration parsers](references/configuration-parsers.md)
for the local grammar and validation boundary.

## Repository scope

Write within this module for backend-only work. Use upstream and the companion
as consumer evidence. A task explicitly spanning the companion may change its
host integration in the requested order.

Export domain types and consumer-facing constructors. Use compile-time
interface guards. Wrap enough error classification for operators and callers to
differentiate denied, unavailable, conflict, and uncertain outcomes. Omit AWS
message text, private item metadata, secrets, and authentication evidence from
error strings and logs. Retain request cancellation and caller-owned resource
lifetime across factory boundaries.
