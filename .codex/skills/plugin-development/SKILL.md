---
name: plugin-development
description: Apply AuthCrunch category contracts and public integration boundaries when developing this standalone DynamoDB backend module.
---

# Plugin Development

Follow the [upstream plugin architecture and category catalog](https://github.com/greenpau/go-authcrunch/blob/65130696c48c1d1feeef5a5aa86e5933127c7cd1/.codex/skills/plugin-development/SKILL.md).
Resolve its links at the same revision. Check the upstream package's public
interfaces and consumer tests for the selected category.

Use [dynamodb-backends](../dynamodb-backends/SKILL.md) to change DynamoDB schema, consistency, transaction semantics, or category persistence behavior.

The Go module exposes constructors and implements consumer-owned interfaces.
Host registration and configuration resolution belong to the separate Caddy
companion. Keep AuthCrunch and Caddy upstream checkouts read-only for backend
work. Use the declared Go dependency pin for compilation and tests.

Preserve optional capabilities when returning interface values. Keep runtime
handles separate from normalized configurations and descriptors. The caller
owns the constructed backends and closes them after its consumers drain.
