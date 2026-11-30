---
name: plugin-development
description: Apply AuthCrunch category contracts and public integration boundaries when developing this standalone DynamoDB backend module.
---

# Plugin Development

Follow the [upstream plugin architecture and category catalog](https://github.com/greenpau/go-authcrunch/blob/b458c95cc4a7f5d10228755b906ee0ae630b76a0/.codex/skills/plugin-development/SKILL.md).
Resolve its links at the same revision. Check the upstream package's public
interfaces and consumer tests for the selected category.

Use [dynamodb-backends](../dynamodb-backends/SKILL.md) to change DynamoDB schema, consistency, transaction semantics, or category persistence behavior.

The Go module exposes constructors and implements consumer-owned interfaces.
Host registration and configuration resolution belong to the separate Caddy
companion. Keep AuthCrunch and Caddy upstream checkouts read-only for backend
work unless a change explicitly includes an upstream integration contract. Use
the declared Go dependency for releases and an ignored Go workspace for
coordinated changes before compatible pins are available.

Preserve optional capabilities when returning interface values. Keep runtime
handles separate from normalized configurations and descriptors. The caller
owns the constructed backends and closes them after its consumers drain.
