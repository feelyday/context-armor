# Contributing to Context Armor

Thank you for helping make AI workspaces safer.

## Start here

1. Search existing issues and discussions.
2. For a new detector, describe the format, region, expected severity, and validation method.
3. Use synthetic examples only.
4. Keep the runtime dependency-free unless a proposal demonstrates a compelling security and maintenance benefit.

## Development

```bash
git clone https://github.com/feelyday/context-armor.git
cd context-armor
npm test
npm run lint
node bin/context-armor.js scan . --fail-on none
```

Node.js 20 or newer is required.

## Detection rule expectations

A new high- or critical-severity rule should include:

- a narrow pattern;
- semantic or checksum validation when the format permits it;
- positive tests;
- near-miss negative tests;
- redaction verification;
- a short explanation and appropriate tags.

Avoid generic high-entropy matching without context. Precision matters because noisy security tools get disabled.

## Pull requests

- Keep changes focused.
- Add tests for behavior changes.
- Update README or CHANGELOG when users will notice the change.
- Confirm `npm test`, `npm run lint`, and `npm pack --dry-run` pass.
- Never paste raw findings from a private workspace.

By contributing, you agree that your contribution is licensed under Apache-2.0.
