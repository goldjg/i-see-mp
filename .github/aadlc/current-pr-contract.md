<!-- version: 1.0.0 -->

# Current PR Contract

## Goal

Remediate the verified dependency vulnerabilities and incompatible tooling peers
on the 2026-12-28 main baseline, and establish a repeatable CI validation gate.

## Approved scope

Compatible Fastify, MCP SDK and transitive security updates; Vitest coverage
and Vite plugin peer alignment; pinned supported Node/pnpm toolchain, frozen
lockfile and aligned Docker build/runtime; read-only PR and main CI; evidence
and documentation; minimal compatibility corrections for Zod 4 schemas and
TypeScript 6 Node type resolution revealed by the clean install, preservation
of fail-closed environment key validation, and Vite 8-compatible build chunking.

## Non-goals

No SDK v2 migration, blanket major upgrades, unrelated runtime feature changes,
production deployment, repository settings changes, publishing or merge.

## Architectural and security constraints

Preserve PRs #43 and #44 without weakening runtime policies. No new direct
runtime dependency. Resolve explicitly selected stdio references only at
connection time; reference values override literal env entries. Fail closed
with value-free errors for invalid names, NUL values, missing references and
Windows case collisions. Never persist resolved values; redact configured
values before inventory/evidence and diagnostics, and do not forward raw
child stderr. This is environment hygiene, not OS isolation.

CI must use the pull_request event, a read-only contents token, no persisted
checkout credentials, no user-controlled event interpolation and no secrets
or deployment steps.

## Files expected to change

Affected package manifests and shared lockfile, pnpm workspace configuration,
shared TypeScript settings, core schemas and focused schema regression tests,
web build configuration,
Dockerfile, README, screenshot helper toolchain reference, minimal CI workflow,
Dependabot workflow monitoring, dependency-security evidence and
this contract.

## Tests / validation

Frozen installation, audit before and after, typecheck, lint, tests including
synthetic transport/config/persistence/API regressions and coverage, build,
formatting of changed files, and diff review. Record unavailable checks
explicitly; do not equate a registry audit with proof of application safety.

## Stop conditions / escalation

Unexpected conflicting changes, substantial breaking runtime changes, a need
to broaden credential trust, introduce direct runtime dependencies or modify
repository settings/infrastructure. Report unresolved validation failures.

## Rollback

Revert this PR as a unit to restore the previous manifests, lockfile, toolchain
and CI configuration. Reverting also reintroduces the recorded vulnerabilities.

## Context reset notes

Isolated checkout from main at 583127f; feature branch and draft PR only.
