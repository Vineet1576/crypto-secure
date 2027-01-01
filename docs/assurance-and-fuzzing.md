# Assurance, Fuzzing & Edge-Case Testing

## Implemented in repository

- **Unit/integration tests**: `npm test` (Vitest).
- **Property/fuzz-style tests**: `tests/fuzz.spec.ts` (`npm run fuzz`).
- **Fuzz harness script**: `scripts/fuzz-harness.mjs`.
- **Golden/KAT vector**: `tests/fixtures/v3-golden-vector.json`.
- **Playwright e2e smoke**: `playwright.config.js`, `e2e/`, workflow `.github/workflows/e2e.yml`.
- **Fuzz workflow**: `.github/workflows/fuzz.yml`.
- **CI workflow**: `.github/workflows/ci.yml`.

## Coverage areas (current)

- envelope encrypt/decrypt
- replay/session controls
- strict version/downgrade rejection
- tenant isolation
- streaming round-trip and guards
- Edge Shield behavior
- hardening regressions (quotas/header limits/legacy migration guard)

## External (not in-repo)

- OSS-Fuzz / ClusterFuzz continuous coverage-guided infrastructure onboarding is external.
- This repo includes fuzz tests/scripts/workflows, but long-running managed fuzz infra must be configured outside the repository.
