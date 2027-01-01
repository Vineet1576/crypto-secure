# Supply Chain & Release Security

## Implemented in repository

- **CI workflow** (`.github/workflows/ci.yml`): install, npm audit (prod), typecheck, test, build, pack dry-run.
- **CodeQL** workflow (`.github/workflows/codeql.yml`).
- **Semgrep** workflow (`.github/workflows/semgrep.yml`).
- **Fuzz workflow** (`.github/workflows/fuzz.yml`).
- **E2E workflow** (`.github/workflows/e2e.yml`).
- **Release workflow** (`.github/workflows/release.yml`): build/test + SBOM/provenance publish path.
- **Dependabot** (`.github/dependabot.yml`) for npm and GitHub Actions updates.
- **Lockfile** committed (`package-lock.json`).

## Recommended release process

1. Run CI on clean commit (typecheck/tests/build/pack).
2. Review dependency updates and audit results.
3. Generate/verify SBOM artifact.
4. Create signed tag/release (requires maintainer signing setup/credentials).
5. Publish with provenance-enabled workflow (npm/GitHub OIDC/token setup as configured).

## Notes

- Full "enforced signing/provenance in production releases" depends on repository secrets/OIDC permissions and maintainer action.
- The in-repo controls and workflows are provided; release credentials are external.
