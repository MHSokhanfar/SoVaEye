# Developer Contribution Workflow

This guide supplements the root [`CONTRIBUTING.md`](../../CONTRIBUTING.md) with practical architectural conventions for pull requests in **SoVaEye**.

---

## Architectural Guidelines for Contributors

1. **Avoid Growing `server.ts` Inline:** Place domain logic, input validation, and SQLite queries inside focused modules under `src/ops/`, `src/scanners/`, `src/iam/`, `src/compliance/`, or `src/integrations/`, and keep `server.ts` routes thin (delegating cleanly to services).
2. **Decouple Pure Logic from React Components:** Put data transformations, formatting, deduplication, and serializers into pure TypeScript helpers under `src/utils/` or domain modules so they can be unit-tested in milliseconds via `tsx --test`.
3. **Preserve Honest Validation Labels:**
   - Never classify mock or unit-tested vendor adapters as `operational` or live-verified.
   - Always preserve `evidence_origin: simulation` across UI views and exported formats (`JSON`, `HTML`, `PDF`, `SARIF`, `CSV`, `Markdown`).
4. **Enforce Fail-Closed Security Defaults:**
   - Never log or serialize raw secrets, tokens, or filesystem paths in API responses.
   - Use `redactSecretsInString` / `redactSecretsDeep` on user-supplied notes and error messages.
   - Always set `Cache-Control: no-store` and `X-Content-Type-Options: nosniff` on sensitive endpoints and file downloads.
5. **Preserve Historical Release Artifacts:** Never modify or overwrite `release/sovaeye-1.0.0.*`, `release/v1.0.1-rc1/*`, or `release/v1.0.1-rc2/*`.

---

## Pull Request Lifecycle

1. Open or reference an accepted GitHub Issue (or start a Discussion for architectural changes).
2. Implement changes with matching unit/integration/security regression tests.
3. Run `npm run lint`, full `tsx --test`, and `npm run build` locally.
4. Complete the [Pull Request Template](../../.github/pull_request_template.md) honestly documenting security impact, migration version (if any), and test evidence.
5. Address reviewer feedback; maintainers squash-merge once all CI checks are green.
