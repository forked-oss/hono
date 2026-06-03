# Application Security Review Findings

**Repository:** hono
**Commit:** `f10dee89ced5956b73c1cdc416d6bc0fd54d63b7`
**Branch:** `cursor/application-security-review-df00`
**Scan date:** 2026-06-03 (scheduled review)

Validated medium-or-higher findings with end-to-end attack paths.

## 1. [Medium] csrf() middleware does not protect JSON mutating requests

- **Location:** `src/middleware/csrf/index.ts`
- **Attacker:** Malicious site visited by cookie-authenticated victim
- **Controlled input:** Cross-origin POST with `Content-Type: application/json`
- **Attack path:** `csrf()` only validates form content types via `isRequestedByFormElementRe`; JSON requests skip origin/sec-fetch-site checks.
- **Impact:** CSRF against JSON endpoints when developers rely on `csrf()` alone.
- **Remediation:** Validate origin/sec-fetch-site for all non-safe methods regardless of content type, or document JSON exclusion prominently.
