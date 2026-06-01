# Application Security Review

**Branch:** `cursor/application-security-review-1c73`  
**Commit:** `f10dee89ced5956b73c1cdc416d6bc0fd54d63b7`  
**Scanned:** 2026-05-31T18:32:57-07:00 (America/Los_Angeles)

## Findings

### Medium: `csrf()` middleware does not protect JSON mutating requests

| Field | Detail |
|-------|--------|
| **Location** | `src/middleware/csrf/index.ts` |
| **Attacker** | Malicious site visited by a cookie-authenticated victim |
| **Controlled input** | Cross-origin POST with `Content-Type: application/json` |
| **Attack path** | `csrf()` validates form content types only; JSON requests skip origin/token checks. |
| **Impact** | CSRF against JSON endpoints when developers rely on `csrf()` alone. |
| **Remediation** | Validate `Origin`/`Sec-Fetch-Site` or require CSRF tokens for all state-changing methods regardless of content type. |
