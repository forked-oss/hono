# Application Security Review (2026-06-01)

Commit: `f10dee89ced5956b73c1cdc416d6bc0fd54d63b7`

## Findings

### MEDIUM: csrf() middleware does not protect JSON mutating requests

| Field | Detail |
|-------|--------|
| **Location** | `src/middleware/csrf/index.ts` |
| **Attacker** | Malicious website visited by a victim with cookie-based session |
| **Controlled input** | Cross-origin `POST` with `Content-Type: application/json` |
| **Attack path** | `csrf()` only validates requests matching form content types (`isRequestedByFormElementRe`). `application/json` requests skip CSRF checks entirely. Tests expect cross-origin JSON to succeed (`index.test.ts:171-197`). |
| **Impact** | CSRF against JSON API endpoints when developers assume `csrf()` provides blanket protection |
| **Remediation** | Document that JSON requires separate CSRF strategy (custom header, double-submit cookie, or SameSite cookies); optionally extend middleware with opt-in JSON protection |
