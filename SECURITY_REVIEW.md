# Application Security Review

**Commit:** `f10dee89ced5956b73c1cdc416d6bc0fd54d63b7`  
**Scan date:** 2026-06-10 (PST)

## Findings

### 1. [MEDIUM] csrf() middleware does not protect JSON mutating requests

**Location:** `src/middleware/csrf/index.ts`

| Field | Detail |
|-------|--------|
| Attacker | Malicious site visited by cookie-authenticated victim |
| Controlled input | Cross-origin POST with `Content-Type: application/json` |
| Attack path | `csrf()` only validates form content types; JSON requests skip checks |
| Impact | CSRF against JSON endpoints when developers rely on `csrf()` alone |

**Remediation:** Validate CSRF tokens (or use SameSite cookies plus custom headers) for JSON `Content-Type` requests.
