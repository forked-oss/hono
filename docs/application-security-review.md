# Application Security Review

Commit: `f10dee89ced5956b73c1cdc416d6bc0fd54d63b7`  
Branch: `cursor/application-security-review-116d`

## Findings

### 1. [Medium] csrf() middleware does not protect JSON mutating requests

- **Location:** `src/middleware/csrf/index.ts`
- **Attacker:** Malicious site visited by a cookie-authenticated victim
- **Controlled input:** Cross-origin `POST` with `Content-Type: application/json`
- **Attack path:** `csrf()` only validates form content types; JSON requests skip checks.
- **Impact:** CSRF against JSON endpoints when developers rely on `csrf()` alone.
- **Remediation:** Validate CSRF tokens (or use SameSite cookies plus custom headers) for all state-changing methods regardless of content type.
