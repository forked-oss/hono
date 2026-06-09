# Application Security Review Findings

Scanned commit: `f10dee89ced5956b73c1cdc416d6bc0fd54d63b7`

## Medium: csrf() middleware does not protect JSON mutating requests

- **Location:** `src/middleware/csrf/index.ts`
- **Attacker:** Malicious site visited by a cookie-authenticated victim
- **Controlled input:** Cross-origin POST with `Content-Type: application/json`
- **Attack path:** `csrf()` only validates form content types; JSON requests skip CSRF token checks
- **Impact:** CSRF against JSON endpoints when developers rely on `csrf()` alone for mutation protection
- **Remediation:** Extend CSRF validation to JSON requests or document that additional protection is required
