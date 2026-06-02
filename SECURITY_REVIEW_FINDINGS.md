# Application Security Review Findings

Scanned commit: `f10dee89ced5956b73c1cdc416d6bc0fd54d63b7`

## Medium: csrf() middleware does not protect JSON mutating requests

**Location:** `src/middleware/csrf/index.ts`

**Attacker:** Malicious site visited by cookie-authenticated victim.

**Controlled input:** Cross-origin POST with `Content-Type: application/json`.

**Attack path:** `csrf()` only validates form content types; JSON requests skip checks.

**Impact:** CSRF against JSON endpoints when developers rely on `csrf()` alone.

**Remediation:** Extend CSRF validation to JSON and other mutating content types, or document that SameSite cookies and custom headers are required for JSON endpoints.
