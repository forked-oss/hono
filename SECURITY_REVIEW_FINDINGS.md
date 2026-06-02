# Application Security Review Findings

Commit scanned: `f10dee89ced5956b73c1cdc416d6bc0fd54d63b7`

## 1. Medium: csrf() middleware does not protect JSON mutating requests

- Severity: Medium
- Primary location: `src/middleware/csrf/index.ts`
- Attacker: Malicious site visited by cookie-authenticated victim.
- Controlled input: Cross-origin POST with `Content-Type: application/json`.
- Attack path: `csrf()` only validates form content types; JSON requests skip CSRF token checks.
- Impact: CSRF against JSON endpoints when developers rely on `csrf()` alone for mutation protection.
- Remediation: Extend CSRF validation to JSON requests or document that additional protection is required for JSON APIs.
