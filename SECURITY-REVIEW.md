# Application Security Review

**Branch:** `cursor/application-security-review-8f44`  
**Commit:** `f10dee89ced5956b73c1cdc416d6bc0fd54d63b7`  
**Reviewed:** 2026-06-01

## Findings

### [MEDIUM] csrf() middleware does not protect JSON mutating requests

| Field | Detail |
|-------|--------|
| **Location** | `src/middleware/csrf/index.ts` |
| **Attacker** | Malicious site visited by a cookie-authenticated victim |
| **Controlled input** | Cross-origin POST with `Content-Type: application/json` |
| **Attack path** | `csrf()` only validates form content types; JSON requests skip token checks. |
| **Impact** | CSRF against JSON endpoints when developers rely on `csrf()` alone for protection. |
| **Remediation** | Validate CSRF tokens for JSON mutating requests or document that additional protection is required. |
