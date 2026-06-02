# Application Security Review — hono

**Scanned commit:** `f10dee89ced5956b73c1cdc416d6bc0fd54d63b7`
**Review date:** 2026-06-02

## Summary

**1** validated finding(s) at medium severity or above.

### 1. [MEDIUM] csrf() middleware does not protect JSON mutating requests

**Location:** `src/middleware/csrf/index.ts`

**Attacker:** Malicious site visited by cookie-authenticated victim

**Controlled input:** Cross-origin POST with Content-Type application/json

**Attack path:** csrf() only validates form content types; JSON requests skip checks

**Impact:** CSRF against JSON endpoints when developers rely on csrf() alone

**Remediation:** Apply input validation and authorization at the trust boundary; use parameterized APIs and post-resolution permission checks where applicable.
