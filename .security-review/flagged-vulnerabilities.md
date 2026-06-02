# Application Security Review — hono

Scanned commit: `f10dee89ced5956b73c1cdc416d6bc0fd54d63b7`
Detected: 2026-06-02T05:08:41-07:00

Validated medium, high, and critical findings with end-to-end attack paths.

## 1. [MEDIUM] csrf() middleware does not protect JSON mutating requests

**Location:** `src/middleware/csrf/index.ts`

**Attacker:** Malicious site visited by cookie-authenticated victim

**Controlled input:** Cross-origin POST with Content-Type application/json

**Attack path:** csrf() only validates form content types; JSON requests skip checks

**Impact:** CSRF against JSON endpoints when developers rely on csrf() alone
