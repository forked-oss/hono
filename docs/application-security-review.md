# Application Security Review — hono

**Scanned commit:** `f10dee89ced5956b73c1cdc416d6bc0fd54d63b7`
**Review date:** 2026-06-11 (PST)

Validated medium, high, and critical findings with end-to-end attack paths.

## [MEDIUM] csrf() middleware does not protect JSON mutating requests

- **Location:** `src/middleware/csrf/index.ts`
- **Attacker:** Malicious site with cookie-authenticated victim
- **Controlled input:** Cross-origin POST application/json
- **Attack path:** csrf() only validates form content types
- **Impact:** CSRF against JSON endpoints
