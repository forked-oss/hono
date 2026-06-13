# Application Security Review — hono

**Scanned commit:** `f10dee89ced5956b73c1cdc416d6bc0fd54d63b7`
**Review date:** 2026-06-12 (PST)

Validated medium, high, and critical findings with end-to-end attack paths.
This document is for maintainer triage; follow each project's security disclosure process before public discussion.

## 1. [MEDIUM] csrf() middleware does not protect JSON mutating requests

- **Location:** `src/middleware/csrf/index.ts`
- **Attacker:** Malicious site visited by cookie-authenticated victim
- **Controlled input:** Cross-origin POST with Content-Type application/json
- **Attack path:** csrf() only validates form content types; JSON requests skip checks
- **Impact:** CSRF against JSON endpoints when developers rely on csrf() alone
