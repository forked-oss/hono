# Application Security Review — hono

**Scanned commit:** `f10dee89ced5956b73c1cdc416d6bc0fd54d63b7`
**Review date:** 2026-06-14 (PST)

Validated medium, high, and critical findings with end-to-end attack paths.
This document is for maintainer triage; follow each project's security disclosure process before public discussion.

## 1. [MEDIUM] csrf() middleware does not protect JSON mutating requests

- **Location:** `src/middleware/csrf/index.ts`
- **Attacker:** Malicious site visited by cookie-authenticated victim
- **Controlled input:** Cross-origin POST with `Content-Type: application/json`
- **Attack path:** `csrf()` only validates form content types; JSON requests skip checks
- **Impact:** CSRF against JSON endpoints when developers rely on `csrf()` alone

## 2. [MEDIUM] CORS middleware silently reflects any origin when credentials:true and origin:'*' are combined

- **Location:** `src/middleware/cors/index.ts`
- **Attacker:** Remote attacker operating from any origin
- **Controlled input:** HTTP `Origin` request header
- **Attack path:** `cors({ credentials: true })` uses default `origin: '*'`; the middleware detects the spec-illegal combination and reflects the requesting origin with `Access-Control-Allow-Credentials: true`, enabling credentialed cross-origin reads from any attacker page
- **Impact:** Authenticated API response disclosure and CSRF on JSON endpoints that return bodies to credentialed fetches

## 3. [MEDIUM] bodyLimit middleware trusts Content-Length without measuring request body

- **Location:** `src/middleware/body-limit/index.ts`
- **Attacker:** Remote HTTP client that can send a mismatched Content-Length header and body stream
- **Controlled input:** `Content-Length` header smaller than the actual request body when `Transfer-Encoding` is absent
- **Attack path:** `bodyLimit` returns `next()` after parsing `Content-Length` only; handler reads the full stream so oversized bodies bypass the configured `maxSize` limit
- **Impact:** Denial of service and memory exhaustion against applications relying on `bodyLimit` for upload protection

