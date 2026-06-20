# Application Security Review — hono

**Scanned commit:** `f10dee89ced5956b73c1cdc416d6bc0fd54d63b7`
**Review date:** 2026-06-19 (PST)

Validated medium, high, and critical findings with end-to-end attack paths.
This document is for maintainer triage; follow each project's security disclosure process before public discussion.

## 1. [HIGH] cache() middleware caches cookie-authenticated responses under URL-only keys

- **Location:** `src/middleware/cache/index.ts`
- **Attacker:** Any client that can make the first cached GET to a URL
- **Controlled input:** GET request to a URL returning per-user data authenticated via session cookie
- **Attack path:** Middleware skips cache only when Authorization header is present; default cache key is c.req.url with no Cookie header so first request populates cache shared across users
- **Impact:** Cross-user data leak when applications use cache() on cookie-authenticated routes

## 2. [MEDIUM] csrf() middleware does not protect JSON mutating requests

- **Location:** `src/middleware/csrf/index.ts`
- **Attacker:** Malicious site visited by cookie-authenticated victim
- **Controlled input:** Cross-origin POST with Content-Type application/json
- **Attack path:** csrf() only validates form content types; JSON requests skip checks
- **Impact:** CSRF against JSON endpoints when developers rely on csrf() alone

## 3. [MEDIUM] CORS middleware silently reflects any origin when credentials:true and origin:'*' are combined

- **Location:** `src/middleware/cors/index.ts`
- **Attacker:** Remote attacker operating from any origin
- **Controlled input:** HTTP Origin request header
- **Attack path:** cors({ credentials: true }) defaults origin to * and reflects requesting origin with Access-Control-Allow-Credentials true
- **Impact:** Authenticated API response disclosure from any attacker-controlled origin

## 4. [MEDIUM] bodyLimit middleware trusts Content-Length without measuring request body

- **Location:** `src/middleware/body-limit/index.ts`
- **Attacker:** Remote HTTP client that can send a mismatched Content-Length header and body stream
- **Controlled input:** Content-Length header smaller than the actual request body when Transfer-Encoding is absent
- **Attack path:** bodyLimit returns next() after parsing Content-Length only; handler reads the full stream so oversized bodies bypass the configured maxSize limit
- **Impact:** Denial of service and memory exhaustion against applications relying on bodyLimit for upload protection

## 5. [MEDIUM] methodOverride() with csrf() JSON bypass reaches DELETE/PUT handlers

- **Location:** `src/middleware/method-override/index.ts`
- **Attacker:** Malicious website visited by cookie-authenticated victim
- **Controlled input:** POST /resource?_method=DELETE with Content-Type application/json
- **Attack path:** csrf() skips non-form content types; methodOverride re-dispatches as DELETE via app.fetch with victim cookies
- **Impact:** CSRF against DELETE PUT PATCH routes that developers assumed were unreachable cross-site

## 6. [MEDIUM] timeout() middleware does not cancel handler enabling background resource exhaustion

- **Location:** `src/middleware/timeout/index.ts`
- **Attacker:** Any client hitting a route protected by timeout()
- **Controlled input:** Requests that trigger slow handlers such as long database queries or file reads
- **Attack path:** Promise.race rejects with 504 to the client when the timer fires but the next() handler promise is not aborted and continues running to completion
- **Impact:** Server-side CPU memory and connection exhaustion despite client-facing timeouts when applications rely on timeout() for resource protection

## 7. [MEDIUM] IP restriction bypass via spoofable platform adapter remote address headers

- **Location:** `src/adapter/cloudflare-workers/conninfo.ts`
- **Attacker:** Remote client when application uses platform getConnInfo adapter outside intended edge runtime
- **Controlled input:** CF-Connecting-IP X-Real-IP or equivalent client-supplied header matching allowlist entry
- **Attack path:** Platform adapters return raw request header as remote.address; ipRestriction allowMatcher trusts it without verifying platform stripped spoofed values on non-edge deployments
- **Impact:** Bypass of IP-based access control on admin or internal routes protected by ipRestriction middleware
