# Application Security Review

Automated security findings for **hono**.

- **Generated:** 2026-06-23 02:59 UTC
- **Active findings:** 7

## Summary

| Severity | Count |
|----------|------:|
| high | 1 |
| medium | 6 |

## Findings

### 1. cache() middleware caches cookie-authenticated responses under URL-only keys

- **Severity:** high
- **Status:** active
- **Location:** src/middleware/cache/index.ts
- **Commit:** f10dee89ced5956b73c1cdc416d6bc0fd54d63b7
- **Detected (PST):** 2026-06-15T19:34:51-07:00
- **Reported:** https://github.com/forked-oss/hono/pull/23
- **Attacker:** Any client that can make the first cached GET to a URL
- **Controlled input:** GET request to a URL returning per-user data authenticated via session cookie
- **Attack path:** Middleware skips cache only when Authorization header is present; default cache key is c.req.url with no Cookie header so first request populates cache shared across users
- **Impact:** Cross-user data leak when applications use cache() on cookie-authenticated routes

### 2. bodyLimit middleware trusts Content-Length without measuring request body

- **Severity:** medium
- **Status:** active
- **Location:** src/middleware/body-limit/index.ts
- **Commit:** f10dee89ced5956b73c1cdc416d6bc0fd54d63b7
- **Detected (PST):** 2026-06-14T19:20:00-07:00
- **Reported:** https://github.com/forked-oss/hono/pull/22
- **Attacker:** Remote HTTP client that can send a mismatched Content-Length header and body stream
- **Controlled input:** Content-Length header smaller than the actual request body when Transfer-Encoding is absent
- **Attack path:** bodyLimit returns next() after parsing Content-Length only; handler reads the full stream so oversized bodies bypass the configured maxSize limit
- **Impact:** Denial of service and memory exhaustion against applications relying on bodyLimit for upload protection

### 3. CORS middleware silently reflects any origin when credentials:true and origin:'*' are combined

- **Severity:** medium
- **Status:** active
- **Location:** src/middleware/cors/index.ts
- **Commit:** f10dee89ced5956b73c1cdc416d6bc0fd54d63b7
- **Detected (PST):** 2026-06-13T19:25:43-07:00
- **Reported:** https://github.com/forked-oss/hono/pull/21
- **Attacker:** Remote attacker operating from any origin
- **Controlled input:** HTTP Origin request header
- **Attack path:** cors({ credentials: true }) defaults origin to * and reflects requesting origin with Access-Control-Allow-Credentials true
- **Impact:** Authenticated API response disclosure from any attacker-controlled origin

### 4. csrf() middleware does not protect JSON mutating requests

- **Severity:** medium
- **Status:** active
- **Location:** src/middleware/csrf/index.ts
- **Commit:** f10dee89ced5956b73c1cdc416d6bc0fd54d63b7
- **Detected (PST):** 2026-06-01T00:12:00-07:00
- **Attacker:** Malicious site visited by cookie-authenticated victim
- **Controlled input:** Cross-origin POST with Content-Type application/json
- **Attack path:** csrf() only validates form content types; JSON requests skip checks
- **Impact:** CSRF against JSON endpoints when developers rely on csrf() alone

### 5. IP restriction bypass via spoofable platform adapter remote address headers

- **Severity:** medium
- **Status:** active
- **Location:** src/adapter/cloudflare-workers/conninfo.ts
- **Commit:** f10dee89ced5956b73c1cdc416d6bc0fd54d63b7
- **Detected (PST):** 2026-06-19T19:05:00-07:00
- **Reported:** https://github.com/forked-oss/hono/pull/27
- **Attacker:** Remote client when application uses platform getConnInfo adapter outside intended edge runtime
- **Controlled input:** CF-Connecting-IP X-Real-IP or equivalent client-supplied header matching allowlist entry
- **Attack path:** Platform adapters return raw request header as remote.address; ipRestriction allowMatcher trusts it without verifying platform stripped spoofed values on non-edge deployments
- **Impact:** Bypass of IP-based access control on admin or internal routes protected by ipRestriction middleware

### 6. methodOverride() with csrf() JSON bypass reaches DELETE/PUT handlers

- **Severity:** medium
- **Status:** active
- **Location:** src/middleware/method-override/index.ts
- **Commit:** f10dee89ced5956b73c1cdc416d6bc0fd54d63b7
- **Detected (PST):** 2026-06-15T19:34:51-07:00
- **Reported:** https://github.com/forked-oss/hono/pull/23
- **Attacker:** Malicious website visited by cookie-authenticated victim
- **Controlled input:** POST /resource?_method=DELETE with Content-Type application/json
- **Attack path:** csrf() skips non-form content types; methodOverride re-dispatches as DELETE via app.fetch with victim cookies
- **Impact:** CSRF against DELETE PUT PATCH routes that developers assumed were unreachable cross-site

### 7. timeout() middleware does not cancel handler enabling background resource exhaustion

- **Severity:** medium
- **Status:** active
- **Location:** src/middleware/timeout/index.ts
- **Commit:** f10dee89ced5956b73c1cdc416d6bc0fd54d63b7
- **Detected (PST):** 2026-06-18T19:01:42-07:00
- **Reported:** https://github.com/forked-oss/hono/pull/26
- **Attacker:** Any client hitting a route protected by timeout()
- **Controlled input:** Requests that trigger slow handlers such as long database queries or file reads
- **Attack path:** Promise.race rejects with 504 to the client when the timer fires but the next() handler promise is not aborted and continues running to completion
- **Impact:** Server-side CPU memory and connection exhaustion despite client-facing timeouts when applications rely on timeout() for resource protection
