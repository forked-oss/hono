# Application Security Review

Automated security findings for **hono**.

- **Generated:** 2026-06-26 02:00 UTC
- **Scanned commit:** `f10dee89ced5956b73c1cdc416d6bc0fd54d63b7`
- **Active findings:** 12

## Summary

| Severity | Count |
|----------|------:|
| high | 2 |
| medium | 10 |

## Findings

### 1. Path-prefix middleware bypass via encoded slash (%2F)

- **Severity:** high
- **Status:** active
- **Location:** src/utils/url.ts
- **Commit:** f10dee89ced5956b73c1cdc416d6bc0fd54d63b7
- **Detected (PST):** 2026-06-23T19:00:18-07:00
- **Reported:** https://github.com/forked-oss/hono/pull/30
- **Attacker:** Remote unauthenticated client
- **Controlled input:** Request path containing %2F such as /admin%2Fsecret.txt
- **Attack path:** getPath uses decodeURI leaving %2F encoded so prefix middleware does not match; param routes decodeURIComponent exposing protected subtree without auth
- **Impact:** Authorization bypass for prefix-guarded routes when catch-all or param routes exist below

### 2. cache() middleware caches cookie-authenticated responses under URL-only keys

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

### 4. IP restriction bypass via spoofable X-Forwarded-For in AWS Lambda adapter

- **Severity:** medium
- **Status:** active
- **Location:** src/adapter/aws-lambda/conninfo.ts
- **Commit:** f10dee89ced5956b73c1cdc416d6bc0fd54d63b7
- **Detected (PST):** 2026-06-23T19:00:18-07:00
- **Reported:** https://github.com/forked-oss/hono/pull/30
- **Attacker:** Client reaching Lambda without ALB header sanitization
- **Controlled input:** X-Forwarded-For header with attacker-controlled last entry
- **Attack path:** When API Gateway sourceIp absent adapter uses last XFF entry assuming ALB appended real IP
- **Impact:** IP restriction bypass against allowlists for admin or internal routes

### 5. IP restriction bypass via spoofable X-Real-IP in Vercel adapter

- **Severity:** medium
- **Status:** active
- **Location:** src/adapter/vercel/conninfo.ts
- **Commit:** f10dee89ced5956b73c1cdc416d6bc0fd54d63b7
- **Detected (PST):** 2026-06-23T19:00:18-07:00
- **Reported:** https://github.com/forked-oss/hono/pull/30
- **Attacker:** Remote client when application uses hono/vercel getConnInfo outside Vercel edge runtime
- **Controlled input:** X-Real-IP request header matching allowlist entry
- **Attack path:** getConnInfo returns raw x-real-ip header; ipRestriction trusts it as client address
- **Impact:** Bypass of IP-based access control on admin or internal routes

### 6. IP restriction bypass via spoofable platform adapter remote address headers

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

### 7. bodyLimit bypass via invalid or non-positive Content-Length

- **Severity:** medium
- **Status:** active
- **Location:** src/middleware/body-limit/index.ts
- **Commit:** f10dee89ced5956b73c1cdc416d6bc0fd54d63b7
- **Detected (PST):** 2026-06-23T19:00:18-07:00
- **Reported:** https://github.com/forked-oss/hono/pull/30
- **Attacker:** Remote client sending POST PUT or PATCH bodies
- **Controlled input:** Content-Length header that is non-numeric negative or zero with body exceeding maxSize
- **Attack path:** parseInt yields NaN or value <= maxSize so next() runs without measuring body; handler reads full stream
- **Impact:** Request-body size limit bypass enabling memory and CPU exhaustion

### 8. bodyLimit middleware trusts Content-Length without measuring request body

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

### 9. csrf() middleware does not protect JSON mutating requests

- **Severity:** medium
- **Status:** active
- **Location:** src/middleware/csrf/index.ts
- **Commit:** f10dee89ced5956b73c1cdc416d6bc0fd54d63b7
- **Detected (PST):** 2026-06-01T00:12:00-07:00
- **Attacker:** Malicious site visited by cookie-authenticated victim
- **Controlled input:** Cross-origin POST with Content-Type application/json
- **Attack path:** csrf() only validates form content types; JSON requests skip checks
- **Impact:** CSRF against JSON endpoints when developers rely on csrf() alone

### 10. methodOverride() with csrf() JSON bypass reaches DELETE/PUT handlers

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

### 11. serve-static rewriteRequestPath bypasses path traversal guard

- **Severity:** medium
- **Status:** active
- **Location:** src/middleware/serve-static/index.ts
- **Commit:** f10dee89ced5956b73c1cdc416d6bc0fd54d63b7
- **Detected (PST):** 2026-06-24T19:00:00-07:00
- **Attacker:** Remote unauthenticated HTTP client when application uses serve-static with rewriteRequestPath
- **Controlled input:** Request path that passes the pre-rewrite traversal regex but rewriteRequestPath returns a path containing .. segments
- **Attack path:** serve-static rejects .. in the raw request path before join, but rewriteRequestPath runs afterward and its return value is joined to root without a second traversal check
- **Impact:** Arbitrary file read outside the configured static root when developers use rewriteRequestPath for URL rewriting

### 12. timeout() middleware does not cancel handler enabling background resource exhaustion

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
