# Application Security Review

Automated security findings for **hono**.

- **Generated:** 2026-06-24 02:00 UTC
- **Active findings:** 11

## Summary

| Severity | Count |
|----------|------:|
| high | 2 |
| medium | 9 |

## Findings

### 1. Path-prefix middleware bypass via encoded slash (%2F)

- **Severity:** high
- **Status:** active
- **Location:** src/utils/url.ts
- **Commit:** f10dee89ced5956b73c1cdc416d6bc0fd54d63b7
- **Detected (PST):** 2026-06-23T19:00:18-07:00
- **Attacker:** Remote unauthenticated client
- **Controlled input:** Request path such as `/admin%2Fsecret.txt` or `/api/internal%2fresource`
- **Attack path:** `getPath()` uses `decodeURI()`, which leaves `%2F` encoded, so `/admin%2Fsecret` is one segment and does not match `/admin/*` middleware; broader catch-all routes match and `c.req.param()` uses `decodeURIComponent()`, turning `admin%2Fsecret` into `admin/secret`, so auth middleware never runs
- **Impact:** Authorization bypass for prefix-guarded routes (bearer auth, JWT, admin gates) when a catch-all or param route exists below
- **Remediation:** Normalize `%2F` consistently in routing and middleware path matching, or reject encoded slashes in paths used for access control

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

### 3. csrf() middleware does not protect JSON mutating requests

- **Severity:** medium
- **Status:** active
- **Location:** src/middleware/csrf/index.ts
- **Commit:** f10dee89ced5956b73c1cdc416d6bc0fd54d63b7
- **Detected (PST):** 2026-06-01T00:12:00-07:00
- **Attacker:** Malicious site visited by cookie-authenticated victim
- **Controlled input:** Cross-origin POST with Content-Type application/json
- **Attack path:** csrf() only validates form content types; JSON requests skip checks
- **Impact:** CSRF against JSON endpoints when developers rely on csrf() alone

### 4. CORS middleware silently reflects any origin when credentials:true and origin:'*' are combined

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

### 5. bodyLimit middleware trusts Content-Length without measuring request body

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

### 6. bodyLimit bypass via invalid or non-positive Content-Length

- **Severity:** medium
- **Status:** active
- **Location:** src/middleware/body-limit/index.ts
- **Commit:** f10dee89ced5956b73c1cdc416d6bc0fd54d63b7
- **Detected (PST):** 2026-06-23T19:00:18-07:00
- **Attacker:** Remote client sending POST/PUT/PATCH bodies
- **Controlled input:** Content-Length header that is non-numeric, negative, or zero while the body exceeds maxSize
- **Attack path:** When Content-Length is present without Transfer-Encoding, `parseInt` yields `NaN` or a value `<= maxSize`, so `next()` is called without buffering or measuring the body; handler reads the full stream
- **Impact:** Request-body size limit bypass enabling memory/CPU exhaustion (DoS)
- **Remediation:** Treat non-positive or non-numeric Content-Length as invalid and fall through to the buffered measurement path

### 7. methodOverride() with csrf() JSON bypass reaches DELETE/PUT handlers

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

### 8. timeout() middleware does not cancel handler enabling background resource exhaustion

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

### 9. IP restriction bypass via spoofable platform adapter remote address headers (Cloudflare Workers)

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

### 10. IP restriction bypass via spoofable X-Real-IP in Vercel adapter

- **Severity:** medium
- **Status:** active
- **Location:** src/adapter/vercel/conninfo.ts
- **Commit:** f10dee89ced5956b73c1cdc416d6bc0fd54d63b7
- **Detected (PST):** 2026-06-23T19:00:18-07:00
- **Attacker:** Remote client when application uses `getConnInfo` from `hono/vercel` outside the Vercel edge runtime
- **Controlled input:** `X-Real-IP` request header
- **Attack path:** `getConnInfo` returns `c.req.header('x-real-ip')` directly; `ipRestriction` trusts this value as the client address
- **Impact:** IP allowlist/denylist bypass on admin or internal routes
- **Remediation:** Document that this adapter requires platform header injection, or read client IP from Vercel-provided request context when available

### 11. IP restriction bypass via spoofable X-Forwarded-For in AWS Lambda adapter

- **Severity:** medium
- **Status:** active
- **Location:** src/adapter/aws-lambda/conninfo.ts
- **Commit:** f10dee89ced5956b73c1cdc416d6bc0fd54d63b7
- **Detected (PST):** 2026-06-23T19:00:18-07:00
- **Attacker:** Client reaching Lambda without ALB header sanitization, or able to set X-Forwarded-For
- **Controlled input:** X-Forwarded-For header (especially the last comma-separated entry)
- **Attack path:** When API Gateway sourceIp is absent, adapter uses the last X-Forwarded-For entry assuming ALB appends the real client IP; without ALB, attacker fully controls that value
- **Impact:** IP restriction bypass against allowlists (e.g. admin-only 127.0.0.1 / internal CIDR rules)
- **Remediation:** Prefer `requestContext.identity.sourceIp` / `http.sourceIp`; only trust X-Forwarded-For when deployed behind a known trusted proxy
