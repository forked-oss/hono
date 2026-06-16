# Application Security Findings

Commit scanned: `f10dee89ced5956b73c1cdc416d6bc0fd54d63b7`

## Active Findings

### 1. cache() middleware caches cookie-authenticated responses under URL-only keys (High)

- **Location:** `src/middleware/cache/index.ts`
- **Attacker:** Any client that can make the first cached GET to a URL
- **Controlled input:** GET request to a URL returning per-user data authenticated via session cookie
- **Attack path:** Middleware skips cache only when `Authorization` header is present, not when auth is cookie-based. Default cache key is `c.req.url` with no `Cookie` header. First request populates cache; subsequent users receive cached response for the same URL.
- **Impact:** Cross-user data leak when applications use `cache()` on cookie-authenticated routes.
- **Remediation:** Include session-identifying headers in cache key or skip caching when `Cookie` is present.

### 2. methodOverride() with csrf() JSON bypass reaches DELETE/PUT handlers (Medium)

- **Location:** `src/middleware/method-override/index.ts`
- **Attacker:** Malicious website visited by cookie-authenticated victim
- **Controlled input:** `POST /resource?_method=DELETE` with `Content-Type: application/json`
- **Attack path:** `csrf()` skips non-form content types. `methodOverride({ query: '_method' })` re-dispatches as DELETE via `app.fetch()` with victim cookies.
- **Impact:** CSRF against DELETE/PUT/PATCH routes that developers assumed were unreachable cross-site.
- **Remediation:** Apply CSRF checks to JSON requests or block method override for cross-origin requests.

### 3. csrf() middleware does not protect JSON mutating requests (Medium)

- **Location:** `src/middleware/csrf/index.ts`
- **Attacker:** Malicious site visited by cookie-authenticated victim
- **Controlled input:** Cross-origin POST with Content-Type application/json
- **Attack path:** `csrf()` only validates form content types; JSON requests skip checks.
- **Impact:** CSRF against JSON endpoints when developers rely on `csrf()` alone.

### 4. CORS middleware silently reflects any origin when credentials:true and origin:'*' are combined (Medium)

- **Location:** `src/middleware/cors/index.ts`
- **Attacker:** Remote attacker operating from any origin
- **Controlled input:** HTTP Origin request header
- **Attack path:** `cors({ credentials: true })` defaults origin to `*` and reflects requesting origin with `Access-Control-Allow-Credentials: true`.
- **Impact:** Authenticated API response disclosure from any attacker-controlled origin.

### 5. bodyLimit middleware trusts Content-Length without measuring request body (Medium)

- **Location:** `src/middleware/body-limit/index.ts`
- **Attacker:** Remote HTTP client sending mismatched Content-Length header and body stream
- **Controlled input:** Content-Length header smaller than actual request body when Transfer-Encoding is absent
- **Attack path:** `bodyLimit` returns `next()` after parsing Content-Length only; handler reads full stream so oversized bodies bypass configured maxSize.
- **Impact:** Denial of service and memory exhaustion against applications relying on bodyLimit for upload protection.
