# Application Security Review — Hono

**Scan commit:** `f10dee89ced5956b73c1cdc416d6bc0fd54d63b7`  
**Review date:** 2026-07-02 (PST)

## New in this review

### [MEDIUM] AWS Lambda ALB/Lattice adapter trusts client Host header for Request URL

- **Location:** `src/adapter/aws-lambda/handler.ts`
- **Attacker:** Remote client reaching Hono on Lambda behind ALB or VPC Lattice
- **Input:** `Host` header when `requestContext` lacks `domainName`
- **Path:** `ALBRequestContext` and `LatticeRequestContextV2` omit `domainName`; `getDomainName` falls back to client `Host`; `createRequest` builds `https://${host}${path}`
- **Impact:** Host-header poisoning for open redirects, password-reset poisoning, cache-key confusion
- **Remediation:** Derive host from trusted ALB/Lattice context fields; never trust raw `Host` on these event types

## Previously reported (active)

| Severity | Location | Title |
|----------|----------|-------|
| medium | src/middleware/csrf/index.ts | csrf() skips JSON mutating requests |
| medium | src/middleware/cors/index.ts | CORS reflects any origin with credentials |
| medium | src/middleware/body-limit/index.ts | bodyLimit trusts Content-Length |
| high | src/middleware/cache/index.ts | cache() shares cookie-auth responses |
| medium | src/middleware/method-override/index.ts | methodOverride + csrf JSON bypass |
| medium | src/middleware/timeout/index.ts | timeout() does not cancel handlers |
| medium | src/adapter/cloudflare-workers/conninfo.ts | IP restriction bypass via spoofable headers |
| high | src/utils/url.ts | Path-prefix bypass via %2F |
| medium | src/middleware/body-limit/index.ts | bodyLimit bypass via invalid Content-Length |
| medium | src/adapter/vercel/conninfo.ts | IP restriction bypass X-Real-IP |
| medium | src/adapter/aws-lambda/conninfo.ts | IP restriction bypass X-Forwarded-For |
| medium | src/middleware/serve-static/index.ts | serve-static rewriteRequestPath traversal |
| medium | src/middleware/etag/index.ts | ETag unbounded buffering DoS |
| medium | src/utils/jwt/jwt.ts | JWKS per-request fetch SSRF amplification |
