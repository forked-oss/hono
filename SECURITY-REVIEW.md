# Hono Security Review

Commit: `f10dee89ced5956b73c1cdc416d6bc0fd54d63b7`

## New findings (2026-07-01)

### Medium: JWKS middleware fetches remote URI on every token verification enabling SSRF amplification

- **Location:** `src/utils/jwt/jwt.ts`
- **Attacker:** Remote client sending requests with syntactically valid JWT headers to routes protected by `jwk({ jwks_uri: ... })`
- **Controlled input:** `Authorization` bearer token with valid base64 JSON header (`alg`, `kid`) but invalid signature
- **Attack path:** `verifyWithJwks` calls `fetch(options.jwks_uri)` on every verification attempt with no caching. Attacker points `jwks_uri` at internal URLs (via developer misconfiguration) or hammers a public JWKS endpoint to amplify outbound requests.
- **Impact:** SSRF probing of internal networks when `jwks_uri` targets internal hosts; per-request outbound amplification and JWKS-endpoint DoS without a valid token.
- **Remediation:** Cache JWKS responses with TTL; block private/link-local/metadata IP ranges for `jwks_uri` fetches.

## Previously reported findings

| Severity | Title |
|----------|-------|
| Medium | csrf() middleware does not protect JSON mutating requests |
| Medium | CORS middleware silently reflects any origin when credentials:true and origin:'*' |
| Medium | bodyLimit middleware trusts Content-Length without measuring request body |
| High | cache() middleware caches cookie-authenticated responses under URL-only keys |
| Medium | methodOverride() with csrf() JSON bypass reaches DELETE/PUT handlers |
| Medium | timeout() middleware does not cancel handler enabling background resource exhaustion |
| Medium | IP restriction bypass via spoofable platform adapter remote address headers |
| High | Path-prefix middleware bypass via encoded slash (%2F) |
| Medium | bodyLimit bypass via invalid or non-positive Content-Length |
| Medium | IP restriction bypass via spoofable X-Real-IP in Vercel adapter |
| Medium | IP restriction bypass via spoofable X-Forwarded-For in AWS Lambda adapter |
| Medium | serve-static rewriteRequestPath bypasses path traversal guard |
| Medium | ETag middleware unbounded response buffering enables DoS |
