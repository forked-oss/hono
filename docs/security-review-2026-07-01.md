# Security Review — 2026-07-01

Commit scanned: `f10dee89ced5956b73c1cdc416d6bc0fd54d63b7`

**Findings:** 13 (no new findings in this scan)

## All tracked findings

- **Medium:** csrf() middleware does not protect JSON mutating requests
- **Medium:** CORS middleware silently reflects any origin when credentials:true and origin:'*' are combined
- **Medium:** bodyLimit middleware trusts Content-Length without measuring request body
- **Medium:** cache() middleware caches cookie-authenticated responses under URL-only keys
- **Medium:** methodOverride() with csrf() JSON bypass reaches DELETE/PUT handlers
- **High:** timeout() middleware does not cancel handler enabling background resource exhaustion
- **Medium:** IP restriction bypass via spoofable platform adapter remote address headers
- **Medium:** Path-prefix middleware bypass via encoded slash (%2F)
- **Medium:** bodyLimit bypass via invalid or non-positive Content-Length
- **High:** IP restriction bypass via spoofable X-Real-IP in Vercel adapter
- **Medium:** IP restriction bypass via spoofable X-Forwarded-For in AWS Lambda adapter
- **High:** serve-static rewriteRequestPath bypasses path traversal guard
- **Medium:** ETag middleware unbounded response buffering enables DoS
