# Security Review — 2026-06-30

Commit scanned: `f10dee89ced5956b73c1cdc416d6bc0fd54d63b7`

**Findings:** 13 (no new findings in this scan)

## Known findings

- **High:** Path-prefix middleware bypass via encoded slash (%2F)
- **High:** cache() middleware caches cookie-authenticated responses under URL-only keys
- **Medium:** CORS middleware silently reflects any origin when credentials:true and origin:'*' are combined
- **Medium:** ETag middleware unbounded response buffering enables DoS
- **Medium:** IP restriction bypass via spoofable X-Forwarded-For in AWS Lambda adapter
- **Medium:** IP restriction bypass via spoofable X-Real-IP in Vercel adapter
- **Medium:** IP restriction bypass via spoofable platform adapter remote address headers
- **Medium:** bodyLimit bypass via invalid or non-positive Content-Length
- **Medium:** bodyLimit middleware trusts Content-Length without measuring request body
- **Medium:** csrf() middleware does not protect JSON mutating requests
- **Medium:** methodOverride() with csrf() JSON bypass reaches DELETE/PUT handlers
- **Medium:** serve-static rewriteRequestPath bypasses path traversal guard
- **Medium:** timeout() middleware does not cancel handler enabling background resource exhaustion
