# Application Security Review

Commit: `f10dee89ced5956b73c1cdc416d6bc0fd54d63b7`  
Branch: `cursor/application-security-review-7b43`

## Findings

### 1. [Medium] csrf() middleware does not protect JSON mutating requests

- **Location:** `src/middleware/csrf/index.ts`
- **Attacker:** Malicious site visited by cookie-authenticated victim
- **Controlled input:** Cross-origin POST with Content-Type application/json
- **Attack path:** csrf() only validates form content types
- **Impact:** CSRF against JSON endpoints
- **Remediation:** Validate Origin/Sec-Fetch or custom header for JSON
