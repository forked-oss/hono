# Application Security Review Findings

**Scanned commit:** `f10dee89ced5956b73c1cdc416d6bc0fd54d63b7`
**Review date:** 2026-06-01 (scheduled automation)

Validated medium, high, and critical issues with end-to-end attack paths.

## csrf() middleware does not protect JSON mutating requests

- **Severity:** medium
- **Location:** `src/middleware/csrf/index.ts`
- **Attacker:** Malicious site with cookie-authenticated victim
- **Controlled input:** Cross-origin POST application/json
- **Attack path:** JSON skips CSRF validation
- **Impact:** CSRF on JSON endpoints

## AWS Lambda getConnInfo trusts client X-Forwarded-For on ALB fallback path **[NEW THIS SCAN]**

- **Severity:** medium
- **Location:** `src/adapter/aws-lambda/conninfo.ts`
- **Attacker:** Remote HTTP client
- **Controlled input:** Spoofed X-Forwarded-For
- **Attack path:** Fallback parses client header when sourceIp missing
- **Impact:** ipRestriction bypass

## bodyLimit middleware trusts forged Content-Length without reading body **[NEW THIS SCAN]**

- **Severity:** medium
- **Location:** `src/middleware/body-limit/index.ts`
- **Attacker:** Remote HTTP client
- **Controlled input:** Small Content-Length large body
- **Attack path:** Fast path calls next without reading
- **Impact:** DoS despite body limit

