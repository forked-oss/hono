# Application Security Review — hono

**Scan date:** 2026-06-02 (Pacific)
**Commit:** `f10dee89ced5956b73c1cdc416d6bc0fd54d63b7`
**Branch:** `cursor/application-security-review-126f`

Validated medium, high, and critical findings with end-to-end attack paths.
This document is for maintainer tracking; follow each project's security disclosure process before public discussion.

## 1. [MEDIUM] csrf() middleware does not protect JSON mutating requests

- **Location:** `src/middleware/csrf/index.ts`
- **Impact:** CSRF against JSON endpoints when developers rely on csrf() alone

## Remediation priorities

Address high-severity items first. Each finding should be verified on the scanned commit before patch design.
