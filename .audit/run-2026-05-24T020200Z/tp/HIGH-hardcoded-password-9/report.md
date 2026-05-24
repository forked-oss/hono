# hardcoded-password

| Field | Value |
|-------|-------|
| Severity | HIGH |
| Repository | hono |
| Commit | f10dee89ced5956b73c1cdc416d6bc0fd54d63b7 |
| File | /agent/repos/hono/src/middleware/basic-auth/index.test.ts |
| Line | 325 |

## Summary

Pattern `password\s*=\s*["\x27][^"\x27]{8,}` matched in source.

## Status

True positive (heuristic pattern match — requires manual validation).
