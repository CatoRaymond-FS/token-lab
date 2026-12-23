# token-lab

ESM Node.js AppSec lab for single-use password-reset and magic-link tokens backed by PostgreSQL (`pg.Pool`) with atomic consumption, SHA-256 digests, timing-safe checks, TTL expiry, and enumeration-safe Express routes.

## Security Controls
- **Digest-at-rest storage:** Tokens are generated with `crypto.randomBytes(32).toString("base64url")`; PostgreSQL stores only the `CHAR(64)` SHA-256 hex digest (`sql/001_auth_tokens.sql`).
- **Timing-safe verification:** `src/pgTokenStore.js` compares expected and stored digests using `crypto.timingSafeEqual` over equal-length buffers.
- **Purpose isolation:** Every token is scoped to `password-reset` or `magic-link`; cross-purpose redemption is rejected.
- **Revoke-on-issue:** Issuing a new active token for `(user_id, purpose)` revokes prior unused tokens inside a transaction.
- **Atomic single-use consumption:** `consume()` uses a conditional `UPDATE ... WHERE used_at IS NULL AND revoked_at IS NULL AND expires_at > NOW() RETURNING ...` so concurrent replays lose at the row-lock level.
- **Enumeration-safe routes:** `POST /auth/magic-link/request` returns `202 Accepted` for valid email shapes; `POST /auth/magic-link/verify` enforces single-use consumption and returns `401` on invalid, expired, replayed, or wrong-purpose tokens.

## Layout
- `sql/001_auth_tokens.sql` — PostgreSQL schema, `pgcrypto` extension, and partial indexes for active/expiry lookups.
- `src/pgTokenStore.js` — `PgTokenStore` (`issue`, `consume`) and `sha256Hex`.
- `src/magicLinkRoutes.js` — Express router for magic-link request and verification.
- `test/pgTokenStore.test.js` — `node:test` coverage for single-use consumption, replay blocking, purpose isolation, revoke-on-issue, and expiry.
- `test/magicLinkRoutes.test.js` — `node:test` integration tests for `202` request handling, `200` verification, replay `401`, and cross-purpose rejection.

## Verification
Run `node --test` from the repo root. All store and route tests should pass with exit code `0`.
