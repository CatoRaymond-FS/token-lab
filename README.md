# token-lab

ESM Node.js AppSec lab for single-use password-reset and magic-link tokens alongside `secure-auth-ts`.

## Controls
- 32-byte `base64url` tokens; only SHA-256 digests are stored.
- Constant-time digest checks via `crypto.timingSafeEqual`.
- Purpose scoping (`password-reset`, `magic-link`), TTL expiry, prior-token revocation on re-issue, and single-use consumption.
- Enumeration-safe `POST /auth/request-reset` (`202 Accepted`) and `10kb` JSON body cap.

## Production Notes
- Back `TokenStore` with PostgreSQL (`pg.Pool`) using a conditional `UPDATE ... WHERE used_at IS NULL`.
- Revoke active sessions in `onResetPassword`.

## Test
npm test
