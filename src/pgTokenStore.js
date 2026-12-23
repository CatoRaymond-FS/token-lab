import crypto from "node:crypto";

export function sha256Hex(rawToken) {
  return crypto.createHash("sha256").update(rawToken, "utf8").digest("hex");
}

function timingSafeHexEqual(aHex, bHex) {
  const a = Buffer.from(aHex, "hex");
  const b = Buffer.from(bHex, "hex");
  if (a.length === 0 || a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

export class PgTokenStore {
  /** @param {import("pg").Pool} pool */
  constructor(pool) {
    this.pool = pool;
  }

  async issue({ userId, purpose, ttlMs }) {
    const rawToken = crypto.randomBytes(32).toString("base64url");
    const tokenHash = sha256Hex(rawToken);
    const expiresAt = new Date(Date.now() + ttlMs);

    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");

      await client.query(
        `UPDATE auth_tokens
            SET revoked_at = NOW()
          WHERE user_id = $1
            AND purpose = $2
            AND used_at IS NULL
            AND revoked_at IS NULL`,
        [userId, purpose]
      );

      await client.query(
        `INSERT INTO auth_tokens (user_id, purpose, token_hash, expires_at)
         VALUES ($1, $2, $3, $4)`,
        [userId, purpose, tokenHash, expiresAt.toISOString()]
      );

      await client.query("COMMIT");
      return { token: rawToken, expiresAt };
    } catch (err) {
      await client.query("ROLLBACK");
      throw err;
    } finally {
      client.release();
    }
  }

  async consume({ rawToken, purpose }) {
    if (typeof rawToken !== "string" || rawToken.length === 0) {
      return null;
    }

    const expectedHash = sha256Hex(rawToken);

    const { rows } = await this.pool.query(
      `UPDATE auth_tokens
          SET used_at = NOW()
        WHERE token_hash = $1
          AND purpose = $2
          AND used_at IS NULL
          AND revoked_at IS NULL
          AND expires_at > NOW()
      RETURNING id, user_id, purpose, token_hash, expires_at, used_at`,
      [expectedHash, purpose]
    );

    const row = rows[0];
    if (!row) return null;

    if (!timingSafeHexEqual(row.token_hash, expectedHash)) {
      return null;
    }

    return {
      id: row.id,
      userId: row.user_id,
      purpose: row.purpose,
      expiresAt: row.expires_at,
      usedAt: row.used_at,
    };
  }
}
