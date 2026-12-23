import assert from "node:assert/strict";
import { test } from "node:test";
import { PgTokenStore, sha256Hex } from "../src/pgTokenStore.js";

function createFakePool() {
  const rows = new Map(); // token_hash -> row

  const client = {
    async query(sql) {
      if (sql === "BEGIN" || sql === "COMMIT" || sql === "ROLLBACK") {
        return { rows: [] };
      }
      if (sql.includes("UPDATE auth_tokens") && sql.includes("SET revoked_at = NOW()")) {
        // Revoke active tokens matching user_id & purpose handled via pool.query fallback
        return { rows: [] };
      }
      if (sql.includes("INSERT INTO auth_tokens")) {
        return { rows: [] };
      }
      throw new Error(`Unexpected client query: ${sql}`);
    },
    release() {},
  };

  // Override client.query with bound state for issue()
  let activeClient = null;
  const makeClient = () => {
    let txRows = null;
    return {
      async query(sql, params = []) {
        if (sql === "BEGIN") {
          txRows = new Map(
            [...rows.entries()].map(([k, v]) => [k, { ...v }])
          );
          return { rows: [] };
        }
        if (sql.includes("SET revoked_at = NOW()")) {
          const [userId, purpose] = params;
          for (const row of txRows.values()) {
            if (
              row.user_id === userId &&
              row.purpose === purpose &&
              row.used_at === null &&
              row.revoked_at === null
            ) {
              row.revoked_at = new Date();
            }
          }
          return { rows: [] };
        }
        if (sql.includes("INSERT INTO auth_tokens")) {
          const [userId, purpose, tokenHash, expiresAtIso] = params;
          txRows.set(tokenHash, {
            id: `tok_${txRows.size + 1}`,
            user_id: userId,
            purpose,
            token_hash: tokenHash,
            expires_at: new Date(expiresAtIso),
            used_at: null,
            revoked_at: null,
          });
          return { rows: [] };
        }
        if (sql === "COMMIT") {
          rows.clear();
          for (const [k, v] of txRows.entries()) rows.set(k, v);
          txRows = null;
          return { rows: [] };
        }
        if (sql === "ROLLBACK") {
          txRows = null;
          return { rows: [] };
        }
        throw new Error(`Unexpected client query: ${sql}`);
      },
      release() {
        activeClient = null;
      },
    };
  };

  return {
    async connect() {
      activeClient = makeClient();
      return activeClient;
    },
    async query(sql, params = []) {
      if (sql.includes("UPDATE auth_tokens") && sql.includes("RETURNING")) {
        const [tokenHash, purpose] = params;
        const row = rows.get(tokenHash);
        if (!row) return { rows: [] };
        if (
          row.purpose !== purpose ||
          row.used_at !== null ||
          row.revoked_at !== null ||
          row.expires_at.getTime() <= Date.now()
        ) {
          return { rows: [] };
        }
        row.used_at = new Date();
        return { rows: [{ ...row }] };
      }
      throw new Error(`Unexpected pool query: ${sql}`);
    },
    _seedExpired(rawToken, purpose) {
      const h = sha256Hex(rawToken);
      rows.set(h, {
        id: "tok_expired",
        user_id: "user_1",
        purpose,
        token_hash: h,
        expires_at: new Date(Date.now() - 10_000),
        used_at: null,
        revoked_at: null,
      });
    },
  };
}

test("issues, consumes once, and rejects replay", async () => {
  const pool = createFakePool();
  const store = new PgTokenStore(pool);

  const { token } = await store.issue({
    userId: "user_1",
    purpose: "password-reset",
    ttlMs: 60_000,
  });

  const first = await store.consume({ rawToken: token, purpose: "password-reset" });
  assert.equal(first.userId, "user_1");
  assert.ok(first.usedAt instanceof Date);

  const replay = await store.consume({ rawToken: token, purpose: "password-reset" });
  assert.equal(replay, null);
});

test("enforces purpose isolation", async () => {
  const pool = createFakePool();
  const store = new PgTokenStore(pool);

  const { token } = await store.issue({
    userId: "user_1",
    purpose: "magic-link",
    ttlMs: 60_000,
  });

  const wrongPurpose = await store.consume({
    rawToken: token,
    purpose: "password-reset",
  });
  assert.equal(wrongPurpose, null);
});

test("revokes prior active token on re-issue", async () => {
  const pool = createFakePool();
  const store = new PgTokenStore(pool);

  const firstIssued = await store.issue({
    userId: "user_1",
    purpose: "password-reset",
    ttlMs: 60_000,
  });
  const secondIssued = await store.issue({
    userId: "user_1",
    purpose: "password-reset",
    ttlMs: 60_000,
  });

  assert.equal(
    await store.consume({ rawToken: firstIssued.token, purpose: "password-reset" }),
    null
  );
  const active = await store.consume({
    rawToken: secondIssued.token,
    purpose: "password-reset",
  });
  assert.equal(active.userId, "user_1");
});

test("rejects expired tokens and empty input", async () => {
  const pool = createFakePool();
  const store = new PgTokenStore(pool);

  pool._seedExpired("expired-raw-token", "magic-link");
  assert.equal(
    await store.consume({ rawToken: "expired-raw-token", purpose: "magic-link" }),
    null
  );
  assert.equal(
    await store.consume({ rawToken: "", purpose: "magic-link" }),
    null
  );
});
