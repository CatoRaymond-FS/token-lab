import assert from "node:assert/strict";
import http from "node:http";
import { test } from "node:test";
import express from "express";
import { createMagicLinkRouter } from "../src/magicLinkRoutes.js";
import { PgTokenStore } from "../src/pgTokenStore.js";
import { sha256Hex } from "../src/pgTokenStore.js";

function createTestPool() {
  const rows = new Map();
  const makeClient = () => {
    let txRows = null;
    return {
      async query(sql, params = []) {
        if (sql === "BEGIN") {
          txRows = new Map([...rows.entries()].map(([k, v]) => [k, { ...v }]));
          return { rows: [] };
        }
        if (sql.includes("SET revoked_at = NOW()")) {
          const [userId, purpose] = params;
          for (const row of txRows.values()) {
            if (row.user_id === userId && row.purpose === purpose && !row.used_at && !row.revoked_at) {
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
      release() {},
    };
  };

  return {
    async connect() {
      return makeClient();
    },
    async query(sql, params = []) {
      if (sql.includes("UPDATE auth_tokens") && sql.includes("RETURNING")) {
        const [tokenHash, purpose] = params;
        const row = rows.get(tokenHash);
        if (!row || row.purpose !== purpose || row.used_at || row.revoked_at || row.expires_at <= new Date()) {
          return { rows: [] };
        }
        row.used_at = new Date();
        return { rows: [{ ...row }] };
      }
      throw new Error(`Unexpected pool query: ${sql}`);
    },
    _seedToken(rawToken, purpose) {
      const h = sha256Hex(rawToken);
      rows.set(h, {
        id: "tok_seeded",
        user_id: "user_reset",
        purpose,
        token_hash: h,
        expires_at: new Date(Date.now() + 60_000),
        used_at: null,
        revoked_at: null,
      });
    },
  };
}

async function startApp(pool) {
  const store = new PgTokenStore(pool);
  const delivered = [];
  const app = express();
  app.use(
    "/auth/magic-link",
    createMagicLinkRouter({
      tokenStore: store,
      onDeliverToken: (payload) => delivered.push(payload),
    })
  );
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    delivered,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

test("issues magic link, verifies once, and blocks replay", async () => {
  const pool = createTestPool();
  const srv = await startApp(pool);
  try {
    const reqRes = await fetch(`${srv.baseUrl}/auth/magic-link/request`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ email: "user@example.com", userId: "user_1" }),
    });
    assert.equal(reqRes.status, 202);
    assert.equal(srv.delivered.length, 1);

    const token = srv.delivered[0].token;
    const okRes = await fetch(`${srv.baseUrl}/auth/magic-link/verify`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ token }),
    });
    assert.equal(okRes.status, 200);
    const body = await okRes.json();
    assert.equal(body.userId, "user_1");

    const replayRes = await fetch(`${srv.baseUrl}/auth/magic-link/verify`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ token }),
    });
    assert.equal(replayRes.status, 401);
  } finally {
    await srv.close();
  }
});

test("rejects password-reset token on magic-link verify", async () => {
  const pool = createTestPool();
  pool._seedToken("reset-only-token", "password-reset");
  const srv = await startApp(pool);
  try {
    const res = await fetch(`${srv.baseUrl}/auth/magic-link/verify`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ token: "reset-only-token" }),
    });
    assert.equal(res.status, 401);
  } finally {
    await srv.close();
  }
});
