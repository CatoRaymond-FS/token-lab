import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import express from "express";
import { TokenStore } from "../src/tokenStore.js";
import { createResetRouter } from "../src/routes.js";

function startServer(router) {
  const app = express();
  app.use("/auth", router);
  const server = http.createServer(app);
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({ server, baseUrl: `http://127.0.0.1:${addr.port}` });
    });
  });
}

test("request-reset is enumeration-safe and consume-reset is single-use", async () => {
  const sent = [];
  const resets = [];
  const users = new Map([["alice@example.com", { id: "usr_alice", email: "alice@example.com" }]]);

  const router = createResetRouter({
    tokenStore: new TokenStore(),
    findUserByEmail: (email) => users.get(email) ?? null,
    onSendReset: (payload) => sent.push(payload),
    onResetPassword: (payload) => resets.push(payload),
  });

  const { server, baseUrl } = await startServer(router);
  try {
    const unknownRes = await fetch(`${baseUrl}/auth/request-reset`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ email: "nobody@example.com" }),
    });
    assert.equal(unknownRes.status, 202);
    assert.equal(sent.length, 0);

    const knownRes = await fetch(`${baseUrl}/auth/request-reset`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ email: "alice@example.com" }),
    });
    assert.equal(knownRes.status, 202);
    assert.equal(sent.length, 1);

    const consumeOk = await fetch(`${baseUrl}/auth/consume-reset`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ token: sent[0].rawToken, newPassword: "correct-horse-battery-staple" }),
    });
    assert.equal(consumeOk.status, 200);
    assert.equal(resets.length, 1);

    const replay = await fetch(`${baseUrl}/auth/consume-reset`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ token: sent[0].rawToken, newPassword: "another-strong-password-123" }),
    });
    assert.equal(replay.status, 400);
    const replayBody = await replay.json();
    assert.equal(replayBody.error, "already_used");
  } finally {
    server.close();
  }
});
