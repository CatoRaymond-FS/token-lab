import test from "node:test";
import assert from "node:assert/strict";
import { TokenStore } from "../src/tokenStore.js";

test("issues and consumes a single-use password-reset token", () => {
  let clock = 1_700_000_000_000;
  const store = new TokenStore({ now: () => clock, ttlMs: 60_000 });

  const { rawToken } = store.issue({ userId: "usr_1", purpose: "password-reset" });
  const first = store.consume({ rawToken, purpose: "password-reset" });

  assert.equal(first.ok, true);
  assert.equal(first.userId, "usr_1");

  const replay = store.consume({ rawToken, purpose: "password-reset" });
  assert.equal(replay.ok, false);
  assert.equal(replay.reason, "already_used");
});

test("rejects expired tokens after TTL", () => {
  let clock = 1_700_000_000_000;
  const store = new TokenStore({ now: () => clock, ttlMs: 10_000 });

  const { rawToken } = store.issue({ userId: "usr_2", purpose: "magic-link" });
  clock += 10_000;

  const res = store.consume({ rawToken, purpose: "magic-link" });
  assert.equal(res.ok, false);
  assert.equal(res.reason, "expired");
});

test("prevents cross-purpose reuse between magic-link and password-reset", () => {
  const store = new TokenStore();
  const { rawToken } = store.issue({ userId: "usr_3", purpose: "magic-link" });

  const res = store.consume({ rawToken, purpose: "password-reset" });
  assert.equal(res.ok, false);
  assert.equal(res.reason, "purpose_mismatch");
});

test("re-issuing revokes prior unused token for same user and purpose", () => {
  const store = new TokenStore();
  const first = store.issue({ userId: "usr_4", purpose: "password-reset" });
  const second = store.issue({ userId: "usr_4", purpose: "password-reset" });

  assert.equal(store.consume({ rawToken: first.rawToken, purpose: "password-reset" }).reason, "revoked");
  assert.equal(store.consume({ rawToken: second.rawToken, purpose: "password-reset" }).ok, true);
});

test("revokeAllForUser invalidates outstanding tokens", () => {
  const store = new TokenStore();
  const { rawToken } = store.issue({ userId: "usr_5", purpose: "magic-link" });

  const revokedCount = store.revokeAllForUser("usr_5");
  assert.equal(revokedCount, 1);

  const res = store.consume({ rawToken, purpose: "magic-link" });
  assert.equal(res.ok, false);
  assert.equal(res.reason, "revoked");
});
