import crypto from "node:crypto";

const DEFAULT_TTL_MS = 15 * 60 * 1000;

export function hashToken(rawToken) {
  return crypto.createHash("sha256").update(rawToken, "utf8").digest();
}

function equalDigests(a, b) {
  if (!Buffer.isBuffer(a) || !Buffer.isBuffer(b) || a.length !== b.length) {
    return false;
  }
  return crypto.timingSafeEqual(a, b);
}

export class TokenStore {
  constructor({ now = () => Date.now(), ttlMs = DEFAULT_TTL_MS } = {}) {
    this.now = now;
    this.ttlMs = ttlMs;
    this.records = new Map(); // id -> record
  }

  issue({ userId, purpose, ttlMs = this.ttlMs }) {
    if (!userId || !purpose) {
      throw new Error("userId and purpose are required");
    }

    const issuedAt = this.now();
    for (const record of this.records.values()) {
      if (
        record.userId === userId &&
        record.purpose === purpose &&
        record.usedAt === null &&
        record.revokedAt === null
      ) {
        record.revokedAt = issuedAt;
      }
    }

    const id = crypto.randomUUID();
    const rawToken = crypto.randomBytes(32).toString("base64url");
    const tokenHash = hashToken(rawToken);
    const expiresAt = issuedAt + ttlMs;

    this.records.set(id, {
      id,
      userId,
      purpose,
      tokenHash,
      issuedAt,
      expiresAt,
      usedAt: null,
      revokedAt: null,
    });

    return {
      tokenId: id,
      rawToken,
      expiresAt,
    };
  }

  consume({ rawToken, purpose }) {
    if (typeof rawToken !== "string" || rawToken.length === 0 || !purpose) {
      return { ok: false, reason: "invalid" };
    }

    const candidateHash = hashToken(rawToken);
    const currentTime = this.now();

    let matched = null;
    for (const record of this.records.values()) {
      if (equalDigests(record.tokenHash, candidateHash)) {
        matched = record;
        break;
      }
    }

    if (!matched) {
      return { ok: false, reason: "invalid" };
    }
    if (matched.purpose !== purpose) {
      return { ok: false, reason: "purpose_mismatch" };
    }
    if (matched.usedAt !== null) {
      return { ok: false, reason: "already_used" };
    }
    if (matched.revokedAt !== null) {
      return { ok: false, reason: "revoked" };
    }
    if (currentTime >= matched.expiresAt) {
      return { ok: false, reason: "expired" };
    }

    // Atomic single-use transition in memory
    matched.usedAt = currentTime;

    return {
      ok: true,
      userId: matched.userId,
      purpose: matched.purpose,
      tokenId: matched.id,
    };
  }

  revokeAllForUser(userId) {
    const revokedAt = this.now();
    let count = 0;
    for (const record of this.records.values()) {
      if (record.userId === userId && record.usedAt === null && record.revokedAt === null) {
        record.revokedAt = revokedAt;
        count += 1;
      }
    }
    return count;
  }
}
