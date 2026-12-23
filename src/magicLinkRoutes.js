import express from "express";

const DEFAULT_TTL_MS = 15 * 60 * 1000;

export function createMagicLinkRouter({
  tokenStore,
  ttlMs = DEFAULT_TTL_MS,
  onDeliverToken = null,
  onVerified = null,
}) {
  const router = express.Router();
  router.use(express.json());

  // Enumeration-safe request endpoint: always returns 202 for valid email shape.
  router.post("/request", async (req, res, next) => {
    try {
      const email = typeof req.body?.email === "string" ? req.body.email.trim().toLowerCase() : "";
      if (!email || !email.includes("@")) {
        return res.status(400).json({ error: "valid email required" });
      }

      const userId = req.body?.userId ?? null;
      if (userId && typeof tokenStore.issue === "function") {
        const issued = await tokenStore.issue({
          userId,
          purpose: "magic-link",
          ttlMs,
        });
        if (typeof onDeliverToken === "function") {
          await onDeliverToken({ email, token: issued.token, expiresAt: issued.expiresAt });
        }
      }

      return res.status(202).json({
        status: "accepted",
        message: "If an account matches that address, a sign-in link has been sent.",
      });
    } catch (err) {
      return next(err);
    }
  });

  // Single-use verification endpoint: consumes token with purpose="magic-link".
  router.post("/verify", async (req, res, next) => {
    try {
      const token = typeof req.body?.token === "string" ? req.body.token : "";
      if (!token) {
        return res.status(400).json({ error: "token required" });
      }

      const consumed = await tokenStore.consume({
        rawToken: token,
        purpose: "magic-link",
      });

      if (!consumed) {
        return res.status(401).json({ error: "invalid or expired token" });
      }

      if (typeof onVerified === "function") {
        await onVerified(consumed);
      }

      return res.status(200).json({
        authenticated: true,
        userId: consumed.userId,
        purpose: consumed.purpose,
      });
    } catch (err) {
      return next(err);
    }
  });

  return router;
}
