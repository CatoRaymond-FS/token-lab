import express from "express";

const GENERIC_ACK = {
  ok: true,
  message: "If an account matches that email, a reset link has been sent.",
};

export function createResetRouter({ tokenStore, findUserByEmail, onSendReset, onResetPassword }) {
  const router = express.Router();
  router.use(express.json({ limit: "10kb" }));

  router.post("/request-reset", async (req, res) => {
    const email = typeof req.body?.email === "string" ? req.body.email.trim().toLowerCase() : "";

    if (email && typeof findUserByEmail === "function") {
      const user = await findUserByEmail(email);
      if (user) {
        const issued = tokenStore.issue({ userId: user.id, purpose: "password-reset" });
        if (typeof onSendReset === "function") {
          await onSendReset({ user, rawToken: issued.rawToken, expiresAt: issued.expiresAt });
        }
      }
    }

    return res.status(202).json(GENERIC_ACK);
  });

  router.post("/consume-reset", async (req, res) => {
    const token = typeof req.body?.token === "string" ? req.body.token : "";
    const newPassword = typeof req.body?.newPassword === "string" ? req.body.newPassword : "";

    if (!token || newPassword.length < 12) {
      return res.status(400).json({ ok: false, error: "invalid_request" });
    }

    const result = tokenStore.consume({ rawToken: token, purpose: "password-reset" });
    if (!result.ok) {
      return res.status(400).json({ ok: false, error: result.reason });
    }

    if (typeof onResetPassword === "function") {
      await onResetPassword({ userId: result.userId, newPassword });
    }

    return res.status(200).json({ ok: true, message: "Password updated." });
  });

  return router;
}
