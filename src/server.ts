import express, { Request, Response } from "express";
import crypto from "crypto";

const app = express();
app.use(express.json());

interface OtpEntry {
  hash: string;
  expiresAt: number;
  attempts: number;
}

const store = new Map<string, OtpEntry>();

const hashCode = (email: string, code: string) =>
  crypto.createHash("sha256").update(`${email.toLowerCase()}:${code}`).digest("hex");

app.get("/health", (_req: Request, res: Response) => {
  res.json({ ok: true });
});

app.post("/auth/email/send-otp", async (req: Request, res: Response) => {
  const email = String(req.body?.email ?? "").trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({ ok: false, error: "Invalid email address." });
  }

  const code = String(Math.floor(100000 + Math.random() * 900000));
  store.set(email, {
    hash: hashCode(email, code),
    expiresAt: Date.now() + 10 * 60 * 1000,
    attempts: 0,
  });

  const resendKey = process.env.RESEND_API_KEY;
  if (resendKey) {
    try {
      const r = await fetch("https://api.resend.com/emails", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${resendKey}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          from: process.env.OTP_FROM_EMAIL || "TraceBook <onboarding@resend.dev>",
          to: [email],
          subject: "Your TraceBook verification code",
          text: `Your 6-digit TraceBook verification code is: ${code}\nIt expires in 10 minutes.`,
        }),
      });

      if (!r.ok) {
        const detail = await r.text();
        console.error("Resend error:", detail);
        return res.status(502).json({ ok: false, error: "Failed to send email." });
      }
    } catch (err) {
      console.error("Mail fetch error:", err);
      return res.status(502).json({ ok: false, error: "Mail service error." });
    }
  } else {
    console.log(`[OTP] ${email} -> ${code}`);
  }

  return res.json({ ok: true });
});

app.post("/auth/email/verify-otp", (req: Request, res: Response) => {
  const email = String(req.body?.email ?? "").trim().toLowerCase();
  const code = String(req.body?.code ?? "").trim();
  const entry = store.get(email);

  if (!entry || Date.now() > entry.expiresAt) {
    return res.status(400).json({ ok: false, error: "Code expired or missing." });
  }
  if (++entry.attempts > 5) {
    store.delete(email);
    return res.status(429).json({ ok: false, error: "Too many attempts." });
  }
  if (hashCode(email, code) !== entry.hash) {
    return res.status(400).json({ ok: false, error: "Invalid code." });
  }

  store.delete(email);
  return res.json({
    ok: true,
    user: {
      email,
      name: email.split("@")[0],
    },
  });
});

const port = Number(process.env.PORT || 3000);
app.listen(port, () => console.log(`OTP server running on :${port}`));
app.get("/", (_req: Request, res: Response) => {
  res.json({ ok: true, service: "tracebook-otp" });
});
