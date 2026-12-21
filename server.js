import crypto from 'crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import cors from 'cors';
import dotenv from 'dotenv';
import express from 'express';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = Number(process.env.PORT) || 4000;
const NODE_ENV = process.env.NODE_ENV || 'development';
const ALLOW_MOCK_OTP =
  NODE_ENV !== 'production' && process.env.ALLOW_MOCK_OTP === 'true';

const AUTH_SECRET = process.env.AUTH_SECRET || 'dev-only-secret-change-me';
const ALLOWED_EMAILS = (process.env.ALLOWED_OWNER_EMAIL || '')
  .split(',')
  .map((e) => e.trim().toLowerCase())
  .filter(Boolean);

const OTP_TTL_MS = (Number(process.env.OTP_TTL_SECONDS) || 300) * 1000;
const OTP_MAX_ATTEMPTS = Number(process.env.OTP_MAX_ATTEMPTS) || 5;
const OTP_COOLDOWN_MS = (Number(process.env.OTP_COOLDOWN_SECONDS) || 60) * 1000;

const RESEND_API_KEY = (process.env.RESEND_API_KEY || '').trim();
const MAIL_FROM = (process.env.MAIL_FROM || 'onboarding@resend.dev').trim();

const selfOrigin = `http://localhost:${PORT}`;
const allowedOrigins = (process.env.FRONTEND_ORIGIN || 'http://localhost:5173')
  .split(',')
  .map((o) => o.trim())
  .filter(Boolean);

app.use(
  cors({
    origin(origin, cb) {
      if (!origin || origin === selfOrigin || allowedOrigins.includes(origin)) {
        return cb(null, true);
      }
      return cb(new Error('Origin not allowed by CORS'));
    },
    credentials: true,
  })
);
app.use(express.json());
app.use(express.static(__dirname));

const otpStore = new Map();
const sessions = new Map();

function normalizeEmail(value) {
  return String(value || '').trim().toLowerCase();
}

function isAllowedEmail(email) {
  if (ALLOWED_EMAILS.length === 0) return true;
  return ALLOWED_EMAILS.includes(email);
}

function hashOtp(otp) {
  return crypto.createHash('sha256').update(String(otp)).digest('hex');
}

function signToken(payload) {
  const data = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto
    .createHmac('sha256', AUTH_SECRET)
    .update(data)
    .digest('base64url');
  return `${data}.${sig}`;
}

function verifyToken(token) {
  if (!token || !token.includes('.')) return null;
  const [data, sig] = token.split('.');
  const expected = crypto
    .createHmac('sha256', AUTH_SECRET)
    .update(data)
    .digest('base64url');
  if (sig.length !== expected.length) return null;
  if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
  try {
    return JSON.parse(Buffer.from(data, 'base64url').toString('utf8'));
  } catch {
    return null;
  }
}

function requireAuth(req, res, next) {
  const authHeader = String(req.headers.authorization || '');
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  const payload = verifyToken(token);
  const session = token ? sessions.get(token) : null;

  if (!payload || !session || session.expiresAt < Date.now()) {
    return res.status(401).json({ ok: false, error: 'Unauthorized' });
  }

  req.user = payload;
  req.token = token;
  return next();
}

async function sendOtpEmail(email, otp) {
  if (!RESEND_API_KEY) {
    if (NODE_ENV === 'production') {
      throw new Error('Missing RESEND_API_KEY in production');
    }
    return;
  }

  const res = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${RESEND_API_KEY}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      from: MAIL_FROM,
      to: [email],
      subject: 'Mã OTP đăng nhập',
      text: `Mã OTP của bạn là: ${otp} (hiệu lực ${Math.round(OTP_TTL_MS / 60000)} phút).`,
    }),
  });

  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`Resend API error ${res.status}: ${errText}`);
  }
}

app.post('/api/auth/send-otp', async (req, res) => {
  const email = normalizeEmail(req.body?.email);
  if (!email) {
    return res.status(400).json({ ok: false, error: 'Email is required' });
  }
  if (!isAllowedEmail(email)) {
    return res.status(403).json({ ok: false, error: 'Email is not allowed' });
  }

  const now = Date.now();
  const existing = otpStore.get(email);
  if (existing && existing.lastSentAt && now - existing.lastSentAt < OTP_COOLDOWN_MS) {
    return res.status(429).json({ ok: false, error: 'Please wait before requesting another OTP' });
  }

  const otp = String(crypto.randomInt(100000, 999999));
  otpStore.set(email, {
    otpHash: hashOtp(otp),
    expiresAt: now + OTP_TTL_MS,
    attempts: 0,
    lastSentAt: now,
    verifiedUntil: 0,
  });

  try {
    await sendOtpEmail(email, otp);
  } catch (err) {
    otpStore.delete(email);
    console.error('Send OTP email failed:', err);
    return res.status(502).json({ ok: false, error: 'Failed to send OTP email' });
  }

  const body = { ok: true, message: 'OTP sent' };
  if (ALLOW_MOCK_OTP) body.devOtp = otp;
  return res.json(body);
});

app.post('/api/auth/verify-otp', (req, res) => {
  const email = normalizeEmail(req.body?.email);
  const otp = String(req.body?.otp || '').trim();
  const record = otpStore.get(email);

  if (!record || record.expiresAt < Date.now()) {
    return res.status(400).json({ ok: false, error: 'OTP expired or missing' });
  }
  if (record.attempts >= OTP_MAX_ATTEMPTS) {
    return res.status(429).json({ ok: false, error: 'Too many OTP attempts' });
  }

  record.attempts += 1;
  if (hashOtp(otp) !== record.otpHash) {
    return res.status(400).json({ ok: false, error: 'Invalid OTP' });
  }

  record.verifiedUntil = Date.now() + 10 * 60 * 1000;
  return res.json({ ok: true, verified: true });
});

app.post('/api/auth/login', (req, res) => {
  const email = normalizeEmail(req.body?.email);
  if (!isAllowedEmail(email)) {
    return res.status(403).json({ ok: false, error: 'Email is not allowed' });
  }

  const record = otpStore.get(email);
  if (!record || record.verifiedUntil < Date.now()) {
    return res.status(401).json({ ok: false, error: 'OTP verification required first' });
  }

  const expiresAt = Date.now() + 24 * 60 * 60 * 1000;
  const token = signToken({ email, role: 'owner', exp: expiresAt });
  sessions.set(token, { email, expiresAt });
  otpStore.delete(email);

  return res.json({ ok: true, token, email, expiresAt });
});

app.get('/api/auth/me', requireAuth, (req, res) => {
  return res.json({ ok: true, user: req.user });
});

app.post('/api/auth/logout', requireAuth, (req, res) => {
  sessions.delete(req.token);
  return res.json({ ok: true, message: 'Logged out' });
});

app.listen(PORT, () => {
  console.log(`auth-api listening on http://localhost:${PORT} (${NODE_ENV})`);
});