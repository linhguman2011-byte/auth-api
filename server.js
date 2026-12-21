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
  if (!token || typeof token !== 'string' || !token.includes('.')) return null;
  const [data, sig] = token.split('.');
  const expected = crypto
    .createHmac('sha256', AUTH_SECRET)
    .update(data)
    .digest('base64url');

  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expected);
  if (sigBuf.length !== expBuf.length) return null;
  if (!crypto.timingSafeEqual(sigBuf, expBuf)) return null;

  try {
    const payload = JSON.parse(Buffer.from(data, 'base64url').toString('utf8'));
    if (!payload.exp || Date.now() > payload.exp) return null;
    return payload;
  } catch {
    return null;
  }
}

function requireAuth(req, res, next) {
  const authHeader = req.headers.authorization || '';
  if (!authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  const token = authHeader.slice(7).trim();
  const payload = verifyToken(token);
  const session = sessions.get(token);

  if (!payload || !session || session.expiresAt < Date.now()) {
    return res.status(401).json({ error: 'Unauthorized' });
  }

  req.user = payload;
  next();
}

app.get('/login.html', (req, res) => {
  res.sendFile(path.join(__dirname, 'login.html'));
});

app.post('/api/auth/send-otp', (req, res) => {
  const email = normalizeEmail(req.body?.email);
  if (!isAllowedEmail(email)) {
    return res.status(403).json({ error: 'Email is not allowed' });
  }

  const existing = otpStore.get(email);
  if (existing && Date.now() - existing.lastSentAt < OTP_COOLDOWN_MS) {
    return res
      .status(429)
      .json({ error: 'Please wait before requesting another OTP' });
  }

  const otp = String(crypto.randomInt(100000, 999999));
  otpStore.set(email, {
    otpHash: hashOtp(otp),
    expiresAt: Date.now() + OTP_TTL_MS,
    attempts: 0,
    lastSentAt: Date.now(),
    verifiedUntil: 0,
  });

  const body = { ok: true, message: 'OTP sent' };
  if (ALLOW_MOCK_OTP) body.devOtp = otp;
  return res.json(body);
});

app.post('/api/auth/verify-otp', (req, res) => {
  const email = normalizeEmail(req.body?.email);
  const otp = String(req.body?.otp || '').trim();
  const record = otpStore.get(email);

  if (!record || record.expiresAt < Date.now()) {
    return res.status(400).json({ error: 'OTP expired or missing' });
  }
  if (record.attempts >= OTP_MAX_ATTEMPTS) {
    return res.status(429).json({ error: 'Too many OTP attempts' });
  }

  record.attempts += 1;
  if (hashOtp(otp) !== record.otpHash) {
    return res.status(400).json({ error: 'Invalid OTP' });
  }

  record.verifiedUntil = Date.now() + 10 * 60 * 1000;
  return res.json({ ok: true, verified: true });
});

app.post('/api/auth/login', (req, res) => {
  const email = normalizeEmail(req.body?.email);
  if (!isAllowedEmail(email)) {
    return res.status(403).json({ error: 'Email is not allowed' });
  }

  const record = otpStore.get(email);
  if (!record || record.verifiedUntil < Date.now()) {
    return res.status(401).json({ error: 'OTP verification required first' });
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
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  sessions.delete(token);
  return res.json({ ok: true });
});

app.use((err, req, res, next) => {
  if (err?.message === 'Origin not allowed by CORS') {
    return res.status(403).json({ error: err.message });
  }
  console.error(err);
  return res.status(500).json({ error: 'Internal server error' });
});

app.listen(PORT, () => {
  console.log(`auth-api listening on http://localhost:${PORT} (${NODE_ENV})`);
});