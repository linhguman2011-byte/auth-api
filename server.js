import crypto from 'crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createClient } from '@supabase/supabase-js';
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

const AUTH_SECRET =
  process.env.AUTH_SECRET ||
  process.env.AUTH_TOKEN_SECRET ||
  'dev-only-secret-change-me';
const ALLOWED_EMAILS = (process.env.ALLOWED_OWNER_EMAIL || '')
  .split(',')
  .map((e) => e.trim().toLowerCase())
  .filter(Boolean);

const OTP_TTL_MS = (Number(process.env.OTP_TTL_SECONDS) || 300) * 1000;
const OTP_MAX_ATTEMPTS = Number(process.env.OTP_MAX_ATTEMPTS) || 5;
const OTP_COOLDOWN_MS = (Number(process.env.OTP_COOLDOWN_SECONDS) || 60) * 1000;
const SESSION_TTL_MS = 24 * 60 * 60 * 1000;

const RESEND_API_KEY = (process.env.RESEND_API_KEY || '').trim();
const MAIL_FROM = (process.env.MAIL_FROM || 'onboarding@resend.dev').trim();

const SUPABASE_URL = (process.env.SUPABASE_URL || '').trim();
const SUPABASE_SERVICE_ROLE_KEY = (
  process.env.SUPABASE_SERVICE_ROLE_KEY || ''
).trim();

const supabase =
  SUPABASE_URL && SUPABASE_SERVICE_ROLE_KEY
    ? createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, {
        auth: { persistSession: false, autoRefreshToken: false },
      })
    : null;

function requireSupabase(res) {
  if (!supabase) {
    res.status(500).json({
      ok: false,
      error: 'Missing SUPABASE_URL or SUPABASE_SERVICE_ROLE_KEY',
    });
    return false;
  }
  return true;
}

const selfOrigin = `http://localhost:${PORT}`;
const defaultRenderOrigin = 'https://auth-api-z0hn.onrender.com';
const allowedOrigins = (
  process.env.FRONTEND_ORIGIN || `http://localhost:5173,${defaultRenderOrigin}`
)
  .split(',')
  .map((o) => o.trim())
  .filter(Boolean);

app.use(
  cors({
    origin(origin, cb) {
      if (
        !origin ||
        origin === selfOrigin ||
        origin === defaultRenderOrigin ||
        allowedOrigins.includes(origin)
      ) {
        return cb(null, true);
      }
      return cb(new Error('Origin not allowed by CORS'));
    },
    credentials: true,
    allowedHeaders: ['Content-Type', 'Authorization'],
  })
);
app.use(express.json({ limit: '25mb' }));
app.use(express.static(__dirname));

const otpStore = new Map();
const sessions = new Map();
const revokedTokens = new Set();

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
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [data, sig] = parts;
  const expected = crypto
    .createHmac('sha256', AUTH_SECRET)
    .update(data)
    .digest('base64url');
  if (sig.length !== expected.length) return null;
  if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
  try {
    const payload = JSON.parse(Buffer.from(data, 'base64url').toString('utf8'));
    if (!payload?.exp || Date.now() > Number(payload.exp)) return null;
    return payload;
  } catch {
    return null;
  }
}

function createOwnerSession(email) {
  const expiresAt = Date.now() + SESSION_TTL_MS;
  const token = signToken({ email, role: 'owner', exp: expiresAt });
  sessions.set(token, { email, expiresAt });
  return { token, expiresAt };
}

function requireAuth(req, res, next) {
  const authHeader = String(req.headers.authorization || '');
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';

  if (!token || revokedTokens.has(token)) {
    return res.status(401).json({ ok: false, error: 'Unauthorized' });
  }

  const payload = verifyToken(token);
  if (!payload || payload.role !== 'owner') {
    return res.status(401).json({ ok: false, error: 'Unauthorized' });
  }

  if (ALLOWED_EMAILS.length > 0 && !isAllowedEmail(normalizeEmail(payload.email))) {
    return res.status(401).json({ ok: false, error: 'Unauthorized' });
  }

  req.user = payload;
  req.token = token;
  return next();
}

function normalizeDeckRow(row) {
  if (!row || typeof row !== 'object') return null;
  const description = String(row.description ?? row.desc ?? '');
  const downloadUrl = String(row.download_url ?? row.downloadUrl ?? '');
  const slides = Array.isArray(row.slides) ? row.slides : [];
  return {
    ...row,
    description,
    desc: description,
    download_url: downloadUrl,
    downloadUrl,
    slides,
  };
}

async function queryDecks({ scope = 'active', orderColumn = 'created_at' } = {}) {
  let query = supabase.from('decks').select('*');
  if (orderColumn) {
    query = query.order(orderColumn, { ascending: false });
  }
  if (scope === 'trash') {
    query = query.not('deleted_at', 'is', null);
  } else if (scope === 'active') {
    query = query.is('deleted_at', null);
  }
  return query;
}

async function selectDecksWithFallback(scope = 'active') {
  let result = await queryDecks({ scope, orderColumn: 'created_at' });
  if (!result.error) {
    return (result.data ?? []).map(normalizeDeckRow).filter(Boolean);
  }

  const msg = String(result.error.message || '').toLowerCase();
  const missingDeletedAt = msg.includes('deleted_at');
  const missingCreatedAt = msg.includes('created_at');

  if (missingCreatedAt) {
    result = await queryDecks({
      scope: missingDeletedAt ? 'all' : scope,
      orderColumn: null,
    });
    if (!result.error) {
      return (result.data ?? []).map(normalizeDeckRow).filter(Boolean);
    }
  }

  if (missingDeletedAt) {
    result = await queryDecks({ scope: 'all', orderColumn: 'created_at' });
    if (!result.error) {
      const rows = (result.data ?? []).map(normalizeDeckRow).filter(Boolean);
      return scope === 'trash' ? [] : rows;
    }
  }

  throw result.error;
}

async function createNotification({ title, message = '', type = 'info', target_id = null }) {
  if (!supabase) return;
  const row = {
    id: `notif-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`,
    title: String(title || '').slice(0, 200),
    message: String(message || '').slice(0, 500),
    type,
    target_id,
    read_by_owner: false,
    read_at: null,
  };
  const { error } = await supabase.from('notifications').insert(row);
  if (error) {
    console.warn('Insert notification skipped:', error.message);
  }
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

// --- Health ---
app.get('/api/health', (_req, res) => {
  return res.json({
    ok: true,
    supabaseConfigured: Boolean(supabase),
    allowedEmailsCount: ALLOWED_EMAILS.length,
    env: NODE_ENV,
  });
});

// --- Auth ---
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
  const { token, expiresAt } = createOwnerSession(email);
  otpStore.delete(email);

  return res.json({
    ok: true,
    verified: true,
    token,
    email,
    expiresAt,
  });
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

  const { token, expiresAt } = createOwnerSession(email);
  otpStore.delete(email);

  return res.json({ ok: true, token, email, expiresAt });
});

app.get('/api/auth/me', requireAuth, (req, res) => {
  return res.json({ ok: true, user: req.user });
});

app.post('/api/auth/logout', requireAuth, (req, res) => {
  sessions.delete(req.token);
  revokedTokens.add(req.token);
  return res.json({ ok: true, message: 'Logged out' });
});

// --- Decks (Thư viện & Thùng rác đồng bộ Supabase) ---
app.get('/api/decks', async (req, res) => {
  if (!requireSupabase(res)) return;
  const scope = String(req.query?.scope || 'active');

  try {
    const decks = await selectDecksWithFallback(scope);
    return res.json({ ok: true, decks });
  } catch (error) {
    console.error('GET /api/decks failed:', error);
    return res.status(500).json({ ok: false, error: error?.message || 'Failed to load decks' });
  }
});

app.post('/api/decks', requireAuth, async (req, res) => {
  if (!requireSupabase(res)) return;
  const title = String(req.body?.title || '').trim();
  if (!title) {
    return res.status(400).json({ ok: false, error: 'Title is required' });
  }

  const description = String(req.body?.description ?? req.body?.desc ?? '');
  const downloadUrl = String(req.body?.download_url ?? req.body?.downloadUrl ?? '');
  const slides = Array.isArray(req.body?.slides) ? req.body.slides : [];

  const row = {
    id: String(req.body?.id || `deck-${Date.now()}`),
    title,
    source: String(req.body?.source || 'Khác'),
    topic: String(req.body?.topic || 'Khác'),
    description,
    download_url: downloadUrl,
    slides,
    deleted_at: null,
    deleted_by: null,
  };

  let { data, error } = await supabase
    .from('decks')
    .upsert(row, { onConflict: 'id' })
    .select()
    .single();

  if (error && String(error.message || '').toLowerCase().includes('deleted_by')) {
    const fallbackRow = { ...row };
    delete fallbackRow.deleted_by;
    const retry = await supabase
      .from('decks')
      .upsert(fallbackRow, { onConflict: 'id' })
      .select()
      .single();
    data = retry.data;
    error = retry.error;
  }

  if (error) {
    console.error('POST /api/decks failed:', error);
    return res.status(500).json({ ok: false, error: error.message });
  }

  await createNotification({
    title: 'Thêm bài thuyết trình mới',
    message: title,
    type: 'deck_created',
    target_id: data.id,
  });

  return res.status(201).json({ ok: true, deck: normalizeDeckRow(data) });
});

// Chuyển vào thùng rác hoặc khôi phục
app.patch('/api/decks/:id', requireAuth, async (req, res) => {
  if (!requireSupabase(res)) return;
  const action = String(req.body?.action || '').trim();
  const patch = {};

  if (action === 'trash' || req.body?.trashed === true) {
    patch.deleted_at = new Date().toISOString();
    patch.deleted_by = req.user.email || 'owner';
  } else if (action === 'restore' || req.body?.trashed === false) {
    patch.deleted_at = null;
    patch.deleted_by = null;
  } else {
    return res.status(400).json({ ok: false, error: 'Invalid action (use trash or restore)' });
  }

  let { data, error } = await supabase
    .from('decks')
    .update(patch)
    .eq('id', req.params.id)
    .select()
    .single();

  if (error && String(error.message || '').toLowerCase().includes('deleted_by')) {
    const fallbackPatch = { deleted_at: patch.deleted_at };
    const retry = await supabase
      .from('decks')
      .update(fallbackPatch)
      .eq('id', req.params.id)
      .select()
      .single();
    data = retry.data;
    error = retry.error;
  }

  if (error) {
    console.error('PATCH /api/decks failed:', error);
    return res.status(500).json({ ok: false, error: error.message });
  }

  await createNotification({
    title: patch.deleted_at ? 'Chuyển slide vào thùng rác' : 'Khôi phục slide từ thùng rác',
    message: data?.title || req.params.id,
    type: patch.deleted_at ? 'deck_trashed' : 'deck_restored',
    target_id: req.params.id,
  });

  return res.json({ ok: true, deck: normalizeDeckRow(data) });
});

app.get('/api/decks/trash', async (_req, res) => {
  if (!requireSupabase(res)) return;
  try {
    const decks = await selectDecksWithFallback('trash');
    return res.json({ ok: true, decks });
  } catch (err) {
    console.error('GET /api/decks/trash exception:', err);
    return res.status(500).json({ ok: false, error: err?.message || 'Failed to load trash' });
  }
});

// Xóa vĩnh viễn deck
app.delete('/api/decks/:id', requireAuth, async (req, res) => {
  if (!requireSupabase(res)) return;
  const id = decodeURIComponent(String(req.params.id || '')).trim();
  const { data, error } = await supabase.from('decks').delete().eq('id', id).select('id');

  if (error) {
    console.error('DELETE /api/decks failed:', error);
    return res.status(500).json({ ok: false, error: error.message });
  }
  if (!data || data.length === 0) {
    return res.status(404).json({ ok: false, error: 'Deck not found' });
  }
  return res.json({ ok: true, deletedId: data[0].id });
});

// --- Feedbacks ---
app.get('/api/feedbacks', async (_req, res) => {
  if (!requireSupabase(res)) return;
  const { data, error } = await supabase
    .from('feedbacks')
    .select('*')
    .order('pinned', { ascending: false })
    .order('created_at', { ascending: false });

  if (error) {
    console.error('GET /api/feedbacks failed:', error);
    return res.status(500).json({ ok: false, error: error.message });
  }
  return res.json({ ok: true, feedbacks: data ?? [] });
});

app.post('/api/feedbacks', async (req, res) => {
  if (!requireSupabase(res)) return;
  const content = String(req.body?.content ?? req.body?.text ?? '').trim();
  if (!content) {
    return res.status(400).json({ ok: false, error: 'Content is required' });
  }

  const row = {
    id: `fb-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`,
    author: String(req.body?.author || 'Khách').trim() || 'Khách',
    type: req.body?.type === 'comment' ? 'comment' : 'suggestion',
    content,
    pinned: false,
    reactions: {},
    created_at: new Date().toISOString(),
  };

  const { data, error } = await supabase
    .from('feedbacks')
    .insert(row)
    .select()
    .single();

  if (error) {
    console.error('POST /api/feedbacks failed:', error);
    return res.status(500).json({ ok: false, error: error.message });
  }

  await createNotification({
    title: 'Góp ý mới',
    message: `${row.author}: ${content.slice(0, 120)}`,
    type: 'feedback_created',
    target_id: row.id,
  });

  return res.status(201).json({ ok: true, feedback: data });
});

app.patch('/api/feedbacks/:id', requireAuth, async (req, res) => {
  if (!requireSupabase(res)) return;
  const id = decodeURIComponent(String(req.params.id || '')).trim();
  if (!id) {
    return res.status(400).json({ ok: false, error: 'Invalid feedback id' });
  }

  const patch = {};
  if (typeof req.body?.pinned === 'boolean') patch.pinned = req.body.pinned;
  if (req.body?.reactions && typeof req.body.reactions === 'object') {
    patch.reactions = req.body.reactions;
  }

  const { data, error } = await supabase
    .from('feedbacks')
    .update(patch)
    .eq('id', id)
    .select()
    .single();

  if (error) {
    console.error('PATCH /api/feedbacks failed:', error);
    return res.status(500).json({ ok: false, error: error.message });
  }
  return res.json({ ok: true, feedback: data });
});

app.delete('/api/feedbacks/:id', requireAuth, async (req, res) => {
  if (!requireSupabase(res)) return;
  const id = decodeURIComponent(String(req.params.id || '')).trim();
  if (!id) {
    return res.status(400).json({ ok: false, error: 'Invalid feedback id' });
  }

  const { data, error } = await supabase
    .from('feedbacks')
    .delete()
    .eq('id', id)
    .select('id');

  if (error) {
    console.error('DELETE /api/feedbacks failed:', error);
    return res.status(500).json({ ok: false, error: error.message });
  }

  if (!data || data.length === 0) {
    return res.status(404).json({ ok: false, error: 'Feedback not found' });
  }

  return res.json({ ok: true, deletedId: data[0].id });
});

// --- Notifications (đồng bộ chuông thông báo) ---
app.get('/api/notifications', async (_req, res) => {
  if (!requireSupabase(res)) return;
  const { data, error } = await supabase
    .from('notifications')
    .select('*')
    .order('created_at', { ascending: false })
    .limit(50);

  if (error) {
    console.error('GET /api/notifications failed:', error);
    return res.status(500).json({ ok: false, error: error.message });
  }
  const items = data ?? [];
  const unreadCount = items.filter((n) => !n.read_by_owner).length;
  return res.json({ ok: true, notifications: items, unreadCount });
});

app.post('/api/notifications/read-all', requireAuth, async (_req, res) => {
  if (!requireSupabase(res)) return;
  const { error } = await supabase
    .from('notifications')
    .update({ read_by_owner: true, read_at: new Date().toISOString() })
    .eq('read_by_owner', false);

  if (error) {
    console.error('POST /api/notifications/read-all failed:', error);
    return res.status(500).json({ ok: false, error: error.message });
  }
  return res.json({ ok: true });
});

// --- Upload slide lên bucket `slides` ---
app.post('/api/upload-slide', requireAuth, async (req, res) => {
  if (!requireSupabase(res)) return;
  const { fileName, base64Data, contentType } = req.body || {};
  if (!fileName || !base64Data) {
    return res.status(400).json({ ok: false, error: 'Missing fileName or base64Data' });
  }

  const safeName = String(fileName).replace(/[^a-zA-Z0-9._-]/g, '_');
  const filePath = `${Date.now()}-${safeName}`;
  const buffer = Buffer.from(String(base64Data), 'base64');

  const { error } = await supabase.storage
    .from('slides')
    .upload(filePath, buffer, {
      contentType: contentType || 'image/png',
      upsert: false,
    });

  if (error) {
    console.error('POST /api/upload-slide failed:', error);
    return res.status(500).json({ ok: false, error: error.message });
  }

  const { data } = supabase.storage.from('slides').getPublicUrl(filePath);
  return res.json({ ok: true, url: data.publicUrl, path: filePath });
});

// --- Error handler ---
app.use((err, _req, res, _next) => {
  if (err?.type === 'entity.parse.failed') {
    return res.status(400).json({ ok: false, error: 'Invalid JSON body' });
  }
  console.error('Unhandled server error:', err);
  return res.status(500).json({ ok: false, error: err?.message || 'Internal server error' });
});

app.listen(PORT, () => {
  console.log(`auth-api listening on http://localhost:${PORT} (${NODE_ENV})`);
});
