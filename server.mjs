import 'dotenv/config';
import { createServer } from 'node:http';
import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { mkdir, readFile, writeFile, unlink, readdir, stat } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import express from 'express';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import argon2 from 'argon2';
import { generateSecret, generateURI, verify } from 'otplib';
import QRCode from 'qrcode';
import { createServer as createViteServer } from 'vite';
import { sandboxSession, startSandboxProvider } from './sandbox-provider.mjs';

const root = path.dirname(fileURLToPath(import.meta.url));
const production = process.env.NODE_ENV === 'production' || process.argv.includes('--production');
const sandboxPort = Number(process.env.SHOPSAFE_SANDBOX_PORT || 4174);
const dataDir = path.resolve(process.env.SHOPSAFE_DATA_DIR || path.join(root, 'data'));
const privateDir = path.join(dataDir, '.private');
const backupDir = path.join(privateDir, 'backups');
await mkdir(backupDir, { recursive: true });
async function secretFile(name) {
  const filename = path.join(privateDir, name);
  try { return (await readFile(filename, 'utf8')).trim(); }
  catch { const value = randomBytes(48).toString('base64url'); await writeFile(filename, `${value}\n`, { flag: 'wx' }).catch(() => {}); return (await readFile(filename, 'utf8')).trim(); }
}
const webhookSecret = process.env.PAYMENT_WEBHOOK_SECRET || await secretFile('payment-webhook-secret');
let dataEncryptionKey;
if (process.env.SHOPSAFE_DATA_ENCRYPTION_KEY) {
  dataEncryptionKey = Buffer.from(process.env.SHOPSAFE_DATA_ENCRYPTION_KEY, 'base64');
  if (dataEncryptionKey.length !== 32) throw new Error('SHOPSAFE_DATA_ENCRYPTION_KEY must be a base64 encoded 32-byte key.');
} else {
  const keyPath = path.join(privateDir, 'data-encryption-key');
  try { dataEncryptionKey = Buffer.from((await readFile(keyPath, 'utf8')).trim(), 'base64'); }
  catch { dataEncryptionKey = randomBytes(32); await writeFile(keyPath, `${dataEncryptionKey.toString('base64')}\n`, { flag:'wx' }).catch(() => {}); dataEncryptionKey = Buffer.from((await readFile(keyPath, 'utf8')).trim(), 'base64'); }
  if (dataEncryptionKey.length !== 32) throw new Error('The local data encryption key is invalid.');
}
function encryptValue(value) { const iv = randomBytes(12); const cipher = createCipheriv('aes-256-gcm', dataEncryptionKey, iv); const ciphertext = Buffer.concat([cipher.update(value, 'utf8'), cipher.final()]); return `v1.${iv.toString('base64')}.${cipher.getAuthTag().toString('base64')}.${ciphertext.toString('base64')}`; }
function decryptValue(value) { const [, iv, tag, ciphertext] = value.split('.'); const decipher = createDecipheriv('aes-256-gcm', dataEncryptionKey, Buffer.from(iv, 'base64')); decipher.setAuthTag(Buffer.from(tag, 'base64')); return Buffer.concat([decipher.update(Buffer.from(ciphertext, 'base64')), decipher.final()]).toString('utf8'); }
function encryptBackup(buffer) { const iv = randomBytes(12); const cipher = createCipheriv('aes-256-gcm', dataEncryptionKey, iv); const body = Buffer.concat([cipher.update(buffer), cipher.final()]); return Buffer.concat([Buffer.from('SSBK1'), iv, cipher.getAuthTag(), body]); }
function decryptBackup(buffer) { if (buffer.length < 34 || buffer.subarray(0, 5).toString() !== 'SSBK1') throw new Error('Invalid ShopSafe backup format.'); const decipher = createDecipheriv('aes-256-gcm', dataEncryptionKey, buffer.subarray(5, 17)); decipher.setAuthTag(buffer.subarray(17, 33)); return Buffer.concat([decipher.update(buffer.subarray(33)), decipher.final()]); }
const db = new DatabaseSync(path.join(dataDir, 'shopsafe.sqlite'));
db.exec('PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;');
db.exec(`
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE, name TEXT NOT NULL, password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'customer' CHECK(role IN ('customer','staff','admin','operator')), mfa_secret TEXT, mfa_enabled INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, csrf_hash TEXT NOT NULL, mfa_verified_at INTEGER NOT NULL DEFAULT 0, expires_at INTEGER NOT NULL, created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS sessions_user_idx ON sessions(user_id);
CREATE TABLE IF NOT EXISTS products(id INTEGER PRIMARY KEY, sku TEXT NOT NULL UNIQUE, name TEXT NOT NULL, category TEXT NOT NULL, description TEXT NOT NULL, price_cents INTEGER NOT NULL CHECK(price_cents >= 0), stock INTEGER NOT NULL DEFAULT 0 CHECK(stock >= 0), reserved INTEGER NOT NULL DEFAULT 0 CHECK(reserved >= 0), art TEXT NOT NULL DEFAULT 'camera', active INTEGER NOT NULL DEFAULT 1, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS addresses(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, name TEXT NOT NULL, line1 TEXT NOT NULL, city TEXT NOT NULL, postal_code TEXT NOT NULL, country TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS addresses_user_idx ON addresses(user_id);
CREATE TABLE IF NOT EXISTS cart_items(user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, product_id INTEGER NOT NULL REFERENCES products(id), quantity INTEGER NOT NULL CHECK(quantity BETWEEN 1 AND 99), PRIMARY KEY(user_id, product_id));
CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), number TEXT NOT NULL UNIQUE, status TEXT NOT NULL, payment_status TEXT NOT NULL, subtotal_cents INTEGER NOT NULL, total_cents INTEGER NOT NULL, currency TEXT NOT NULL DEFAULT 'USD', address_name TEXT NOT NULL, address_line1 TEXT NOT NULL, address_city TEXT NOT NULL, address_postal TEXT NOT NULL, address_country TEXT NOT NULL, provider_reference TEXT, created_at TEXT NOT NULL, paid_at TEXT);
CREATE INDEX IF NOT EXISTS orders_user_idx ON orders(user_id, created_at DESC);
CREATE TABLE IF NOT EXISTS order_items(id INTEGER PRIMARY KEY, order_id INTEGER NOT NULL REFERENCES orders(id) ON DELETE CASCADE, product_id INTEGER REFERENCES products(id), name TEXT NOT NULL, quantity INTEGER NOT NULL, unit_price_cents INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS payment_callbacks(nonce TEXT PRIMARY KEY, order_id INTEGER NOT NULL REFERENCES orders(id), created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit_events(id INTEGER PRIMARY KEY, actor_id INTEGER, actor_email TEXT, action TEXT NOT NULL, target TEXT, outcome TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS audit_created_idx ON audit_events(created_at DESC);
CREATE TABLE IF NOT EXISTS auth_attempts(email_hash TEXT PRIMARY KEY, attempts INTEGER NOT NULL, reset_at INTEGER NOT NULL);
`);
if (!db.prepare('PRAGMA table_info(sessions)').all().some((col) => col.name === 'mfa_verified_at')) db.exec('ALTER TABLE sessions ADD COLUMN mfa_verified_at INTEGER NOT NULL DEFAULT 0');
if (!db.prepare('PRAGMA table_info(cart_items)').all().some((col) => col.name === 'unit_price_cents_at_add')) db.exec('ALTER TABLE cart_items ADD COLUMN unit_price_cents_at_add INTEGER');
if (!db.prepare('PRAGMA table_info(orders)').all().some((col) => col.name === 'expires_at')) db.exec('ALTER TABLE orders ADD COLUMN expires_at TEXT');
if (!db.prepare('PRAGMA table_info(orders)').all().some((col) => col.name === 'checkout_key')) db.exec('ALTER TABLE orders ADD COLUMN checkout_key TEXT');
if (!db.prepare('PRAGMA table_info(audit_events)').all().some((col) => col.name === 'prev_hash')) db.exec('ALTER TABLE audit_events ADD COLUMN prev_hash TEXT');
if (!db.prepare('PRAGMA table_info(audit_events)').all().some((col) => col.name === 'event_hash')) db.exec('ALTER TABLE audit_events ADD COLUMN event_hash TEXT');
db.exec('CREATE UNIQUE INDEX IF NOT EXISTS orders_checkout_key_idx ON orders(user_id, checkout_key) WHERE checkout_key IS NOT NULL');
db.exec('CREATE UNIQUE INDEX IF NOT EXISTS orders_provider_reference_idx ON orders(provider_reference) WHERE provider_reference IS NOT NULL');
db.exec('UPDATE cart_items SET unit_price_cents_at_add=(SELECT price_cents FROM products WHERE products.id=cart_items.product_id) WHERE unit_price_cents_at_add IS NULL');

const now = () => new Date().toISOString();
const sha256 = (value) => createHash('sha256').update(value).digest('hex');
const auditDigest = (row, previousHash) => sha256(JSON.stringify([previousHash, row.actor_id, row.actor_email, row.action, row.target, row.outcome, row.created_at]));
function backfillAuditChain() {
  const rows = db.prepare('SELECT id,actor_id,actor_email,action,target,outcome,created_at,event_hash,prev_hash FROM audit_events ORDER BY id').all();
  let previousHash = 'GENESIS';
  const update = db.prepare('UPDATE audit_events SET prev_hash=?,event_hash=? WHERE id=?');
  for (const row of rows) {
    if (!row.prev_hash && !row.event_hash) {
      const eventHash = auditDigest(row, previousHash);
      update.run(previousHash, eventHash, row.id);
      previousHash = eventHash;
    } else {
      // Existing hashes are evidence. Never silently rewrite a broken chain.
      previousHash = row.event_hash;
    }
  }
}
backfillAuditChain();
const timingMatch = (a, b) => { if (!a || !b || a.length !== b.length) return false; return timingSafeEqual(Buffer.from(a), Buffer.from(b)); };
const safeUser = (row) => row && ({ id: row.id, name: row.name, email: row.email, role: row.role, createdAt: row.created_at });
const cookieOptions = (maxAge) => `Path=/; SameSite=Strict; Max-Age=${maxAge}${production ? '; Secure' : ''}`;
function cookies(req) { return Object.fromEntries((req.headers.cookie || '').split(';').map((pair) => pair.trim()).filter(Boolean).map((pair) => { const i = pair.indexOf('='); return [pair.slice(0, i), decodeURIComponent(pair.slice(i + 1))]; })); }
function audit(action, req, target = null, outcome = 'success') {
  const row = { actor_id: req.user?.id || null, actor_email: req.user?.email || 'system', action: action.slice(0, 80), target: target == null ? null : String(target).slice(0, 160), outcome, created_at: now() };
  const previousHash = db.prepare('SELECT event_hash FROM audit_events ORDER BY id DESC LIMIT 1').get()?.event_hash || 'GENESIS';
  const eventHash = auditDigest(row, previousHash);
  db.prepare('INSERT INTO audit_events(actor_id,actor_email,action,target,outcome,created_at,prev_hash,event_hash) VALUES(?,?,?,?,?,?,?,?)').run(row.actor_id,row.actor_email,row.action,row.target,row.outcome,row.created_at,previousHash,eventHash);
}
function verifyAuditChain() {
  const rows = db.prepare('SELECT id,actor_id,actor_email,action,target,outcome,created_at,prev_hash,event_hash FROM audit_events ORDER BY id').all();
  let previousHash = 'GENESIS';
  for (const row of rows) {
    const expected = auditDigest(row, previousHash);
    if (row.prev_hash !== previousHash || row.event_hash !== expected) return { valid: false, checkedEvents: rows.indexOf(row), brokenAtId: row.id };
    previousHash = row.event_hash;
  }
  return { valid: true, checkedEvents: rows.length, brokenAtId: null, chainHead: previousHash === 'GENESIS' ? null : previousHash.slice(0, 16) };
}
function productRow(row) { return { id: row.id, sku: row.sku, name: row.name, category: row.category, description: row.description, priceCents: row.price_cents, stock: Math.max(0, row.stock - row.reserved), active: Boolean(row.active), art: row.art, updatedAt: row.updated_at }; }
function staffProductRow(row) { return { ...productRow(row), totalStock: row.stock, reserved: row.reserved }; }
function orderRow(row, items) { return { id: row.id, number: row.number, status: row.status, paymentStatus: row.payment_status, subtotalCents: row.subtotal_cents, totalCents: row.total_cents, currency: row.currency, address: { name: row.address_name, line1: row.address_line1, city: row.address_city, postalCode: row.address_postal, country: row.address_country }, createdAt: row.created_at, expiresAt: row.expires_at, paidAt: row.paid_at, items }; }
function getOrder(orderId) {
  const row = db.prepare('SELECT * FROM orders WHERE id=?').get(orderId);
  if (!row) return null;
  const items = db.prepare('SELECT id,product_id AS productId,name,quantity,unit_price_cents AS unitPriceCents FROM order_items WHERE order_id=?').all(orderId);
  return orderRow(row, items);
}
const checkoutTtlMs = 30 * 60 * 1000;
function releasePendingOrder(orderId, nextStatus, req) {
  db.exec('BEGIN IMMEDIATE');
  try {
    const order = db.prepare("SELECT id,number FROM orders WHERE id=? AND payment_status='pending'").get(orderId);
    if (!order) { db.exec('ROLLBACK'); return false; }
    const items = db.prepare('SELECT product_id,quantity FROM order_items WHERE order_id=?').all(orderId);
    for (const item of items) db.prepare('UPDATE products SET reserved=MAX(0,reserved-?) WHERE id=?').run(item.quantity, item.product_id);
    db.prepare("UPDATE orders SET status=?,payment_status=? WHERE id=? AND payment_status='pending'").run(nextStatus, nextStatus, orderId);
    audit(`order_${nextStatus}`, req, order.number);
    db.exec('COMMIT');
    return true;
  } catch (error) { db.exec('ROLLBACK'); throw error; }
}
function expirePendingOrders() {
  db.prepare('DELETE FROM sessions WHERE expires_at<?').run(Date.now());
  db.prepare('DELETE FROM auth_attempts WHERE reset_at<?').run(Date.now());
  const legacy = db.prepare("SELECT id,created_at FROM orders WHERE payment_status='pending' AND expires_at IS NULL LIMIT 100").all();
  for (const order of legacy) db.prepare('UPDATE orders SET expires_at=? WHERE id=?').run(new Date(Date.parse(order.created_at) + checkoutTtlMs).toISOString(), order.id);
  const expired = db.prepare("SELECT id FROM orders WHERE payment_status='pending' AND expires_at IS NOT NULL AND expires_at<=? LIMIT 100").all(now());
  for (const order of expired) releasePendingOrder(order.id, 'expired', { user: null });
}
expirePendingOrders();
const expiryTimer = setInterval(expirePendingOrders, 60_000);
expiryTimer.unref();

const seedProducts = [
  ['CAM-001','Indoor security camera','Home security','Clear view, simple setup',4900,'camera',22],
  ['SNS-002','Smart entry sensor','Home security','Know when a door opens',2400,'sensor',36],
  ['USB-003','Encrypted USB drive','Privacy','Private files, on the go',1800,'usb',18],
  ['COV-004','Privacy webcam cover','Accessories','A tiny layer of privacy',600,'cover',50],
];
const seedProduct = db.prepare('INSERT OR IGNORE INTO products(sku,name,category,description,price_cents,art,stock,updated_at) VALUES(?,?,?,?,?,?,?,?)');
for (const p of seedProducts) seedProduct.run(...p.slice(0, 6), p[6], now());

async function seedAdmin() {
  if (db.prepare("SELECT id FROM users WHERE role='admin' LIMIT 1").get()) return;
  const email = (process.env.SHOPSAFE_BOOTSTRAP_ADMIN_EMAIL || 'admin@shopsafe.local').toLowerCase();
  const password = process.env.SHOPSAFE_BOOTSTRAP_ADMIN_PASSWORD || randomBytes(18).toString('base64url');
  const hash = await argon2.hash(password, { type: argon2.argon2id, memoryCost: 19456, timeCost: 2, parallelism: 1 });
  const createdAt = now();
  const existing = db.prepare('SELECT id FROM users WHERE email=?').get(email);
  if (existing) { db.prepare("UPDATE users SET role='admin',name=?,password_hash=? WHERE id=?").run('ShopSafe Administrator', hash, existing.id); db.prepare('DELETE FROM sessions WHERE user_id=?').run(existing.id); }
  else db.prepare("INSERT INTO users(email,name,password_hash,role,created_at) VALUES(?,? ,?,'admin',?)").run(email, 'ShopSafe Administrator', hash, createdAt);
  console.log('\nShopSafe local administrator bootstrap');
  console.log(`Email: ${email}`);
  console.log(`One-time password: ${password}`);
  console.log('Sign in and enroll MFA before using administrator features. Change this password after your first sign-in.\n');
}
await seedAdmin();
const dummyPasswordHash = await argon2.hash(randomBytes(24).toString('base64url'), { type: argon2.argon2id, memoryCost: 19456, timeCost: 2, parallelism: 1 });
function failedAccountAttempt(emailHash) {
  const current = db.prepare('SELECT attempts,reset_at FROM auth_attempts WHERE email_hash=?').get(emailHash);
  const attempts = current && current.reset_at > Date.now() ? current.attempts + 1 : 1;
  db.prepare('INSERT INTO auth_attempts(email_hash,attempts,reset_at) VALUES(?,?,?) ON CONFLICT(email_hash) DO UPDATE SET attempts=excluded.attempts,reset_at=excluded.reset_at').run(emailHash, attempts, Date.now() + 15 * 60_000);
}

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', process.env.TRUST_PROXY === '1' ? 1 : false);
app.use(helmet({ contentSecurityPolicy: production ? { directives: { defaultSrc: ["'self'"], scriptSrc: ["'self'"], styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'], fontSrc: ["'self'", 'https://fonts.gstatic.com'], imgSrc: ["'self'", 'data:'], connectSrc: ["'self'"], objectSrc: ["'none'"], frameAncestors: ["'none'"] } } : false, crossOriginEmbedderPolicy: false }));
app.use(express.json({ limit: '32kb', strict: true, verify: (req, res, buffer) => { req.rawBody = buffer.toString('utf8'); } }));
app.use(express.urlencoded({ extended: false, limit: '8kb', parameterLimit: 30 }));
app.use((req, res, next) => {
  res.setHeader('Cache-Control', 'no-store');
  if (['POST', 'PATCH', 'PUT', 'DELETE'].includes(req.method) && req.path !== '/api/provider/webhook') {
    const origin = req.get('origin');
    const expected = `${req.protocol}://${req.get('host')}`;
    if (origin && origin !== expected) return res.status(403).json({ error: 'This request origin is not allowed.' });
    const jar = cookies(req);
    if (!req.get('x-csrf-token') || !timingMatch(req.get('x-csrf-token'), jar['shopsafe-csrf'])) return res.status(403).json({ error: 'Your security token expired. Refresh and try again.' });
  }
  next();
});
const signInLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 8, standardHeaders: 'draft-8', legacyHeaders: false, message: { error: 'Too many sign-in attempts. Please wait and try again.' } });
const registerLimiter = rateLimit({ windowMs: 60 * 60 * 1000, limit: 10, standardHeaders: 'draft-8', legacyHeaders: false, message: { error: 'Too many account attempts. Please try again later.' } });
const writeLimiter = rateLimit({ windowMs: 60 * 1000, limit: 60, standardHeaders: 'draft-8', legacyHeaders: false, message: { error: 'Please slow down and try again.' } });
app.use('/api', writeLimiter);

function setGuestCsrf(req, res) { const token = cookies(req)['shopsafe-csrf'] || randomBytes(24).toString('base64url'); res.setHeader('Set-Cookie', `shopsafe-csrf=${encodeURIComponent(token)}; ${cookieOptions(60 * 60 * 8)}`); return token; }
function issueSession(userId, res, mfaVerified = false) {
  const token = randomBytes(32).toString('base64url'); const csrf = randomBytes(24).toString('base64url'); const expires = Date.now() + 8 * 60 * 60 * 1000;
  db.prepare('INSERT INTO sessions(token_hash,user_id,csrf_hash,mfa_verified_at,expires_at,created_at) VALUES(?,?,?,?,?,?)').run(sha256(token), userId, sha256(csrf), mfaVerified ? Date.now() : 0, expires, now());
  res.setHeader('Set-Cookie', [`shopsafe-session=${encodeURIComponent(token)}; HttpOnly; ${cookieOptions(8 * 60 * 60)}`, `shopsafe-csrf=${encodeURIComponent(csrf)}; ${cookieOptions(8 * 60 * 60)}`]);
  return csrf;
}
app.use(async (req, res, next) => {
  try {
    const token = cookies(req)['shopsafe-session'];
    if (!token) return next();
    const row = db.prepare('SELECT s.csrf_hash,s.mfa_verified_at,u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>?').get(sha256(token), Date.now());
    if (row) {
      if (['POST', 'PATCH', 'PUT', 'DELETE'].includes(req.method) && req.path !== '/api/provider/webhook' && !timingMatch(sha256(cookies(req)['shopsafe-csrf'] || ''), row.csrf_hash)) return res.status(403).json({ error: 'Your security token expired. Refresh and try again.' });
      req.tokenHash = sha256(token); req.sessionCsrfHash = row.csrf_hash; req.user = safeUser(row); req.userMfa = Boolean(row.mfa_enabled && row.mfa_verified_at);
    }
    next();
  } catch (e) { next(e); }
});
function requireAuth(req, res, next) { if (!req.user) return res.status(401).json({ error: 'Sign in to continue.' }); next(); }
function requireRole(...roles) { return (req, res, next) => {
  if (!req.user || !roles.includes(req.user.role)) { audit('authorization_denied', req, req.path, 'denied'); return res.status(403).json({ error: 'You do not have permission to access this area.' }); }
  if (req.user.role === 'admin' && !req.userMfa && !req.path.startsWith('/api/admin/mfa/')) { audit('privileged_mfa_required', req, req.path, 'denied'); return res.status(403).json({ error: 'Set up administrator MFA before using privileged features.' }); }
  next();
}; }
function fail(res, code, message) { return res.status(code).json({ error: message }); }
const validString = (v, max = 160) => typeof v === 'string' && v.trim().length > 0 && v.trim().length <= max;
function validAddress(address) { return address && ['name','line1','city','postalCode','country'].every((key) => validString(address[key], key === 'line1' ? 140 : 80)); }
function addressRow(row) { return { id: row.id, name: row.name, line1: row.line1, city: row.city, postalCode: row.postal_code, country: row.country }; }
const validPassword = (v) => typeof v === 'string' && v.length >= 12 && v.length <= 128 && /[A-Za-z]/.test(v) && /\d/.test(v) && /[^A-Za-z0-9]/.test(v);

app.get('/api/health', (req, res) => res.json({ status: 'ok', mode: 'local-demo', time: now() }));
app.get('/api/session', (req, res) => {
  const csrf = req.user ? cookies(req)['shopsafe-csrf'] : setGuestCsrf(req, res);
  res.json({ user: req.user || null, csrf });
});
app.get('/api/products', (req, res) => {
  const q = String(req.query.q || '').slice(0, 80);
  const rows = db.prepare(`SELECT * FROM products WHERE active=1 AND (name LIKE ? OR category LIKE ? OR description LIKE ?) ORDER BY id LIMIT 50`).all(`%${q}%`, `%${q}%`, `%${q}%`);
  res.json({ products: rows.map(productRow) });
});
app.get('/api/cart', requireAuth, (req, res) => {
  const rows = db.prepare('SELECT p.*,c.quantity,c.unit_price_cents_at_add FROM cart_items c JOIN products p ON p.id=c.product_id WHERE c.user_id=? ORDER BY p.id').all(req.user.id);
  const items = rows.map((row) => ({ product: productRow(row), quantity: row.quantity, previousPriceCents: row.unit_price_cents_at_add, priceChanged: row.unit_price_cents_at_add !== row.price_cents, unavailable: !row.active || row.quantity > row.stock - row.reserved }));
  res.json({ items, needsReview: items.some((item) => item.priceChanged || item.unavailable), subtotal: items.reduce((sum, i) => sum + i.product.priceCents * i.quantity, 0), count: items.reduce((sum, i) => sum + i.quantity, 0) });
});
app.post('/api/cart/accept-changes', requireAuth, (req, res) => {
  const rows = db.prepare('SELECT p.id,p.active,p.stock,p.reserved,c.quantity FROM cart_items c JOIN products p ON p.id=c.product_id WHERE c.user_id=?').all(req.user.id);
  if (rows.some((row) => !row.active || row.quantity > row.stock - row.reserved)) return fail(res, 409, 'Remove or reduce unavailable items before continuing.');
  db.prepare('UPDATE cart_items SET unit_price_cents_at_add=(SELECT price_cents FROM products WHERE products.id=cart_items.product_id) WHERE user_id=?').run(req.user.id);
  audit('cart_changes_accepted', req);
  res.json({ ok: true });
});

app.post('/api/auth/register', registerLimiter, async (req, res, next) => {
  try {
    const name = typeof req.body.name === 'string' ? req.body.name.trim() : ''; const email = typeof req.body.email === 'string' ? req.body.email.trim().toLowerCase() : ''; const password = req.body.password;
    if (!validString(name, 80) || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 180 || !validPassword(password)) return fail(res, 400, 'Enter your name, a valid email, and a password with at least 12 characters including a letter, number and symbol.');
    if (db.prepare('SELECT id FROM users WHERE email=?').get(email)) return fail(res, 409, 'An account with that email already exists.');
    const hash = await argon2.hash(password, { type: argon2.argon2id, memoryCost: 19456, timeCost: 2, parallelism: 1 });
    const result = db.prepare("INSERT INTO users(email,name,password_hash,role,created_at) VALUES(?,?,?,'customer',?)").run(email, name, hash, now());
    audit('account_registered', { user: { id: Number(result.lastInsertRowid), email } }, Number(result.lastInsertRowid));
    const csrf = issueSession(Number(result.lastInsertRowid), res);
    res.status(201).json({ user: safeUser(db.prepare('SELECT * FROM users WHERE id=?').get(Number(result.lastInsertRowid))), csrf });
  } catch (e) { if (String(e.message).includes('UNIQUE')) return fail(res, 409, 'An account with that email already exists.'); next(e); }
});
app.post('/api/auth/signin', signInLimiter, async (req, res, next) => {
  try {
    const email = typeof req.body.email === 'string' ? req.body.email.trim().toLowerCase() : '';
    const password = typeof req.body.password === 'string' ? req.body.password : '';
    if (email.length > 180 || password.length > 128) return fail(res, 401, 'Email or password could not be verified.');
    const emailHash = sha256(email);
    const accountLimit = db.prepare('SELECT attempts,reset_at FROM auth_attempts WHERE email_hash=?').get(emailHash);
    if (accountLimit && accountLimit.reset_at > Date.now() && accountLimit.attempts >= 8) return fail(res, 429, 'Too many sign-in attempts. Please wait and try again.');
    const row = db.prepare('SELECT * FROM users WHERE email=?').get(email);
    const valid = await argon2.verify(row?.password_hash || dummyPasswordHash, password).catch(() => false);
    if (!valid || !row) { failedAccountAttempt(emailHash); audit('sign_in_failed', { user: null }, email.slice(0, 120), 'denied'); return fail(res, 401, 'Email or password could not be verified.'); }
    if (row.mfa_enabled) {
      const code = String(req.body.code || '').replace(/\s/g, '');
      if (!code) return res.json({ requiresMfa: true });
      const checked = await verify({ secret: decryptValue(row.mfa_secret), token: code });
      if (!checked.valid) { failedAccountAttempt(emailHash); audit('mfa_sign_in_failed', { user: { id: row.id, email: row.email } }, null, 'denied'); return fail(res, 401, 'The verification code could not be verified.'); }
    }
    db.prepare('DELETE FROM auth_attempts WHERE email_hash=?').run(emailHash);
    const oldToken = cookies(req)['shopsafe-session']; if (oldToken) db.prepare('DELETE FROM sessions WHERE token_hash=?').run(sha256(oldToken));
    const csrf = issueSession(row.id, res, Boolean(row.mfa_enabled)); audit('sign_in', { user: safeUser(row) });
    res.json({ user: safeUser(row), csrf });
  } catch (e) { next(e); }
});
app.post('/api/auth/signout', requireAuth, (req, res) => {
  db.prepare('DELETE FROM sessions WHERE token_hash=?').run(req.tokenHash); audit('sign_out', req);
  res.setHeader('Set-Cookie', [`shopsafe-session=; HttpOnly; ${cookieOptions(0)}`, `shopsafe-csrf=; ${cookieOptions(0)}`]); res.json({ ok: true });
});

app.patch('/api/profile', requireAuth, async (req, res, next) => {
  try {
    const name = typeof req.body.name === 'string' ? req.body.name.trim() : '';
    if (!validString(name, 80)) return fail(res, 400, 'Enter a name up to 80 characters.');
    let passwordChanged = false;
    if (req.body.newPassword) {
      const currentPassword = typeof req.body.currentPassword === 'string' ? req.body.currentPassword : '';
      const row = db.prepare('SELECT password_hash FROM users WHERE id=?').get(req.user.id);
      if (!(await argon2.verify(row.password_hash, currentPassword).catch(() => false))) return fail(res, 400, 'Your current password could not be verified.');
      if (!validPassword(req.body.newPassword)) return fail(res, 400, 'Choose a password with at least 12 characters including a letter, number and symbol.');
      const hash = await argon2.hash(req.body.newPassword, { type: argon2.argon2id, memoryCost: 19456, timeCost: 2, parallelism: 1 });
      db.prepare('UPDATE users SET name=?,password_hash=? WHERE id=?').run(name, hash, req.user.id);
      // Revoke every existing token, including the one authenticated with the old
      // password, then issue a fresh session for this response.
      db.prepare('DELETE FROM sessions WHERE user_id=?').run(req.user.id); passwordChanged = true;
      audit('password_changed', req, req.user.id);
    } else db.prepare('UPDATE users SET name=? WHERE id=?').run(name, req.user.id);
    audit('profile_updated', req, req.user.id);
    const csrf = passwordChanged ? issueSession(req.user.id, res, req.userMfa) : undefined;
    res.json({ ok: true, passwordChanged, ...(csrf ? { csrf } : {}) });
  } catch (e) { next(e); }
});
app.get('/api/addresses', requireAuth, (req, res) => res.json({ addresses: db.prepare('SELECT * FROM addresses WHERE user_id=? ORDER BY id DESC LIMIT 20').all(req.user.id).map(addressRow) }));
app.delete('/api/addresses/:id', requireAuth, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isSafeInteger(id) || db.prepare('DELETE FROM addresses WHERE id=? AND user_id=?').run(id, req.user.id).changes !== 1) return fail(res, 404, 'Address not found.');
  audit('address_removed', req, id); res.json({ ok: true });
});

app.post('/api/cart/items', requireAuth, (req, res) => {
  const productId = Number(req.body.productId), quantity = Number(req.body.quantity);
  if (!Number.isSafeInteger(productId) || productId < 1 || !Number.isSafeInteger(quantity) || quantity < 1 || quantity > 99) return fail(res, 400, 'Choose a valid product and quantity.');
  const product = db.prepare('SELECT id,price_cents,stock,reserved,active FROM products WHERE id=?').get(productId);
  if (!product || !product.active) return fail(res, 404, 'This product is unavailable.');
  const current = db.prepare('SELECT quantity FROM cart_items WHERE user_id=? AND product_id=?').get(req.user.id, productId)?.quantity || 0;
  if (current + quantity > Math.min(99, product.stock - product.reserved)) return fail(res, 409, 'There is not enough stock for that quantity.');
  db.prepare('INSERT INTO cart_items(user_id,product_id,quantity,unit_price_cents_at_add) VALUES(?,?,?,?) ON CONFLICT(user_id,product_id) DO UPDATE SET quantity=quantity+excluded.quantity').run(req.user.id, productId, quantity, product.price_cents);
  res.json({ ok: true });
});
app.patch('/api/cart/items/:id', requireAuth, (req, res) => {
  const id = Number(req.params.id), quantity = Number(req.body.quantity);
  if (!Number.isSafeInteger(id) || !Number.isSafeInteger(quantity) || quantity < 0 || quantity > 99) return fail(res, 400, 'Choose a valid quantity.');
  const item = db.prepare('SELECT c.quantity,p.stock,p.reserved,p.active FROM cart_items c JOIN products p ON p.id=c.product_id WHERE c.user_id=? AND c.product_id=?').get(req.user.id, id);
  if (!item) return fail(res, 404, 'This cart item is unavailable.');
  if (quantity === 0) db.prepare('DELETE FROM cart_items WHERE user_id=? AND product_id=?').run(req.user.id, id);
  else { if (!item.active || quantity > Math.min(99, item.stock - item.reserved)) return fail(res, 409, 'The requested quantity is no longer available.'); db.prepare('UPDATE cart_items SET quantity=? WHERE user_id=? AND product_id=?').run(quantity, req.user.id, id); }
  res.json({ ok: true });
});
app.delete('/api/cart/items/:id', requireAuth, (req, res) => { db.prepare('DELETE FROM cart_items WHERE user_id=? AND product_id=?').run(req.user.id, Number(req.params.id)); res.json({ ok: true }); });

app.post('/api/checkout', requireAuth, (req, res) => {
  if (production) return fail(res, 503, 'Checkout is disabled until a real hosted provider is configured.');
  let address = req.body.address || {};
  if (req.body.addressId !== undefined && req.body.addressId !== null) {
    const addressId = Number(req.body.addressId);
    if (!Number.isSafeInteger(addressId)) return fail(res, 400, 'Choose a valid delivery address.');
    const saved = db.prepare('SELECT * FROM addresses WHERE id=? AND user_id=?').get(addressId, req.user.id);
    if (!saved) return fail(res, 404, 'Delivery address not found.');
    address = addressRow(saved);
  }
  if (!validAddress(address)) return fail(res, 400, 'Complete each delivery address field.');
  const checkoutKey = req.body.checkoutKey;
  if (typeof checkoutKey !== 'string' || !/^[0-9a-f]{8}-[0-9a-f-]{27,40}$/i.test(checkoutKey)) return fail(res, 400, 'Refresh checkout and try again.');
  try {
    db.exec('BEGIN IMMEDIATE');
    const previous = db.prepare('SELECT id FROM orders WHERE user_id=? AND checkout_key=?').get(req.user.id, checkoutKey);
    if (previous) { db.exec('COMMIT'); return res.json({ order: getOrder(previous.id), idempotent: true }); }
    const cart = db.prepare('SELECT p.id,p.name,p.price_cents,p.stock,p.reserved,p.active,c.quantity,c.unit_price_cents_at_add FROM cart_items c JOIN products p ON p.id=c.product_id WHERE c.user_id=?').all(req.user.id);
    if (!cart.length) throw new Error('EMPTY_CART');
    if (cart.some((p) => !p.active || p.quantity > p.stock - p.reserved)) throw new Error('STOCK_CHANGED');
    if (cart.some((p) => p.unit_price_cents_at_add !== p.price_cents)) throw new Error('PRICE_CHANGED');
    const total = cart.reduce((sum, p) => sum + p.price_cents * p.quantity, 0);
    if (!Number.isSafeInteger(total) || total < 1 || total > 100000000) throw new Error('INVALID_TOTAL');
    const time = now(); const expiresAt = new Date(Date.now() + checkoutTtlMs).toISOString();
    const number = `SS-${new Date().getFullYear()}-${randomBytes(5).toString('hex').toUpperCase()}`;
    if (!req.body.addressId && req.body.saveAddress) db.prepare('INSERT INTO addresses(user_id,name,line1,city,postal_code,country,created_at) VALUES(?,?,?,?,?,?,?)').run(req.user.id, address.name.trim(), address.line1.trim(), address.city.trim(), address.postalCode.trim(), address.country.trim(), time);
    for (const p of cart) { const reserved = db.prepare('UPDATE products SET reserved=reserved+? WHERE id=? AND active=1 AND stock-reserved>=?').run(p.quantity, p.id, p.quantity); if (Number(reserved.changes) !== 1) throw new Error('STOCK_CHANGED'); }
    const created = db.prepare("INSERT INTO orders(user_id,number,status,payment_status,subtotal_cents,total_cents,currency,address_name,address_line1,address_city,address_postal,address_country,created_at,expires_at,checkout_key) VALUES(?,?,'pending','pending',?,?,'USD',?,?,?,?,?,?,?,?)").run(req.user.id, number, total, total, address.name.trim(), address.line1.trim(), address.city.trim(), address.postalCode.trim(), address.country.trim(), time, expiresAt, checkoutKey);
    const orderId = Number(created.lastInsertRowid); const insertItem = db.prepare('INSERT INTO order_items(order_id,product_id,name,quantity,unit_price_cents) VALUES(?,?,?,?,?)');
    for (const p of cart) insertItem.run(orderId, p.id, p.name, p.quantity, p.price_cents);
    db.prepare('DELETE FROM cart_items WHERE user_id=?').run(req.user.id); audit('order_created', req, number); db.exec('COMMIT');
    res.status(201).json({ order: getOrder(orderId) });
  } catch (e) { try { db.exec('ROLLBACK'); } catch {} if (e.message === 'EMPTY_CART') return fail(res, 400, 'Your cart is empty.'); if (e.message === 'PRICE_CHANGED') return fail(res, 409, 'A product price changed. Review and accept the new cart total before checkout.'); if (e.message === 'STOCK_CHANGED') return fail(res, 409, 'Stock changed while validating your order. Review your cart and try again.'); if (e.message === 'INVALID_TOTAL') return fail(res, 400, 'The order total could not be calculated.'); throw e; }
});
app.post('/api/orders/:id/cancel', requireAuth, (req, res) => {
  const id = Number(req.params.id);
  const order = db.prepare('SELECT id FROM orders WHERE id=? AND user_id=?').get(id, req.user.id);
  if (!order) return fail(res, 404, 'Order not found.');
  if (!releasePendingOrder(id, 'cancelled', req)) return fail(res, 409, 'This order is no longer awaiting payment.');
  res.json({ order: getOrder(id) });
});
app.post('/api/orders/:id/retry', requireAuth, (req, res) => {
  const id = Number(req.params.id);
  const order = db.prepare('SELECT * FROM orders WHERE id=? AND user_id=?').get(id, req.user.id);
  if (!order) return fail(res, 404, 'Order not found.');
  if (!['failed', 'cancelled', 'expired'].includes(order.payment_status)) return fail(res, 409, 'This order cannot be retried.');
  if (db.prepare('SELECT 1 FROM cart_items WHERE user_id=? LIMIT 1').get(req.user.id)) return fail(res, 409, 'Review your existing cart before retrying this order.');
  const items = db.prepare('SELECT i.product_id,i.quantity,i.unit_price_cents,p.active,p.stock,p.reserved FROM order_items i JOIN products p ON p.id=i.product_id WHERE i.order_id=?').all(id);
  if (!items.length || items.some((item) => !item.active || item.stock - item.reserved < item.quantity)) return fail(res, 409, 'An item is unavailable. Start a new cart from the catalogue.');
  db.exec('BEGIN IMMEDIATE');
  try { for (const item of items) db.prepare('INSERT INTO cart_items(user_id,product_id,quantity,unit_price_cents_at_add) VALUES(?,?,?,?)').run(req.user.id, item.product_id, item.quantity, item.unit_price_cents); audit('order_retry_started', req, order.number); db.exec('COMMIT'); }
  catch (error) { db.exec('ROLLBACK'); throw error; }
  res.json({ ok: true });
});
app.get('/api/orders', requireAuth, (req, res) => {
  const rows = db.prepare('SELECT o.*,COUNT(i.id) AS item_count FROM orders o LEFT JOIN order_items i ON i.order_id=o.id WHERE o.user_id=? GROUP BY o.id ORDER BY o.created_at DESC LIMIT 50').all(req.user.id);
  res.json({ orders: rows.map((o) => ({ id: o.id, number: o.number, paymentStatus: o.payment_status, status: o.status, totalCents: o.total_cents, currency: o.currency, itemCount: o.item_count, createdAt: o.created_at })) });
});
app.get('/api/orders/:id', requireAuth, (req, res) => {
  const id = Number(req.params.id); const row = db.prepare('SELECT * FROM orders WHERE id=? AND user_id=?').get(id, req.user.id);
  if (!row) return fail(res, 404, 'Order not found.');
  const items = db.prepare('SELECT id,product_id AS productId,name,quantity,unit_price_cents AS unitPriceCents FROM order_items WHERE order_id=?').all(id);
  res.json({ order: orderRow(row, items) });
});

function settlePayment(payload, signature, res) {
  const expected = createHmac('sha256', webhookSecret).update(payload).digest('hex');
  if (!timingMatch(expected, signature)) { audit('payment_callback_invalid_signature', { user: null }, null, 'denied'); return fail(res, 401, 'Payment confirmation could not be verified.'); }
  let data;
  try { data = JSON.parse(payload); } catch { return fail(res, 400, 'Payment confirmation is malformed.'); }
  if (!Number.isSafeInteger(data.timestamp) || Math.abs(Date.now() - data.timestamp) > 5 * 60 * 1000) return fail(res, 400, 'Payment confirmation expired.');
  const orderId = Number(data.orderId); const row = db.prepare('SELECT * FROM orders WHERE id=?').get(orderId);
  if (!row || row.total_cents !== data.amountCents || row.currency !== data.currency || !validString(data.reference, 120) || !validString(data.nonce, 120) || !['success','failure'].includes(data.result)) { audit('payment_callback_mismatch', { user: null }, orderId, 'denied'); return fail(res, 400, 'Payment details do not match this order.'); }
  if (row.payment_status === 'paid') return res.json({ order: getOrder(orderId), idempotent: true });
  if (row.payment_status !== 'pending' || (row.expires_at && row.expires_at <= now())) { audit('payment_callback_closed_order', { user: null }, orderId, 'denied'); return fail(res, 409, 'This order is no longer awaiting payment.'); }
  try {
    db.exec('BEGIN IMMEDIATE');
    db.prepare('INSERT INTO payment_callbacks(nonce,order_id,created_at) VALUES(?,?,?)').run(data.nonce, orderId, now());
    if (data.result === 'success') {
      const items = db.prepare('SELECT product_id,quantity FROM order_items WHERE order_id=?').all(orderId);
      for (const item of items) {
        const updated = db.prepare('UPDATE products SET stock=stock-?,reserved=reserved-? WHERE id=? AND stock>=? AND reserved>=?').run(item.quantity, item.quantity, item.product_id, item.quantity, item.quantity);
        if (Number(updated.changes) !== 1) throw new Error('STOCK_COMMIT_FAILED');
      }
      db.prepare("UPDATE orders SET status='confirmed',payment_status='paid',provider_reference=?,paid_at=? WHERE id=? AND payment_status='pending'").run(data.reference, now(), orderId);
      audit('payment_verified', { user: null }, row.number);
    } else {
      const items = db.prepare('SELECT product_id,quantity FROM order_items WHERE order_id=?').all(orderId);
      for (const item of items) db.prepare('UPDATE products SET reserved=MAX(0,reserved-?) WHERE id=?').run(item.quantity, item.product_id);
      db.prepare("UPDATE orders SET status='payment_not_confirmed',payment_status='failed',provider_reference=? WHERE id=? AND payment_status='pending'").run(data.reference, orderId);
      audit('payment_not_confirmed', { user: null }, row.number, 'denied');
    }
    db.exec('COMMIT'); return res.json({ order: getOrder(orderId) });
  } catch (e) { try { db.exec('ROLLBACK'); } catch {} if (String(e.message).includes('UNIQUE')) return fail(res, 409, 'This payment confirmation has already been used.'); if (e.message === 'STOCK_COMMIT_FAILED') return fail(res, 409, 'The order could not be fulfilled because stock changed.'); throw e; }
}
app.post('/api/provider/webhook', (req, res) => {
  if (production || !req.get('x-shopsafe-signature')) return fail(res, 404, 'Sandbox callback is not available.');
  return settlePayment(req.rawBody || '', req.get('x-shopsafe-signature'), res);
});
app.post('/api/orders/:id/payment-session', requireAuth, (req, res) => {
  if (production) return fail(res, 503, 'A live payment provider is not configured for this university demo.');
  const id = Number(req.params.id);
  const order = db.prepare('SELECT * FROM orders WHERE id=? AND user_id=?').get(id, req.user.id);
  if (!order) return fail(res, 404, 'Order not found.');
  if (order.payment_status !== 'pending' || (order.expires_at && order.expires_at <= now())) return fail(res, 409, 'This order is no longer awaiting payment.');
  const shopOrigin = `${req.protocol}://${req.get('host')}`;
  if (!/^http:\/\/(localhost|127\.0\.0\.1):\d+$/.test(shopOrigin)) return fail(res, 400, 'The local sandbox must be opened through localhost.');
  const token = sandboxSession(order, webhookSecret, shopOrigin);
  res.json({ url: `http://127.0.0.1:${sandboxPort}/checkout?token=${encodeURIComponent(token)}` });
});

app.get('/api/staff/products', requireAuth, requireRole('staff','admin'), (req, res) => res.json({ products: db.prepare('SELECT * FROM products ORDER BY id').all().map(staffProductRow) }));
function validateProduct(body) {
  const name = typeof body.name === 'string' ? body.name.trim() : ''; const category = typeof body.category === 'string' ? body.category.trim() : ''; const description = typeof body.description === 'string' ? body.description.trim() : '';
  const price = Number(body.price); const stock = Number(body.stock); const art = ['camera','sensor','usb','cover'].includes(body.art) ? body.art : 'camera';
  if (!validString(name, 100) || !validString(category, 40) || !validString(description, 240) || !Number.isFinite(price) || price < 0.01 || price > 100000 || !Number.isSafeInteger(Math.round(price * 100)) || !Number.isSafeInteger(stock) || stock < 0 || stock > 1000000) return null;
  return { name, category, description, priceCents: Math.round(price * 100), stock, art };
}
app.post('/api/staff/products', requireAuth, requireRole('staff','admin'), (req, res) => {
  const p = validateProduct(req.body); if (!p) return fail(res, 400, 'Check the product fields and try again.');
  const sku = `SS-${randomBytes(4).toString('hex').toUpperCase()}`;
  const r = db.prepare('INSERT INTO products(sku,name,category,description,price_cents,stock,art,active,updated_at) VALUES(?,?,?,?,?,?,?,1,?)').run(sku,p.name,p.category,p.description,p.priceCents,p.stock,p.art,now());
  audit('product_created', req, sku); res.status(201).json({ product: productRow(db.prepare('SELECT * FROM products WHERE id=?').get(Number(r.lastInsertRowid))) });
});
app.patch('/api/staff/products/:id', requireAuth, requireRole('staff','admin'), (req, res) => {
  const id = Number(req.params.id); const p = validateProduct(req.body); const existing = db.prepare('SELECT * FROM products WHERE id=?').get(id);
  if (!existing) return fail(res, 404, 'Product not found.'); if (!p || p.stock < existing.reserved) return fail(res, 400, 'Check the product fields. Stock cannot be lower than active reservations.');
  db.prepare('UPDATE products SET name=?,category=?,description=?,price_cents=?,stock=?,art=?,updated_at=? WHERE id=?').run(p.name,p.category,p.description,p.priceCents,p.stock,p.art,now(),id);
  audit('product_updated', req, existing.sku); res.json({ product: productRow(db.prepare('SELECT * FROM products WHERE id=?').get(id)) });
});
app.patch('/api/staff/products/:id/activation', requireAuth, requireRole('staff','admin'), (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isSafeInteger(id) || typeof req.body.active !== 'boolean') return fail(res, 400, 'Choose a valid product and availability state.');
  const existing = db.prepare('SELECT id,sku,active FROM products WHERE id=?').get(id);
  if (!existing) return fail(res, 404, 'Product not found.');
  db.prepare('UPDATE products SET active=?,updated_at=? WHERE id=?').run(Number(req.body.active), now(), id);
  audit(req.body.active ? 'product_activated' : 'product_deactivated', req, existing.sku);
  res.json({ product: productRow(db.prepare('SELECT * FROM products WHERE id=?').get(id)) });
});
app.post('/api/staff/products/:id/stock', requireAuth, requireRole('staff','admin'), (req, res) => {
  const id = Number(req.params.id), adjustment = Number(req.body.adjustment), reason = typeof req.body.reason === 'string' ? req.body.reason.trim() : '';
  const product = db.prepare('SELECT * FROM products WHERE id=?').get(id);
  if (!product) return fail(res, 404, 'Product not found.'); if (!Number.isSafeInteger(adjustment) || adjustment === 0 || Math.abs(adjustment) > 100000 || !validString(reason, 160)) return fail(res, 400, 'Enter a non-zero adjustment and a reason.');
  if (product.stock + adjustment < product.reserved || product.stock + adjustment < 0) return fail(res, 409, 'The adjustment would conflict with reserved orders.');
  db.prepare('UPDATE products SET stock=stock+?,updated_at=? WHERE id=?').run(adjustment,now(),id); audit('inventory_adjusted', req, `${product.sku}: ${adjustment}; ${reason}`); res.json({ ok: true });
});

app.get('/api/admin/users', requireAuth, requireRole('admin'), (req, res) => res.json({ users: db.prepare('SELECT id,name,email,role,created_at AS createdAt FROM users ORDER BY created_at DESC LIMIT 200').all() }));
app.patch('/api/admin/users/:id/role', requireAuth, requireRole('admin'), (req, res) => {
  const id = Number(req.params.id), role = req.body.role; if (!Number.isSafeInteger(id) || !['customer','staff','admin','operator'].includes(role)) return fail(res, 400, 'Choose a valid role.'); if (id === req.user.id) return fail(res, 400, 'You cannot change your own role.');
  const target = db.prepare('SELECT id,email,role FROM users WHERE id=?').get(id); if (!target) return fail(res, 404, 'User not found.');
  db.exec('BEGIN IMMEDIATE'); try { db.prepare('UPDATE users SET role=? WHERE id=?').run(role,id); db.prepare('DELETE FROM sessions WHERE user_id=?').run(id); audit('role_changed', req, `${target.email}: ${target.role} -> ${role}`); db.exec('COMMIT'); } catch (e) { db.exec('ROLLBACK'); throw e; }
  res.json({ ok: true });
});
app.get('/api/admin/audit', requireAuth, requireRole('admin'), (req, res) => res.json({ events: db.prepare('SELECT id,actor_email AS actorEmail,action,target,outcome,created_at AS createdAt FROM audit_events ORDER BY id DESC LIMIT 100').all() }));
app.get('/api/admin/audit-integrity', requireAuth, requireRole('admin'), (req, res) => res.json(verifyAuditChain()));
app.get('/api/admin/mfa/status', requireAuth, requireRole('admin'), (req, res) => { const row = db.prepare('SELECT mfa_enabled FROM users WHERE id=?').get(req.user.id); res.json({ enabled: Boolean(row?.mfa_enabled) }); });
app.post('/api/admin/mfa/setup', requireAuth, requireRole('admin'), async (req, res, next) => {
  try { const secret = generateSecret(); const uri = generateURI({ issuer: 'ShopSafe', label: req.user.email, secret }); const qr = await QRCode.toDataURL(uri, { width: 180, margin: 1 }); db.prepare('UPDATE users SET mfa_secret=?,mfa_enabled=0 WHERE id=?').run(encryptValue(secret),req.user.id); audit('mfa_setup_started', req); res.json({ secret, qr, uri }); } catch (e) { next(e); }
});
app.post('/api/admin/mfa/verify', requireAuth, requireRole('admin'), async (req, res, next) => {
  try { const row = db.prepare('SELECT mfa_secret,mfa_enabled FROM users WHERE id=?').get(req.user.id); const code = String(req.body.code || '').replace(/\s/g,''); if (!row?.mfa_secret || !/^\d{6}$/.test(code) || !(await verify({ secret: decryptValue(row.mfa_secret), token: code })).valid) { audit('mfa_setup_failed', req, null, 'denied'); return fail(res, 400, 'The authenticator code could not be verified.'); } db.prepare('UPDATE users SET mfa_enabled=1 WHERE id=?').run(req.user.id); db.prepare('UPDATE sessions SET mfa_verified_at=? WHERE token_hash=?').run(Date.now(), req.tokenHash); audit('mfa_enabled', req); res.json({ ok: true }); } catch (e) { next(e); }
});
app.post('/api/admin/mfa/disable', requireAuth, requireRole('admin'), async (req, res, next) => {
  try { const row = db.prepare('SELECT password_hash,mfa_secret FROM users WHERE id=?').get(req.user.id); const ok = await argon2.verify(row.password_hash, String(req.body.password || '')).catch(() => false); const valid = await verify({ secret: decryptValue(row.mfa_secret), token: String(req.body.code || '') }); if (!ok || !valid.valid) return fail(res, 401, 'The password or verification code could not be verified.'); db.prepare('UPDATE users SET mfa_secret=NULL,mfa_enabled=0 WHERE id=?').run(req.user.id); db.prepare('DELETE FROM sessions WHERE user_id=?').run(req.user.id); audit('mfa_disabled', req, req.user.id, 'denied'); res.json({ ok: true }); } catch (e) { next(e); }
});
app.get('/api/ops/health', requireAuth, requireRole('operator','admin'), (req, res) => res.json({ status:'ok', database:'available', storage:'local private directory', payment:production ? 'unconfigured' : 'hosted sandbox', pendingOrders:db.prepare("SELECT COUNT(*) AS n FROM orders WHERE payment_status='pending'").get().n, failedSignIns:db.prepare("SELECT COUNT(*) AS n FROM audit_events WHERE action='sign_in_failed' AND created_at>=?").get(new Date(Date.now()-86400000).toISOString()).n, createdAt:now() }));
app.get('/api/ops/alerts', requireAuth, requireRole('operator','admin'), (req, res) => {
  const since = new Date(Date.now() - 86_400_000).toISOString();
  const count = (action) => db.prepare('SELECT COUNT(*) AS n FROM audit_events WHERE action=? AND created_at>=?').get(action, since).n;
  const failedSignIns = count('sign_in_failed') + count('mfa_sign_in_failed');
  const invalidCallbacks = count('payment_callback_invalid_signature') + count('payment_callback_mismatch');
  const failedRestores = count('backup_restore_test_failed');
  const expiredOrders = count('order_expired');
  const alerts = [];
  if (failedSignIns >= 5) alerts.push({ level: 'warning', title: 'Repeated sign-in failures', detail: `${failedSignIns} in the past 24 hours` });
  if (invalidCallbacks) alerts.push({ level: 'danger', title: 'Rejected payment callbacks', detail: `${invalidCallbacks} in the past 24 hours` });
  if (failedRestores) alerts.push({ level: 'danger', title: 'Backup restore test failed', detail: `${failedRestores} in the past 24 hours` });
  if (expiredOrders) alerts.push({ level: 'warning', title: 'Orders expired before payment', detail: `${expiredOrders} in the past 24 hours` });
  res.json({ alerts, checkedAt: now() });
});
app.get('/api/ops/events', requireAuth, requireRole('operator','admin'), (req, res) => {
  const events = db.prepare('SELECT id,actor_email AS actorEmail,action,target,outcome,created_at AS createdAt FROM audit_events ORDER BY id DESC LIMIT 100').all();
  res.json({ events });
});
app.get('/api/ops/backups', requireAuth, requireRole('operator','admin'), async (req, res, next) => {
  try { const names = (await readdir(backupDir)).filter((name) => /^shopsafe-\d{14}-[0-9a-f]{6}\.ssbak$/.test(name)).sort().reverse().slice(0, 30); const backups = await Promise.all(names.map(async (name) => ({ name, bytes: (await stat(path.join(backupDir, name))).size }))); res.json({ backups }); }
  catch (error) { next(error); }
});
app.get('/api/ops/backups/:name/download', requireAuth, requireRole('operator','admin'), (req, res) => {
  if (!/^shopsafe-\d{14}-[0-9a-f]{6}\.ssbak$/.test(req.params.name)) return fail(res, 400, 'Choose a valid ShopSafe backup.');
  audit('backup_downloaded', req, req.params.name);
  res.download(path.join(backupDir, req.params.name), req.params.name, (error) => { if (error && !res.headersSent) fail(res, 404, 'Backup not found.'); });
});
app.post('/api/ops/backups', requireAuth, requireRole('operator','admin'), async (req, res, next) => {
  const stamp = new Date().toISOString().replace(/[-:TZ.]/g,'').slice(0,14);
  const basename = `shopsafe-${stamp}-${randomBytes(3).toString('hex')}`;
  const snapshotPath = path.join(backupDir, `${basename}.sqlite`);
  try {
    db.exec(`VACUUM INTO '${snapshotPath.replaceAll('\\','/').replaceAll("'", "''")}'`);
    const encrypted = encryptBackup(await readFile(snapshotPath));
    await writeFile(path.join(backupDir, `${basename}.ssbak`), encrypted, { flag: 'wx' });
    audit('backup_created', req, basename);
    res.status(201).json({ backup: { name: `${basename}.ssbak`, createdAt: now(), location: 'encrypted private local backup directory' } });
  } catch (error) { next(error); }
  finally { await unlink(snapshotPath).catch(() => {}); }
});
app.post('/api/ops/backups/:name/restore-test', requireAuth, requireRole('operator','admin'), async (req, res, next) => {
  if (!/^shopsafe-\d{14}-[0-9a-f]{6}\.ssbak$/.test(req.params.name)) return fail(res, 400, 'Choose a valid ShopSafe backup.');
  const temporaryPath = path.join(privateDir, `restore-test-${randomUUID()}.sqlite`);
  let restored;
  try {
    const plaintext = decryptBackup(await readFile(path.join(backupDir, req.params.name)));
    await writeFile(temporaryPath, plaintext, { flag: 'wx' });
    restored = new DatabaseSync(temporaryPath);
    const integrity = restored.prepare('PRAGMA integrity_check').get()?.integrity_check;
    if (integrity !== 'ok') throw new Error('The restored database failed its integrity check.');
    const tables = ['users', 'products', 'orders', 'order_items', 'audit_events'];
    const counts = Object.fromEntries(tables.map((table) => [table, restored.prepare(`SELECT COUNT(*) AS count FROM ${table}`).get().count]));
    audit('backup_restore_test_verified', req, req.params.name);
    res.json({ ok: true, integrity, counts, testedAt: now(), environment: 'isolated temporary database' });
  } catch (error) { audit('backup_restore_test_failed', req, req.params.name, 'denied'); next(error); }
  finally { restored?.close(); await unlink(temporaryPath).catch(() => {}); }
});

app.use('/api', (req, res) => res.status(404).json({ error: 'That ShopSafe endpoint was not found.' }));
app.use((err, req, res, next) => {
  console.error('ShopSafe request failed:', err?.message || 'unknown error');
  if (res.headersSent) return next(err);
  if (err?.type === 'entity.parse.failed') return res.status(400).json({ error: 'The request body is not valid JSON.' });
  if (err?.type === 'entity.too.large') return res.status(413).json({ error: 'The request body is too large.' });
  res.status(500).json({ error: 'ShopSafe could not complete that request. Please try again.' });
});

const server = createServer(app);
if (!production) {
  const vite = await createViteServer({ server: { middlewareMode: true, fs: { deny: ['.env', '.env.*', '*.{crt,pem}', '**/.git/**', 'data/**', '**/*.sqlite', '**/.private/**'] }, hmr: { server } }, appType: 'custom' });
  app.use(vite.middlewares);
  app.use((req, res, next) => { vite.transformIndexHtml(req.originalUrl, '<!doctype html><html><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>ShopSafe</title></head><body><div id="root"></div><script type="module" src="/src/main.jsx"></script></body></html>').then((html) => res.status(200).set({ 'Content-Type':'text/html' }).end(html)).catch(next); });
} else {
  app.use(express.static(path.join(root, 'dist/client'), { dotfiles:'deny', index:false, maxAge:'1h' }));
  app.use((req, res, next) => res.sendFile(path.join(root, 'dist/client/index.html'), (err) => { if (err) next(err); }));
}
const port = Number(process.env.PORT || 4173);
server.listen(port, '127.0.0.1', () => console.log(`ShopSafe is running at http://localhost:${port}`));
const sandboxServer = production ? null : startSandboxProvider({ secret: webhookSecret, port: sandboxPort });
process.on('SIGINT', () => { db.close(); sandboxServer?.close(); server.close(() => process.exit(0)); });
process.on('SIGTERM', () => { db.close(); sandboxServer?.close(); server.close(() => process.exit(0)); });
