import assert from 'node:assert/strict';
import { createHmac, randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { generate } from 'otplib';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';

const appPort = 43173;
const sandboxPort = 43174;
const origin = `http://127.0.0.1:${appPort}`;
const webhookSecret = 'integration-test-webhook-secret';
const adminEmail = 'admin@integration.test';
const adminPassword = 'Admin-Secure-123!';
let child;
let dataDir;
let adminClient;

class Client {
  constructor() { this.cookies = new Map(); this.csrf = ''; }
  absorb(response) {
    const values = response.headers.getSetCookie?.() || [];
    for (const header of values) {
      const [pair] = header.split(';');
      const index = pair.indexOf('=');
      this.cookies.set(pair.slice(0, index), decodeURIComponent(pair.slice(index + 1)));
    }
    this.csrf = this.cookies.get('shopsafe-csrf') || this.csrf;
  }
  async request(pathname, { method = 'GET', body, csrf = true, headers = {} } = {}) {
    const cookie = [...this.cookies].map(([key, value]) => `${key}=${encodeURIComponent(value)}`).join('; ');
    const response = await fetch(origin + pathname, {
      method,
      headers: {
        ...(body === undefined ? {} : { 'content-type': 'application/json' }),
        ...(cookie ? { cookie } : {}),
        ...(csrf && !['GET', 'HEAD'].includes(method) && this.csrf ? { 'x-csrf-token': this.csrf } : {}),
        ...headers,
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    this.absorb(response);
    const data = await response.json().catch(() => null);
    return { response, data };
  }
  async seed() {
    const result = await this.request('/api/session');
    assert.equal(result.response.status, 200);
    return result.data;
  }
}

async function waitForServer() {
  for (let attempt = 0; attempt < 80; attempt += 1) {
    try { if ((await fetch(`${origin}/api/health`)).ok) return; } catch {}
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error('ShopSafe integration server did not start.');
}

test.before(async () => {
  dataDir = await mkdtemp(path.join(tmpdir(), 'shopsafe-integration-'));
  child = spawn(process.execPath, ['server.mjs'], {
    cwd: new URL('..', import.meta.url),
    env: {
      ...process.env,
      PORT: String(appPort),
      SHOPSAFE_SANDBOX_PORT: String(sandboxPort),
      SHOPSAFE_DATA_DIR: dataDir,
      PAYMENT_WEBHOOK_SECRET: webhookSecret,
      SHOPSAFE_BOOTSTRAP_ADMIN_EMAIL: adminEmail,
      SHOPSAFE_BOOTSTRAP_ADMIN_PASSWORD: adminPassword,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let errors = '';
  child.stderr.on('data', (chunk) => { errors += chunk; });
  child.on('exit', (code) => { if (code && errors) process.stderr.write(errors); });
  await waitForServer();
});

test.after(async () => {
  child?.kill('SIGTERM');
  await new Promise((resolve) => child?.once('exit', resolve));
  await rm(dataDir, { recursive: true, force: true });
});

test('CSRF, session rotation, role enforcement, inventory, ownership and webhook integrity', async () => {
  const alice = new Client();
  await alice.seed();
  let result = await alice.request('/api/auth/register', {
    method: 'POST',
    body: { name: 'Alice Example', email: 'alice@example.test', password: 'Customer-Strong-123!' },
  });
  assert.equal(result.response.status, 201);

  result = await alice.request('/api/cart/items', { method: 'POST', body: { productId: 1, quantity: 1 }, csrf: false });
  assert.equal(result.response.status, 403, 'state changes require a CSRF token');

  const aliceSecondSession = new Client();
  await aliceSecondSession.seed();
  result = await aliceSecondSession.request('/api/auth/signin', {
    method: 'POST', body: { email: 'alice@example.test', password: 'Customer-Strong-123!' },
  });
  assert.equal(result.response.status, 200);

  result = await alice.request('/api/profile', {
    method: 'PATCH',
    body: { name: 'Alice Example', currentPassword: 'Customer-Strong-123!', newPassword: 'Customer-Rotated-456!' },
  });
  assert.equal(result.response.status, 200);
  assert.ok(result.data.csrf, 'password change rotates the active session and CSRF token');
  assert.equal((await alice.request('/api/session')).data.user.email, 'alice@example.test');
  assert.equal((await aliceSecondSession.request('/api/session')).data.user, null, 'other sessions are revoked');

  result = await alice.request('/api/admin/users');
  assert.equal(result.response.status, 403, 'customers cannot use admin routes');

  const bob = new Client();
  await bob.seed();
  result = await bob.request('/api/auth/register', {
    method: 'POST', body: { name: 'Bob Example', email: 'bob@example.test', password: 'Customer-Strong-789!' },
  });
  assert.equal(result.response.status, 201);

  for (const client of [alice, bob]) {
    result = await client.request('/api/cart/items', { method: 'POST', body: { productId: 1, quantity: 22, priceCents: 1 } });
    assert.equal(result.response.status, 200);
  }
  const address = { name: 'Example Student', line1: '1 University Road', city: 'Cairo', postalCode: '11511', country: 'Egypt' };
  const [aliceCheckout, bobCheckout] = await Promise.all([
    alice.request('/api/checkout', { method: 'POST', body: { address, checkoutKey: randomUUID() } }),
    bob.request('/api/checkout', { method: 'POST', body: { address, checkoutKey: randomUUID() } }),
  ]);
  const checkouts = [aliceCheckout, bobCheckout];
  assert.deepEqual(checkouts.map((entry) => entry.response.status).sort(), [201, 409], 'only one checkout can reserve the last stock');
  const winner = aliceCheckout.response.status === 201 ? alice : bob;
  const loser = winner === alice ? bob : alice;
  const order = (aliceCheckout.response.status === 201 ? aliceCheckout : bobCheckout).data.order;
  assert.equal(order.totalCents, 22 * 4900, 'the server ignores forged client prices');
  assert.equal((await loser.request(`/api/orders/${order.id}`)).response.status, 404, 'orders are owner-scoped');

  const payload = JSON.stringify({
    orderId: order.id,
    amountCents: order.totalCents,
    currency: order.currency,
    timestamp: Date.now(),
    nonce: randomUUID(),
    reference: `TEST-${randomUUID()}`,
    result: 'success',
  });
  const signature = createHmac('sha256', webhookSecret).update(payload).digest('hex');
  result = await winner.request('/api/provider/webhook', {
    method: 'POST', body: JSON.parse(payload), csrf: false, headers: { 'x-shopsafe-signature': signature },
  });
  assert.equal(result.response.status, 200);
  assert.equal(result.data.order.paymentStatus, 'paid');
  result = await winner.request('/api/provider/webhook', {
    method: 'POST', body: JSON.parse(payload), csrf: false, headers: { 'x-shopsafe-signature': signature },
  });
  assert.equal(result.response.status, 200);
  assert.equal(result.data.idempotent, true, 'a duplicate paid callback cannot settle twice');

  const admin = new Client();
  await admin.seed();
  result = await admin.request('/api/auth/signin', { method: 'POST', body: { email: adminEmail, password: adminPassword } });
  assert.equal(result.response.status, 200);
  assert.equal((await admin.request('/api/admin/users')).response.status, 403, 'admin privilege requires MFA');
  const setup = await admin.request('/api/admin/mfa/setup', { method: 'POST', body: {} });
  assert.equal(setup.response.status, 200);
  const code = await generate({ secret: setup.data.secret });
  result = await admin.request('/api/admin/mfa/verify', { method: 'POST', body: { code } });
  assert.equal(result.response.status, 200);
  assert.equal((await admin.request('/api/admin/users')).response.status, 200, 'MFA unlocks the admin route');
  const audit = await admin.request('/api/admin/audit');
  assert.equal(audit.data.events.filter((event) => event.action === 'payment_verified').length, 1, 'payment is recorded once');
  const integrity = await admin.request('/api/admin/audit-integrity');
  assert.equal(integrity.response.status, 200);
  assert.equal(integrity.data.valid, true, 'the audit hash chain verifies before tampering');
  assert.ok(integrity.data.checkedEvents > 0);
  adminClient = admin;
});

test('SQL injection, stored XSS, foreign Origin, forged callback and logout attacks are rejected safely', async () => {
  const attacker = new Client();
  await attacker.seed();
  const xssName = '<img src=x onerror=alert(1)>';
  let result = await attacker.request('/api/auth/register', {
    method: 'POST', body: { name: xssName, email: 'payload@example.test', password: 'Payload-Strong-123!' },
  });
  assert.equal(result.response.status, 201);
  assert.equal(result.data.user.name, xssName, 'markup remains plain data for React to encode');

  result = await attacker.request("/api/products?q=' OR 1=1 --");
  assert.equal(result.response.status, 200);
  assert.ok(Array.isArray(result.data.products), 'SQL injection input is handled as a bound search value');

  result = await attacker.request('/api/cart/items', {
    method: 'POST', body: { productId: 2, quantity: 1 }, headers: { origin: 'https://evil.example' },
  });
  assert.equal(result.response.status, 403, 'foreign-origin writes are rejected');
  assert.equal((await attacker.request('/api/cart')).data.count, 0, 'rejected write creates no cart state');

  const malformed = await fetch(`${origin}/api/cart/items`, {
    method: 'POST',
    headers: {
      cookie: [...attacker.cookies].map(([key, value]) => `${key}=${encodeURIComponent(value)}`).join('; '),
      'content-type': 'application/json',
      'x-csrf-token': attacker.csrf,
    },
    body: '{"productId":',
  });
  assert.equal(malformed.status, 400, 'malformed JSON is a client error rather than a server failure');
  assert.deepEqual(await malformed.json(), { error: 'The request body is not valid JSON.' });

  result = await attacker.request('/api/cart/items', { method: 'POST', body: { productId: 2, quantity: 1 } });
  assert.equal(result.response.status, 200);
  const checkout = await attacker.request('/api/checkout', {
    method: 'POST',
    body: {
      checkoutKey: randomUUID(),
      address: { name: 'Payload Test', line1: '2 Security Street', city: 'Cairo', postalCode: '11511', country: 'Egypt' },
    },
  });
  assert.equal(checkout.response.status, 201);
  const order = checkout.data.order;
  const forged = { orderId: order.id, amountCents: order.totalCents, currency: 'USD', timestamp: Date.now(), nonce: randomUUID(), reference: 'FORGED', result: 'success' };
  result = await attacker.request('/api/provider/webhook', {
    method: 'POST', body: forged, csrf: false, headers: { 'x-shopsafe-signature': '0'.repeat(64) },
  });
  assert.equal(result.response.status, 401, 'a forged payment signature cannot mark an order paid');
  assert.equal((await attacker.request(`/api/orders/${order.id}`)).data.order.paymentStatus, 'pending');

  result = await attacker.request('/api/auth/signout', { method: 'POST', body: {} });
  assert.equal(result.response.status, 200);
  assert.equal((await attacker.request('/api/session')).data.user, null, 'a revoked logout session cannot be reused');
});

test('audit hash chain detects database tampering', async () => {
  const tamperDb = new DatabaseSync(path.join(dataDir, 'shopsafe.sqlite'));
  tamperDb.prepare("UPDATE audit_events SET target='tampered evidence' WHERE id=(SELECT MIN(id) FROM audit_events)").run();
  tamperDb.close();
  const integrity = await adminClient.request('/api/admin/audit-integrity');
  assert.equal(integrity.response.status, 200);
  assert.equal(integrity.data.valid, false);
  assert.ok(integrity.data.brokenAtId, 'integrity check identifies the first broken event');
});
