import { createServer } from 'node:http';
import { createHmac, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';

const sign = (value, secret) => createHmac('sha256', secret).update(value).digest('base64url');
const equal = (a, b) => a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));

export function sandboxSession(order, secret, shopOrigin) {
  const body = Buffer.from(JSON.stringify({ orderId: order.id, amountCents: order.total_cents, currency: order.currency, shopOrigin, expiresAt: Date.now() + 30 * 60_000 })).toString('base64url');
  return `${body}.${sign(body, secret)}`;
}

export function startSandboxProvider({ secret, port = 4174 }) {
  const getSession = (token) => {
    if (typeof token !== 'string' || token.length > 1500) return null;
    const dot = token.lastIndexOf('.');
    if (dot < 1 || !equal(sign(token.slice(0, dot), secret), token.slice(dot + 1))) return null;
    try {
      const session = JSON.parse(Buffer.from(token.slice(0, dot), 'base64url').toString('utf8'));
      return Number.isSafeInteger(session.orderId) && Number.isSafeInteger(session.amountCents) && session.amountCents > 0 && session.currency === 'USD' && /^http:\/\/(localhost|127\.0\.0\.1):\d+$/.test(session.shopOrigin) && session.expiresAt > Date.now() ? session : null;
    } catch { return null; }
  };
  const page = (session, token) => `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>ShopSafe Sandbox Payment</title><style>body{margin:0;background:#f3f6fb;color:#182b45;font:15px system-ui,sans-serif}.box{max-width:430px;margin:8vh auto;background:white;border:1px solid #dfe6ef;border-radius:16px;padding:28px;box-shadow:0 14px 40px #152f5012}h1{font-size:24px;margin:0 0 8px}p{line-height:1.5;color:#60718a}.badge{display:inline-block;background:#fff3d6;color:#73510b;padding:5px 9px;border-radius:20px;font-size:12px;margin-bottom:18px}.total{font-size:30px;font-weight:750;margin:25px 0}.actions{display:flex;gap:10px}.actions form{flex:1}button{width:100%;border:0;border-radius:8px;padding:12px;font:inherit;cursor:pointer;background:#2862e9;color:white}.decline{background:#eef2f8;color:#213750}.note{font-size:12px;margin-top:22px}</style></head><body><main class="box"><span class="badge">University sandbox · no real charge</span><h1>Confirm demo payment</h1><p>This separate payment page simulates a hosted provider. It never asks for card details.</p><div class="total">${(session.amountCents / 100).toFixed(2)} ${session.currency}</div><p>ShopSafe order #${session.orderId}</p><div class="actions"><form action="/complete" method="post"><input type="hidden" name="token" value="${token}"><input type="hidden" name="result" value="success"><button>Simulate approval</button></form><form action="/complete" method="post"><input type="hidden" name="token" value="${token}"><input type="hidden" name="result" value="failure"><button class="decline">Simulate decline</button></form></div><p class="note">The payment result is delivered to ShopSafe server to server. Returning to ShopSafe alone does not confirm the order.</p></main></body></html>`;
  const server = createServer(async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'");
    const url = new URL(req.url, `http://127.0.0.1:${port}`);
    if (req.method === 'GET' && url.pathname === '/checkout') {
      const token = url.searchParams.get('token'); const session = getSession(token);
      if (!session) { res.writeHead(400).end('This sandbox payment session is invalid or expired.'); return; }
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }).end(page(session, token)); return;
    }
    if (req.method === 'POST' && url.pathname === '/complete') {
      let body = '';
      for await (const chunk of req) { body += chunk; if (body.length > 3000) { res.writeHead(413).end(); return; } }
      const form = new URLSearchParams(body); const session = getSession(form.get('token')); const result = form.get('result');
      if (!session || !['success', 'failure'].includes(result)) { res.writeHead(400).end('Invalid sandbox payment request.'); return; }
      const payload = JSON.stringify({ orderId: session.orderId, amountCents: session.amountCents, currency: session.currency, timestamp: Date.now(), nonce: randomUUID(), reference: `SANDBOX-${randomBytes(6).toString('hex').toUpperCase()}`, result });
      try {
        const callback = await fetch(`${session.shopOrigin}/api/provider/webhook`, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-ShopSafe-Signature': createHmac('sha256', secret).update(payload).digest('hex') }, body: payload });
        if (!callback.ok) { res.writeHead(409).end('ShopSafe could not verify this payment result. Return to your order and try again.'); return; }
        res.writeHead(303, { Location: `${session.shopOrigin}/payment/${session.orderId}` }).end();
      } catch { res.writeHead(502).end('ShopSafe is unavailable. Return to your order and try again.'); }
      return;
    }
    res.writeHead(404).end('Not found.');
  });
  server.listen(port, '127.0.0.1', () => console.log(`ShopSafe sandbox provider is running at http://127.0.0.1:${port}`));
  return server;
}
