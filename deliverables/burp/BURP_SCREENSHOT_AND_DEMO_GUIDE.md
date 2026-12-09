# Burp screenshot and live demo guide

The files in `captures` are rendered summaries of sanitized HTTP traces, not direct Burp UI screenshots. The traces are stored in `evidence`. If the TA specifically requires screenshots of the literal Burp interface, capture them in Burp and obscure session cookies and CSRF values before submission. Use these steps for a live demonstration.

## Start Burp Community

1. Select **Temporary project in memory**.
2. Click **Next**.
3. Select **Use Burp defaults**.
4. Click **Start Burp**.
5. Open **Proxy > Intercept** and set **Intercept is off** so the demo does not pause requests.
6. Open **Proxy > HTTP history**.

Burp Community does not support disk-based project files or the automated Scanner. Proxy, HTTP history, Repeater, Decoder, and manual request editing are the relevant free tools.

## Capture the required screenshots

Use a filter for host `localhost` and port `4173`. Capture these rows with the request and response panes visible, and obscure session cookies and CSRF values before saving:

1. `GET /api/session` - show HTTP 200 and security headers.
2. `GET /api/admin/users` as a customer - show HTTP 403.
3. `POST /api/cart/items` without `X-CSRF-Token` - show HTTP 403.
4. The same write with `Origin: https://evil.example` - show HTTP 403.
5. A cart write containing `"priceCents": 1`, followed by `GET /api/cart` showing `"priceCents": 4900`.
6. `GET /api/products?q=' OR 1=1 --` - show HTTP 200 and no database error or authorization bypass.
7. The ninth failed `POST /api/auth/signin` - show HTTP 429.
8. Malformed JSON - show HTTP 400 with `The request body is not valid JSON.`

## One-minute explanation for the TA

"Burp sits between the browser and ShopSafe, so I can inspect and alter HTTP requests. I tested authorization, CSRF, Origin validation, price tampering, SQL injection input, malformed JSON, and rate limiting. The important point is that the Express server rechecks identity, role, security token, price, and input even when the request is manually changed. Community Edition has no automated scanner, so these are manual Proxy/Repeater tests, supported by integration tests for IDOR, webhook signatures, replay protection, session rotation, MFA, inventory races, XSS treatment, and audit integrity."

## Honest limitations

- The application is a localhost course demo, not a production penetration test.
- Local HTTP is not evidence of secure public transport.
- Live SQLite data is not encrypted at rest; encrypted backups are implemented.
- No real card fields or payments are used.
- Burp evidence is sanitized before submission; live session values are never committed.

