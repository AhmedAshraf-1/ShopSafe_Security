# ShopSafe security demonstration guide

This is a short, repeatable demonstration for the Security in Software Engineering course. ShopSafe is a local university demo. It uses a no-money sandbox and never collects card details.

## One-sentence architecture

The browser is untrusted; the Express server owns identity, authorization, prices, stock and payment state; SQLite stores protected records; a separate localhost sandbox represents the external hosted payment provider.

## Five controls to demonstrate

### 1. Server-authoritative price

- Attack: submit `priceCents: 1` while adding a product or alter a browser value.
- Control: checkout reloads the product price from the database and stores a trusted order-item snapshot.
- Evidence: the integration test confirms the recorded total uses the catalogue price.
- Report trace: T04, FR03/FR04, SR08.

### 2. IDOR and role protection

- Attack: Customer B requests Customer A's order ID or a customer calls an admin endpoint.
- Control: ownership comes from the authenticated server session and every privileged endpoint applies server-side RBAC.
- Evidence: cross-user order access returns 404 and customer-to-admin access returns 403.
- Report trace: T02/T08, FR06/FR08, SR03/SR04.

### 3. CSRF and foreign-origin protection

- Attack: send a state-changing request without the anti-CSRF token or from `https://evil.example`.
- Control: SameSite cookies, exact Origin comparison and a session-bound CSRF token.
- Evidence: both requests return 403 and the cart remains unchanged.
- Report trace: T07, all writes, SR07.

### 4. Payment authenticity

- Attack: send a callback with a forged HMAC signature or replay a valid callback.
- Control: HMAC verification, expected order/amount/currency checks, callback freshness, nonce storage and an idempotent paid transition.
- Evidence: the forged callback returns 401; the replay produces no second payment transition.
- Report trace: T05, FR05, SR09.

### 5. Tamper-evident audit trail

- Attack: change an old audit row directly in the database.
- Control: every event stores a SHA-256 hash containing the previous event hash and its server-derived actor, action, target, outcome and timestamp.
- Evidence: the administrator integrity endpoint reports the first broken event after a test modifies historical data.
- Report trace: T13, FR08c/FR09, SR12.

## Commands and expected evidence

1. Run `npm run build` - the client and packaging artifacts should build successfully.
2. Run `npm test` - the named security tests should all pass.
3. Run `npm audit --omit=dev` - expected result: zero known vulnerabilities.
4. In the administrator workspace, enable MFA and open **Security & audit**. The page should show **Integrity verified** and an event count.

## Honest limitations to state

- The active local SQLite database is not encrypted at rest; encrypted backups are implemented.
- Local HTTP is used; public deployment requires HTTPS, HSTS and platform-managed secrets.
- Alerts and backups are local; production requires external alert delivery and off-site backup automation.
- This is automated security verification, not a claim of a professional penetration test or production certification.
