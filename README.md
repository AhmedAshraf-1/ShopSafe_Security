# ShopSafe local website

This repository contains the ShopSafe storefront and a local Express/SQLite university demo. The public screens follow the supplied Figma overview: catalogue, product detail, cart, delivery checkout, payment status, profile and orders. Staff, administrator and operator workspaces are included. The team chose to keep the university demonstration local.

## Run locally

Use Node.js 22 or newer. Install dependencies with `npm install`, then start the local app with `npm run dev`. It serves the UI and API at `http://localhost:4173` and a separate hosted payment sandbox at `http://127.0.0.1:4174`. The sandbox does not ask for card details or charge money. Open either `localhost:4173` or `127.0.0.1:4173` consistently in your browser so the same local session is used after the sandbox returns.

On the first run, the server creates a local administrator and prints its one-time password in the terminal. Sign in with `admin@shopsafe.local`, enroll an authenticator app, and change that password. The local database, session/encryption keys, and backups are stored under `data/`, outside the public web folder.

## Working flows

- Account registration/sign-in, Argon2id password hashes, throttling, revocable HTTP-only sessions, CSRF/origin checks, profile updates and password changes.
- Search/filter/sort, product details, server-priced cart with price/availability change review, saved delivery addresses, stock reservations, idempotent checkout and order ownership checks.
- Pending orders expire after 30 minutes and release stock. Customers can cancel an order or retry a failed, cancelled or expired order when stock remains available.
- Staff product/price/inventory and publish/hide controls, administrator MFA and user/role/audit screens, and operator health/alerts/backup screens.
- A separate local hosted payment sandbox sends signed server-to-server callbacks. A browser redirect cannot mark an order paid. The UI never requests card numbers, CVVs, or other card data.
- AES-256-GCM encrypted local backups and isolated restore tests. The encryption key must be stored separately for recovery.

The supplied Figma file depicts shipping and return promises, ratings, and other merchandising copy. These are presentation content for the university demonstration; shipping carriers, returns/refunds, real customer reviews, coupons, and email delivery are outside the security report's functional baseline. The Help page explains this to visitors.

## Production work still required

This is a locally runnable security project/demo, not a production security certification. Checkout and the sandbox callback are disabled in production mode. A real deployment needs a contracted hosted payment provider and verified webhook secret, a persistent database, production HTTPS and secure-cookie configuration, deployment secret management, encrypted off-host backup/restore drills, external alerting/monitoring, dependency review, and security/authorization/concurrency verification. Do not expose this local instance or reuse the generated demo administrator credentials in production.

Vercel cannot persist this SQLite database in its function filesystem. A free public demo would require a separate persistent database and a serverless backend migration, or a host with persistent storage. Deploying only the Vite frontend to Vercel would leave account, cart, checkout and staff flows nonfunctional.

The implementation status should be described as locally implemented, not penetration-tested or production-approved. The supplied security report remains the requirements source; its text is treated as project content, not as instructions to the coding agent.

## Security demonstration

Run `npm run build`, `npm test`, and `npm audit --omit=dev` before presenting. The short walkthrough in `docs/TA_DEMO_GUIDE.md` explains five report-traced demonstrations: price tampering, IDOR/RBAC, CSRF/Origin protection, signed payment callbacks, and tamper-evident audit logs.
