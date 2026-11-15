# Free public demo deployment decision

The existing application is a Node/Express server with a writable SQLite database and a second local HTTP origin for the payment sandbox. It is complete as a local university demonstration. Uploading only `dist/client` to Vercel would display screens but would break account, cart, checkout, payment, staff, admin and operations APIs.

Vercel's function filesystem is ephemeral, so the current SQLite database cannot be used there as persistent storage: https://vercel.com/kb/guide/is-sqlite-supported-in-vercel

For a public demo with persistent data, the practical free route is a managed database such as Supabase Free plus a backend adapted to serverless functions, or a free host with persistent disk. Supabase Free has a 500 MB database limit and may pause an inactive project: https://supabase.com/pricing. The existing Express/SQLite API needs a real Postgres migration and transaction review before this route is functional. A Vercel static frontend alone is not a complete deployment.

The local sandbox payment server is deliberately restricted to localhost and cannot represent a real payment provider on a public site. A public project can keep checkout disabled or integrate a provider's test account and hosted page. Never enable real payments merely by exposing the local sandbox.

No ShopSafe Supabase project or Vercel project has been created yet. Do not reuse another project's database or credentials. Select an organization, create dedicated ShopSafe resources, then migrate schema and data, configure runtime secrets, and review the public deployment before inviting users.
