# ShopSafe university demo: data and recovery policy

## Scope

This policy applies to the local university demonstration. ShopSafe stores account name and email, Argon2id password hashes, sessions, saved delivery addresses, carts, order address snapshots, order and payment references, audit events, and encrypted backup copies. It never asks for card numbers or CVVs. The separate payment sandbox records no card data and processes no real money.

## Retention

- Sessions expire after eight hours. Expired session records can be removed during maintenance; they never authorize requests after expiry.
- Pending orders expire after 30 minutes. Their stock reservations are released automatically. Orders and audit events remain in the local database for the project demonstration.
- Saved addresses remain until the owner removes them. An address already copied into an order remains in that order's historical record.
- Audit and order records are retained for the course demonstration. The team must agree on a fixed retention period and account deletion procedure before accepting real users.
- Payment callback nonces and references are retained in the local database so replay and duplicate outcomes can be investigated.

## Backup and recovery

The operator can create an AES-256-GCM encrypted SQLite snapshot. The `.ssbak` file is in `data/.private/backups/`, outside the public web root. An authorized operator can download the encrypted file and keep a separate off-computer copy. The operator can run a restore test, which decrypts into an isolated temporary database, checks SQLite integrity and counts core records, then removes the temporary file. This does not overwrite the active database.

For actual recovery, stop the application, retain the original database and WAL files, restore a verified snapshot in a separate environment, review the data, and only then replace the active database. Keep an off-computer copy of both encrypted backups and the encryption key in separate protected locations. Losing the key makes the backups unrecoverable. The local app does not yet automate off-computer upload or disaster recovery.

## Public deployment gate

Do not expose the local SQLite process as a public store. A public deployment needs persistent managed storage, a real hosted payment provider, TLS, secrets held by the deployment platform, off-site backup automation, alert delivery, retention enforcement, and authorization/security review.
