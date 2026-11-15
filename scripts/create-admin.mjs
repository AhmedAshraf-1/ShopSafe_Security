import 'dotenv/config';
import { randomBytes } from 'node:crypto';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import argon2 from 'argon2';

const email = String(process.argv[2] || 'admin.demo@shopsafe.local').trim().toLowerCase();
const name = String(process.argv[3] || 'ShopSafe Demo Administrator').trim();

if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new Error('Provide a valid administrator email address.');
if (name.length < 2 || name.length > 80) throw new Error('Administrator name must be between 2 and 80 characters.');

const dataDir = path.resolve(process.env.SHOPSAFE_DATA_DIR || 'data');
const db = new DatabaseSync(path.join(dataDir, 'shopsafe.sqlite'));
const password = `${randomBytes(18).toString('base64url')}Aa7!`;
const passwordHash = await argon2.hash(password, {
  type: argon2.argon2id,
  memoryCost: 19456,
  timeCost: 2,
  parallelism: 1,
});

db.exec('BEGIN IMMEDIATE');
try {
  const existing = db.prepare('SELECT id FROM users WHERE email=?').get(email);
  let userId;
  if (existing) {
    userId = existing.id;
    db.prepare("UPDATE users SET name=?,password_hash=?,role='admin',mfa_secret=NULL,mfa_enabled=0 WHERE id=?").run(name, passwordHash, userId);
  } else {
    const result = db.prepare("INSERT INTO users(email,name,password_hash,role,mfa_secret,mfa_enabled,created_at) VALUES(?,?,?,'admin',NULL,0,?)").run(email, name, passwordHash, new Date().toISOString());
    userId = Number(result.lastInsertRowid);
  }
  db.prepare('DELETE FROM sessions WHERE user_id=?').run(userId);
  db.exec('COMMIT');
} catch (error) {
  db.exec('ROLLBACK');
  throw error;
} finally {
  db.close();
}

console.log('ShopSafe local administrator is ready.');
console.log(`Email: ${email}`);
console.log(`One-time password: ${password}`);
console.log('Sign in, enroll authenticator MFA, then change the password from the profile page.');
