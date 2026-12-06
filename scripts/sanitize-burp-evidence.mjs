#!/usr/bin/env node
import { mkdir, readFile, readdir, writeFile } from 'node:fs/promises';
import path from 'node:path';

const source = process.argv[2];
const destination = process.argv[3];
if (!source || !destination) {
  console.error('Usage: node scripts/sanitize-burp-evidence.mjs <source> <destination>');
  process.exit(1);
}

await mkdir(destination, { recursive: true });
const files = (await readdir(source)).filter((name) => /\.(trace|headers|body)$/.test(name));

function sanitize(value) {
  return value
    .replace(/(shopsafe-(?:session|csrf)=)[^;\s\r\n]+/gi, '$1<redacted>')
    .replace(/(X-CSRF-Token:\s*)[^\r\n]+/gi, '$1<redacted>')
    .replace(/("csrf"\s*:\s*")[^"]+(")/gi, '$1<redacted>$2')
    .replace(/("password"\s*:\s*")[^"]+(")/gi, '$1<redacted>$2')
    .replace(/BurpDemoPass123!/g, '<redacted-test-password>');
}

for (const name of files) {
  const text = await readFile(path.join(source, name), 'utf8');
  await writeFile(path.join(destination, `${name}.txt`), sanitize(text), 'utf8');
}

console.log(`Sanitized ${files.length} Burp-routed evidence files into ${destination}`);
