import { generateKeyPairSync } from 'node:crypto';
import { existsSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';

const target = process.argv.includes('--example') ? '.env.example' : '.env';
const targetPath = resolve(process.cwd(), target);
const force = process.argv.includes('--force');

if (!force && existsSync(targetPath)) {
  process.stderr.write(`${target} already exists. Pass --force to overwrite.\n`);
  process.exit(1);
}

const { publicKey, privateKey } = generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
});

const envContent = [
  'PORT=3000',
  `RSA_PRIVATE_KEY="${privateKey.trim().replaceAll('\n', '\\n')}"`,
  `RSA_PUBLIC_KEY="${publicKey.trim().replaceAll('\n', '\\n')}"`,
  '',
].join('\n');

writeFileSync(targetPath, envContent, {
  mode: target === '.env' ? 0o600 : 0o644,
  flag: force ? 'w' : 'wx',
});
process.stdout.write(`Wrote RSA-2048 keypair to ${target}\n`);
