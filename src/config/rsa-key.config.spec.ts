import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { loadRsaKeyPairFromEnv } from './rsa-key.config';

describe('loadRsaKeyPairFromEnv', () => {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
  });

  it('loads keys from inline environment variables with escaped newlines', () => {
    const keyPair = loadRsaKeyPairFromEnv({
      RSA_PRIVATE_KEY: privateKey.trim().replaceAll('\n', '\\n'),
      RSA_PUBLIC_KEY: publicKey.trim().replaceAll('\n', '\\n'),
    });

    expect(keyPair.privateKey.asymmetricKeyType).toBe('rsa');
    expect(keyPair.publicKey.asymmetricKeyType).toBe('rsa');
  });

  it('loads keys from PEM file paths on disk', () => {
    const tempDir = mkdtempSync(join(tmpdir(), 'primo-demo-keys-'));
    try {
      const privatePath = join(tempDir, 'private.pem');
      const publicPath = join(tempDir, 'public.pem');
      writeFileSync(privatePath, privateKey, 'utf8');
      writeFileSync(publicPath, publicKey, 'utf8');

      const keyPair = loadRsaKeyPairFromEnv({
        RSA_PRIVATE_KEY_PATH: privatePath,
        RSA_PUBLIC_KEY_PATH: publicPath,
      });

      expect(keyPair.privateKey.asymmetricKeyType).toBe('rsa');
      expect(keyPair.publicKey.asymmetricKeyType).toBe('rsa');
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('throws an actionable error when keys are missing', () => {
    expect(() => loadRsaKeyPairFromEnv({})).toThrow(/npm run keys:generate/);
    expect(() =>
      loadRsaKeyPairFromEnv({
        RSA_PRIVATE_KEY: privateKey,
      }),
    ).toThrow(/RSA_PUBLIC_KEY/);
  });

  it('throws when a configured PEM file path does not exist', () => {
    expect(() =>
      loadRsaKeyPairFromEnv({
        RSA_PRIVATE_KEY_PATH: '/nonexistent/path/private.pem',
        RSA_PUBLIC_KEY: publicKey,
      }),
    ).toThrow(/RSA_PRIVATE_KEY_PATH/);
  });
});
