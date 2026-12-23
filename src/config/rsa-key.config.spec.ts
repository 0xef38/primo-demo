import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { loadRsaKeyPairFromEnv, normalizePem, parseRsaKeyPair } from './rsa-key.config';

function createPkcs1KeyPair() {
  return generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
  });
}

describe('loadRsaKeyPairFromEnv', () => {
  const { privateKey, publicKey } = createPkcs1KeyPair();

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

describe('RSA key parsing', () => {
  const pkcs1Pair = createPkcs1KeyPair();

  describe('normalizePem', () => {
    it('replaces escaped newlines and trims whitespace', () => {
      const raw = '  line1\\nline2\\nline3  ';
      expect(normalizePem(raw)).toBe('line1\nline2\nline3');
    });
  });

  describe('parseRsaKeyPair', () => {
    it('parses PKCS#1 private key and SPKI public key', () => {
      const pair = parseRsaKeyPair({
        privateKeyPem: pkcs1Pair.privateKey,
        publicKeyPem: pkcs1Pair.publicKey,
      });

      expect(pair.privateKey.asymmetricKeyType).toBe('rsa');
      expect(pair.publicKey.asymmetricKeyType).toBe('rsa');
    });

    it('parses PKCS#8 private key and SPKI public key', () => {
      const pkcs8Pair = generateKeyPairSync('rsa', {
        modulusLength: 2048,
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
      });

      const pair = parseRsaKeyPair({
        privateKeyPem: pkcs8Pair.privateKey,
        publicKeyPem: pkcs8Pair.publicKey,
      });

      expect(pair.privateKey.asymmetricKeyType).toBe('rsa');
      expect(pair.publicKey.asymmetricKeyType).toBe('rsa');
    });

    it('parses PEM values with escaped newline sequences', () => {
      const pair = parseRsaKeyPair({
        privateKeyPem: pkcs1Pair.privateKey.replaceAll('\n', '\\n'),
        publicKeyPem: pkcs1Pair.publicKey.replaceAll('\n', '\\n'),
      });

      expect(pair.privateKey.asymmetricKeyType).toBe('rsa');
      expect(pair.publicKey.asymmetricKeyType).toBe('rsa');
    });

    it('throws on malformed private or public PEM', () => {
      expect(() =>
        parseRsaKeyPair({
          privateKeyPem: 'not-a-valid-pem',
          publicKeyPem: pkcs1Pair.publicKey,
        }),
      ).toThrow(/Invalid RSA private key PEM/);

      expect(() =>
        parseRsaKeyPair({
          privateKeyPem: pkcs1Pair.privateKey,
          publicKeyPem: 'not-a-valid-pem',
        }),
      ).toThrow(/Invalid RSA public key PEM/);
    });

    it('throws on non-RSA keys', () => {
      const ecPair = generateKeyPairSync('ec', {
        namedCurve: 'prime256v1',
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
      });

      expect(() =>
        parseRsaKeyPair({
          privateKeyPem: ecPair.privateKey,
          publicKeyPem: ecPair.publicKey,
        }),
      ).toThrow(/Expected an RSA private key/);
    });

    it('throws when public key does not match private key', () => {
      const otherPair = createPkcs1KeyPair();

      expect(() =>
        parseRsaKeyPair({
          privateKeyPem: pkcs1Pair.privateKey,
          publicKeyPem: otherPair.publicKey,
        }),
      ).toThrow(/does not match/);
    });
  });
});
