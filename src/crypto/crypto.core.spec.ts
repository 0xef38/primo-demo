import { constants, generateKeyPairSync, privateEncrypt } from 'node:crypto';
import {
  decryptPayload,
  encryptPayload,
  generateAesKey,
  isAesKeyString,
  normalizePem,
  parseRsaKeyPair,
} from './crypto.core';

function createPkcs1KeyPair() {
  return generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
  });
}

function flipFirstByte(base64Input: string): string {
  const buffer = Buffer.from(base64Input, 'base64');
  buffer[0] = buffer[0] ^ 0xff;
  return buffer.toString('base64');
}

function flipLastByte(base64Input: string): string {
  const buffer = Buffer.from(base64Input, 'base64');
  const lastIndex = buffer.length - 1;
  buffer[lastIndex] = buffer[lastIndex] ^ 0xff;
  return buffer.toString('base64');
}

describe('crypto.core', () => {
  const pkcs1Pair = createPkcs1KeyPair();
  const parsedPair = parseRsaKeyPair({
    privateKeyPem: pkcs1Pair.privateKey,
    publicKeyPem: pkcs1Pair.publicKey,
  });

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

  describe('generateAesKey', () => {
    it('generates unique valid 32-byte base64 keys', () => {
      const first = generateAesKey();
      const second = generateAesKey();

      expect(first).not.toBe(second);
      expect(isAesKeyString(first)).toBe(true);
      expect(Buffer.from(first, 'base64').length).toBe(32);
      expect(isAesKeyString(second)).toBe(true);
      expect(Buffer.from(second, 'base64').length).toBe(32);
    });
  });

  describe('encryptPayload and decryptPayload', () => {
    it.each([
      ['regular ASCII string', 'Hello Primo'],
      ['empty string', ''],
      ['2000-character string', 'a'.repeat(2000)],
      ['UTF-8 Thai and emoji string', 'สวัสดี Primo 🔐🚀 JSON {"ok":true}'],
    ])('roundtrips %s', (_label, payload) => {
      const encrypted = encryptPayload({
        payload,
        privateKey: parsedPair.privateKey,
      });

      const decrypted = decryptPayload({
        data1: encrypted.data1,
        data2: encrypted.data2,
        publicKey: parsedPair.publicKey,
      });

      expect(decrypted).toEqual({ kind: 'ok', value: payload });
    });

    it('produces randomized data1 and data2 on repeated calls with the same payload', () => {
      const payload = 'deterministic input';
      const first = encryptPayload({ payload, privateKey: parsedPair.privateKey });
      const second = encryptPayload({ payload, privateKey: parsedPair.privateKey });

      expect(first.data1).not.toBe(second.data1);
      expect(first.data2).not.toBe(second.data2);

      expect(
        decryptPayload({
          data1: first.data1,
          data2: first.data2,
          publicKey: parsedPair.publicKey,
        }),
      ).toEqual({ kind: 'ok', value: payload });
      expect(
        decryptPayload({
          data1: second.data1,
          data2: second.data2,
          publicKey: parsedPair.publicKey,
        }),
      ).toEqual({ kind: 'ok', value: payload });
    });

    it('returns INVALID_DATA1 for tampered data1', () => {
      const encrypted = encryptPayload({
        payload: 'secret',
        privateKey: parsedPair.privateKey,
      });

      const result = decryptPayload({
        data1: flipFirstByte(encrypted.data1),
        data2: encrypted.data2,
        publicKey: parsedPair.publicKey,
      });

      expect(result).toEqual({ kind: 'err', code: 'INVALID_DATA1' });
    });

    it('returns INVALID_DATA1 for invalid base64 data1', () => {
      const encrypted = encryptPayload({
        payload: 'secret',
        privateKey: parsedPair.privateKey,
      });

      const result = decryptPayload({
        data1: 'not-valid-base64!!!',
        data2: encrypted.data2,
        publicKey: parsedPair.publicKey,
      });

      expect(result).toEqual({ kind: 'err', code: 'INVALID_DATA1' });
    });

    it('returns INVALID_DATA1 when decrypted data1 is not a valid 32-byte AES key', () => {
      const encrypted = encryptPayload({
        payload: 'secret',
        privateKey: parsedPair.privateKey,
      });
      const badKeyData1 = privateEncrypt(
        { key: parsedPair.privateKey, padding: constants.RSA_PKCS1_PADDING },
        Buffer.from('short-key', 'utf8'),
      ).toString('base64');

      const result = decryptPayload({
        data1: badKeyData1,
        data2: encrypted.data2,
        publicKey: parsedPair.publicKey,
      });

      expect(result).toEqual({ kind: 'err', code: 'INVALID_DATA1' });
    });

    it('returns INVALID_DATA1 when decrypting with the wrong public key', () => {
      const otherPair = createPkcs1KeyPair();
      const otherParsed = parseRsaKeyPair({
        privateKeyPem: otherPair.privateKey,
        publicKeyPem: otherPair.publicKey,
      });
      const encrypted = encryptPayload({
        payload: 'secret',
        privateKey: parsedPair.privateKey,
      });

      const result = decryptPayload({
        data1: encrypted.data1,
        data2: encrypted.data2,
        publicKey: otherParsed.publicKey,
      });

      expect(result).toEqual({ kind: 'err', code: 'INVALID_DATA1' });
    });

    it('returns INVALID_DATA2 for invalid base64 data2', () => {
      const encrypted = encryptPayload({
        payload: 'secret',
        privateKey: parsedPair.privateKey,
      });

      const result = decryptPayload({
        data1: encrypted.data1,
        data2: 'invalid*base64',
        publicKey: parsedPair.publicKey,
      });

      expect(result).toEqual({ kind: 'err', code: 'INVALID_DATA2' });
    });

    it('returns INVALID_DATA2 when decoded data2 is shorter than 28 bytes', () => {
      const encrypted = encryptPayload({
        payload: 'secret',
        privateKey: parsedPair.privateKey,
      });
      const shortData2 = Buffer.alloc(27, 1).toString('base64');

      const result = decryptPayload({
        data1: encrypted.data1,
        data2: shortData2,
        publicKey: parsedPair.publicKey,
      });

      expect(result).toEqual({ kind: 'err', code: 'INVALID_DATA2' });
    });

    it('returns DECRYPTION_FAILED for tampered data2 ciphertext or auth tag', () => {
      const encrypted = encryptPayload({
        payload: 'secret message',
        privateKey: parsedPair.privateKey,
      });

      const tamperedCiphertext = decryptPayload({
        data1: encrypted.data1,
        data2: flipLastByte(encrypted.data2),
        publicKey: parsedPair.publicKey,
      });
      const tamperedIv = decryptPayload({
        data1: encrypted.data1,
        data2: flipFirstByte(encrypted.data2),
        publicKey: parsedPair.publicKey,
      });

      expect(tamperedCiphertext).toEqual({ kind: 'err', code: 'DECRYPTION_FAILED' });
      expect(tamperedIv).toEqual({ kind: 'err', code: 'DECRYPTION_FAILED' });
    });
  });
});
