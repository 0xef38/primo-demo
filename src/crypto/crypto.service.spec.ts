import { Logger } from '@nestjs/common';
import { Test, TestingModule } from '@nestjs/testing';
import { constants, generateKeyPairSync, privateEncrypt, publicDecrypt } from 'node:crypto';
import { parseRsaKeyPair, RSA_KEY_PAIR } from '../config/rsa-key.config';
import type { RsaKeyPair } from './crypto.types';
import { CryptoService } from './crypto.service';

function flipByte(base64Input: string, index: number): string {
  const buffer = Buffer.from(base64Input, 'base64');
  buffer[index] ^= 0xff;
  return buffer.toString('base64');
}

function createRsaKeyPair(): RsaKeyPair {
  const generated = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
  });

  return parseRsaKeyPair({
    privateKeyPem: generated.privateKey,
    publicKeyPem: generated.publicKey,
  });
}

describe('CryptoService', () => {
  let moduleRef: TestingModule;
  let service: CryptoService;
  let keyPair: RsaKeyPair;

  function unwrapData1(data1: string): string {
    return publicDecrypt(
      { key: keyPair.publicKey, padding: constants.RSA_PKCS1_PADDING },
      Buffer.from(data1, 'base64'),
    ).toString('utf8');
  }

  function wrapData1(keyMaterial: Buffer): string {
    return privateEncrypt(
      { key: keyPair.privateKey, padding: constants.RSA_PKCS1_PADDING },
      Buffer.from(keyMaterial.toString('base64'), 'utf8'),
    ).toString('base64');
  }

  beforeAll(async () => {
    keyPair = createRsaKeyPair();
    moduleRef = await Test.createTestingModule({
      providers: [
        { provide: RSA_KEY_PAIR, useValue: keyPair },
        CryptoService,
      ],
    }).compile();

    service = moduleRef.get(CryptoService);
  });

  afterAll(async () => {
    await moduleRef?.close();
  });

  it.each([
    ['regular ASCII string', 'Hello Primo'],
    ['empty string', ''],
    ['2000-character string', 'a'.repeat(2000)],
    ['UTF-8 Thai and emoji string', 'สวัสดี Primo 🔐🚀 JSON {"ok":true}'],
  ])('roundtrips %s', (_label, payload) => {
    const encrypted = service.encrypt(payload);

    expect(service.decrypt(encrypted.data1, encrypted.data2)).toBe(payload);
  });

  it('generates unique AES keys and IVs in data1 and stores only tag and ciphertext in data2', () => {
    const payload = 'deterministic input';
    const first = service.encrypt(payload);
    const second = service.encrypt(payload);

    expect(first.data1).not.toBe(second.data1);
    expect(first.data2).not.toBe(second.data2);

    const firstMaterial = Buffer.from(unwrapData1(first.data1), 'base64');
    const secondMaterial = Buffer.from(unwrapData1(second.data1), 'base64');

    expect(firstMaterial.subarray(0, 32)).not.toEqual(secondMaterial.subarray(0, 32));
    expect(firstMaterial.subarray(32)).not.toEqual(secondMaterial.subarray(32));
    for (const encrypted of [first, second]) {
      const encodedMaterial = unwrapData1(encrypted.data1);
      const material = Buffer.from(encodedMaterial, 'base64');
      expect(material.length).toBe(44);
      expect(material.toString('base64')).toBe(encodedMaterial);
      expect(Buffer.from(encrypted.data2, 'base64').length).toBe(16 + Buffer.byteLength(payload));
    }

    expect(service.decrypt(first.data1, first.data2)).toBe(payload);
    expect(service.decrypt(second.data1, second.data2)).toBe(payload);
  });

  it('decrypts a response generated with the previous IV-in-data2 format', () => {
    const payload = 'previous format';
    const encrypted = service.encrypt(payload);
    const keyMaterial = Buffer.from(unwrapData1(encrypted.data1), 'base64');
    const data1 = wrapData1(keyMaterial.subarray(0, 32));
    const data2 = Buffer.concat([
      keyMaterial.subarray(32),
      Buffer.from(encrypted.data2, 'base64'),
    ]).toString('base64');

    expect(service.decrypt(data1, data2)).toBe(payload);
  });

  it('logs encryption failure and throws ENCRYPTION_FAILED', () => {
    const invalidService = new CryptoService({
      privateKey: keyPair.publicKey,
      publicKey: keyPair.publicKey,
    });
    const logger = jest.spyOn(Logger.prototype, 'error').mockImplementation(() => undefined);

    try {
      expect(() => invalidService.encrypt('secret')).toThrow('ENCRYPTION_FAILED');
      expect(logger).toHaveBeenCalledWith(
        'Encryption failed',
        expect.objectContaining({ message: expect.any(String) }),
      );
    } finally {
      logger.mockRestore();
    }
  });

  it('throws INVALID_DATA1 for tampered data1', () => {
    const encrypted = service.encrypt('secret');

    expect(() => service.decrypt(flipByte(encrypted.data1, 0), encrypted.data2))
      .toThrow('INVALID_DATA1');
  });

  it('throws INVALID_DATA1 for invalid base64 data1', () => {
    const encrypted = service.encrypt('secret');

    expect(() => service.decrypt('not-valid-base64!!!', encrypted.data2)).toThrow('INVALID_DATA1');
  });

  it('throws INVALID_DATA1 when decrypted data1 is not a valid 32-byte AES key', () => {
    const encrypted = service.encrypt('secret');
    const badKeyData1 = privateEncrypt(
      { key: keyPair.privateKey, padding: constants.RSA_PKCS1_PADDING },
      Buffer.from('short-key', 'utf8'),
    ).toString('base64');

    expect(() => service.decrypt(badKeyData1, encrypted.data2)).toThrow('INVALID_DATA1');
  });

  it('throws INVALID_DATA1 when decrypting with the wrong public key', () => {
    const otherService = new CryptoService(createRsaKeyPair());
    const encrypted = service.encrypt('secret');

    expect(() => otherService.decrypt(encrypted.data1, encrypted.data2)).toThrow('INVALID_DATA1');
  });

  it.each([
    ['invalid base64', 'invalid*base64'],
    ['shorter than 16 bytes', Buffer.alloc(15, 1).toString('base64')],
  ])('throws INVALID_DATA2 for data2 that is %s', (_label, data2) => {
    const encrypted = service.encrypt('secret');

    expect(() => service.decrypt(encrypted.data1, data2)).toThrow('INVALID_DATA2');
  });

  it.each([
    ['authentication tag', 0],
    ['ciphertext', 16],
  ])('throws DECRYPTION_FAILED for a tampered %s', (_label, index) => {
    const encrypted = service.encrypt('secret message');

    expect(() => service.decrypt(encrypted.data1, flipByte(encrypted.data2, index)))
      .toThrow('DECRYPTION_FAILED');
  });

  it('throws DECRYPTION_FAILED for a tampered IV in data1', () => {
    const encrypted = service.encrypt('secret message');
    const keyMaterial = Buffer.from(unwrapData1(encrypted.data1), 'base64');
    keyMaterial[32] ^= 0xff;

    expect(() => service.decrypt(wrapData1(keyMaterial), encrypted.data2))
      .toThrow('DECRYPTION_FAILED');
  });
});
