import { generateKeyPairSync } from 'node:crypto';
import { Test } from '@nestjs/testing';
import { RSA_KEY_PAIR } from '../config/rsa-key.config';
import { parseRsaKeyPair } from './crypto.core';
import { CryptoService } from './crypto.service';

describe('CryptoService', () => {
  let service: CryptoService;

  beforeAll(async () => {
    const generated = generateKeyPairSync('rsa', {
      modulusLength: 2048,
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
    });
    const keyPair = parseRsaKeyPair({
      privateKeyPem: generated.privateKey,
      publicKeyPem: generated.publicKey,
    });

    const moduleRef = await Test.createTestingModule({
      providers: [
        {
          provide: RSA_KEY_PAIR,
          useValue: keyPair,
        },
        CryptoService,
      ],
    }).compile();

    service = moduleRef.get(CryptoService);
  });

  it('encrypts and decrypts a payload end to end', () => {
    const payload = 'Primo service payload';
    const encrypted = service.encrypt(payload);
    const decrypted = service.decrypt(encrypted.data1, encrypted.data2);

    expect(decrypted).toEqual({ kind: 'ok', value: payload });
  });

  it('encrypts and decrypts an empty payload and a 2000-character payload', () => {
    const emptyEncrypted = service.encrypt('');
    expect(service.decrypt(emptyEncrypted.data1, emptyEncrypted.data2)).toEqual({
      kind: 'ok',
      value: '',
    });

    const maxPayload = 'x'.repeat(2000);
    const maxEncrypted = service.encrypt(maxPayload);
    expect(service.decrypt(maxEncrypted.data1, maxEncrypted.data2)).toEqual({
      kind: 'ok',
      value: maxPayload,
    });
  });

  it('returns error variants for malformed inputs', () => {
    const encrypted = service.encrypt('test');

    expect(service.decrypt('not-base64!', encrypted.data2)).toEqual({
      kind: 'err',
      code: 'INVALID_DATA1',
    });
    expect(service.decrypt(encrypted.data1, 'not-base64!')).toEqual({
      kind: 'err',
      code: 'INVALID_DATA2',
    });
  });
});
