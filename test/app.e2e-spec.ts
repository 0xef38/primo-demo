import { generateKeyPairSync } from 'node:crypto';
import { Logger, type INestApplication } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import * as request from 'supertest';
import { AppModule } from '../src/app.module';
import { configureApp } from '../src/app.setup';
import { RSA_KEY_PAIR } from '../src/config/rsa-key.config';
import { CryptoService } from '../src/crypto/crypto.service';
import type { RsaKeyPair } from '../src/crypto/crypto.types';

function flipLastByte(base64Input: string): string {
  const buffer = Buffer.from(base64Input, 'base64');
  const lastIndex = buffer.length - 1;
  buffer[lastIndex] = buffer[lastIndex] ^ 0xff;
  return buffer.toString('base64');
}

describe('Primo Crypto API (e2e)', () => {
  let app: INestApplication;
  const savedEnv = {
    RSA_PRIVATE_KEY: process.env.RSA_PRIVATE_KEY,
    RSA_PUBLIC_KEY: process.env.RSA_PUBLIC_KEY,
    RSA_PRIVATE_KEY_PATH: process.env.RSA_PRIVATE_KEY_PATH,
    RSA_PUBLIC_KEY_PATH: process.env.RSA_PUBLIC_KEY_PATH,
  };

  beforeAll(async () => {
    const generated = generateKeyPairSync('rsa', {
      modulusLength: 2048,
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
    });

    process.env.RSA_PRIVATE_KEY = generated.privateKey.trim().replaceAll('\n', '\\n');
    process.env.RSA_PUBLIC_KEY = generated.publicKey.trim().replaceAll('\n', '\\n');
    delete process.env.RSA_PRIVATE_KEY_PATH;
    delete process.env.RSA_PUBLIC_KEY_PATH;

    const moduleRef = await Test.createTestingModule({
      imports: [AppModule],
    }).compile();

    app = moduleRef.createNestApplication();
    configureApp(app);
    await app.init();
  });

  afterAll(async () => {
    if (app) {
      await app.close();
    }

    for (const [key, value] of Object.entries(savedEnv)) {
      if (value === undefined) {
        delete process.env[key];
      } else {
        process.env[key] = value;
      }
    }
  });

  describe('Swagger documentation', () => {
    it('serves Swagger UI HTML at GET /api-docs', async () => {
      const response = await request(app.getHttpServer()).get('/api-docs');

      expect(response.status).toBe(200);
      expect(response.headers['content-type']).toContain('text/html');
      expect(response.text).toContain('Swagger UI');
    });

    it('exposes OpenAPI spec at GET /api-docs-json with both POST endpoints', async () => {
      const response = await request(app.getHttpServer()).get('/api-docs-json');

      expect(response.status).toBe(200);
      expect(response.body.paths['/get-encrypt-data'].post).toBeDefined();
      expect(response.body.paths['/get-decrypt-data'].post).toBeDefined();
    });
  });

  describe('POST /get-encrypt-data and POST /get-decrypt-data roundtrip', () => {
    it.each([
      ['normal string', 'Hello Primo'],
      ['empty string', ''],
      ['2000-character string', 'k'.repeat(2000)],
      ['UTF-8 string', 'สวัสดี Primo 🔐'],
    ])('encrypts and decrypts %s with exact response shapes', async (_label, payload) => {
      const encryptResponse = await request(app.getHttpServer())
        .post('/get-encrypt-data')
        .send({ payload });

      expect(encryptResponse.status).toBe(200);
      expect(encryptResponse.body).toEqual({
        successful: true,
        error_code: '',
        data: {
          data1: expect.any(String),
          data2: expect.any(String),
        },
      });
      expect(encryptResponse.body.data.data1.length).toBeGreaterThan(0);
      expect(encryptResponse.body.data.data2.length).toBeGreaterThan(0);

      const decryptResponse = await request(app.getHttpServer())
        .post('/get-decrypt-data')
        .send({
          data1: encryptResponse.body.data.data1,
          data2: encryptResponse.body.data.data2,
        });

      expect(decryptResponse.status).toBe(200);
      expect(decryptResponse.body).toEqual({
        successful: true,
        error_code: '',
        data: {
          payload,
        },
      });
    });
  });

  describe('POST /get-encrypt-data validation', () => {
    it.each([
      ['missing payload', {}],
      ['null payload', { payload: null }],
      ['number payload', { payload: 123 }],
      ['boolean payload', { payload: true }],
      ['object payload', { payload: { text: 'hi' } }],
      ['2001-character payload', { payload: 'z'.repeat(2001) }],
    ])('rejects %s with HTTP 400 VALIDATION_ERROR', async (_label, body) => {
      const response = await request(app.getHttpServer()).post('/get-encrypt-data').send(body);

      expect(response.status).toBe(400);
      expect(response.body).toEqual({
        successful: false,
        error_code: 'VALIDATION_ERROR',
        data: null,
      });
    });
    it('rejects malformed JSON body with HTTP 400 VALIDATION_ERROR', async () => {
      const response = await request(app.getHttpServer())
        .post('/get-encrypt-data')
        .set('Content-Type', 'application/json')
        .send('{"payload":');

      expect(response.status).toBe(400);
      expect(response.body).toEqual({
        successful: false,
        error_code: 'VALIDATION_ERROR',
        data: null,
      });
    });
  });

  it('returns HTTP 500 ENCRYPTION_FAILED when encryption fails', async () => {
    const keyPair = app.get<RsaKeyPair>(RSA_KEY_PAIR);
    const invalidService = new CryptoService({
      privateKey: keyPair.publicKey,
      publicKey: keyPair.publicKey,
    });
    const encrypt = jest.spyOn(app.get(CryptoService), 'encrypt')
      .mockImplementationOnce((payload) => invalidService.encrypt(payload));
    const logger = jest.spyOn(Logger.prototype, 'error').mockImplementation(() => undefined);

    try {
      const response = await request(app.getHttpServer())
        .post('/get-encrypt-data')
        .send({ payload: 'valid payload' });

      expect(response.status).toBe(500);
      expect(response.body).toEqual({
        successful: false,
        error_code: 'ENCRYPTION_FAILED',
        data: null,
      });
    } finally {
      encrypt.mockRestore();
      logger.mockRestore();
    }
  });

  describe('POST /get-decrypt-data validation and crypto errors', () => {
    it.each([
      ['missing both fields', {}],
      ['missing data1', { data2: 'abc' }],
      ['missing data2', { data1: 'abc' }],
      ['empty data1', { data1: '', data2: 'abc' }],
      ['empty data2', { data1: 'abc', data2: '' }],
      ['non-string data1', { data1: 123, data2: 'abc' }],
      ['non-string data2', { data1: 'abc', data2: null }],
    ])('rejects %s with HTTP 400 VALIDATION_ERROR', async (_label, body) => {
      const response = await request(app.getHttpServer()).post('/get-decrypt-data').send(body);

      expect(response.status).toBe(400);
      expect(response.body).toEqual({
        successful: false,
        error_code: 'VALIDATION_ERROR',
        data: null,
      });
    });

    it('rejects tampered data1 with HTTP 400 INVALID_DATA1', async () => {
      const encryptResponse = await request(app.getHttpServer())
        .post('/get-encrypt-data')
        .send({ payload: 'verify data1' });

      const response = await request(app.getHttpServer())
        .post('/get-decrypt-data')
        .send({
          data1: flipLastByte(encryptResponse.body.data.data1),
          data2: encryptResponse.body.data.data2,
        });

      expect(response.status).toBe(400);
      expect(response.body).toEqual({
        successful: false,
        error_code: 'INVALID_DATA1',
        data: null,
      });
    });

    it('rejects malformed data2 with HTTP 400 INVALID_DATA2', async () => {
      const encryptResponse = await request(app.getHttpServer())
        .post('/get-encrypt-data')
        .send({ payload: 'verify data2 format' });

      const response = await request(app.getHttpServer())
        .post('/get-decrypt-data')
        .send({
          data1: encryptResponse.body.data.data1,
          data2: 'not-valid-base64!',
        });

      expect(response.status).toBe(400);
      expect(response.body).toEqual({
        successful: false,
        error_code: 'INVALID_DATA2',
        data: null,
      });
    });

    it('rejects tampered data2 with HTTP 400 DECRYPTION_FAILED', async () => {
      const encryptResponse = await request(app.getHttpServer())
        .post('/get-encrypt-data')
        .send({ payload: 'verify data2 integrity' });

      const response = await request(app.getHttpServer())
        .post('/get-decrypt-data')
        .send({
          data1: encryptResponse.body.data.data1,
          data2: flipLastByte(encryptResponse.body.data.data2),
        });

      expect(response.status).toBe(400);
      expect(response.body).toEqual({
        successful: false,
        error_code: 'DECRYPTION_FAILED',
        data: null,
      });
    });
  });
});
