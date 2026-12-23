import { HttpStatus, Inject, Injectable, Logger } from '@nestjs/common';
import {
  constants,
  createCipheriv,
  createDecipheriv,
  privateEncrypt,
  publicDecrypt,
  randomBytes,
} from 'node:crypto';
import { ApiErrorException } from '../common/errors/api-error.exception';
import { RSA_KEY_PAIR } from '../config/rsa-key.config';
import type { EncryptOutput, RsaKeyPair } from './crypto.types';

const AES_ALGORITHM = 'aes-256-gcm';
const AES_KEY_BYTES = 32;
const GCM_IV_BYTES = 12;
const GCM_AUTH_TAG_BYTES = 16;
const AES_KEY_AND_IV_BYTES = AES_KEY_BYTES + GCM_IV_BYTES;

function decodeStrictBase64(input: string): Buffer | null {
  const decoded = Buffer.from(input, 'base64');
  if (decoded.length === 0 || decoded.toString('base64') !== input) {
    return null;
  }

  return decoded;
}

@Injectable()
export class CryptoService {
  private readonly logger = new Logger(CryptoService.name);

  constructor(@Inject(RSA_KEY_PAIR) private readonly keyPair: RsaKeyPair) {}

  encrypt(payload: string): EncryptOutput {
    try {
      const aesKey = randomBytes(AES_KEY_BYTES);
      const iv = randomBytes(GCM_IV_BYTES);

      const cipher = createCipheriv(AES_ALGORITHM, aesKey, iv);
      const ciphertext = Buffer.concat([cipher.update(payload, 'utf8'), cipher.final()]);
      const authTag = cipher.getAuthTag();

      const data2 = Buffer.concat([authTag, ciphertext]).toString('base64');
      const data1 = privateEncrypt(
        { key: this.keyPair.privateKey, padding: constants.RSA_PKCS1_PADDING },
        Buffer.from(Buffer.concat([aesKey, iv]).toString('base64'), 'utf8'),
      ).toString('base64');

      return { data1, data2 };
    } catch (error) {
      this.logger.error('Encryption failed', error);
      throw new ApiErrorException('ENCRYPTION_FAILED', HttpStatus.INTERNAL_SERVER_ERROR);
    }
  }

  decrypt(data1: string, data2: string): string {
    const encryptedKeyBuffer = decodeStrictBase64(data1);
    if (encryptedKeyBuffer === null) {
      throw new ApiErrorException('INVALID_DATA1', HttpStatus.BAD_REQUEST);
    }

    let keyMaterial: Buffer | null;
    try {
      const decryptedKeyBuffer = publicDecrypt(
        { key: this.keyPair.publicKey, padding: constants.RSA_PKCS1_PADDING },
        encryptedKeyBuffer,
      );
      keyMaterial = decodeStrictBase64(decryptedKeyBuffer.toString('utf8'));
    } catch {
      throw new ApiErrorException('INVALID_DATA1', HttpStatus.BAD_REQUEST);
    }

    if (
      keyMaterial === null ||
      (keyMaterial.length !== AES_KEY_BYTES && keyMaterial.length !== AES_KEY_AND_IV_BYTES)
    ) {
      throw new ApiErrorException('INVALID_DATA1', HttpStatus.BAD_REQUEST);
    }

    const hasIvInData1 = keyMaterial.length === AES_KEY_AND_IV_BYTES;
    const authTagOffset = hasIvInData1 ? 0 : GCM_IV_BYTES;
    const ciphertextOffset = authTagOffset + GCM_AUTH_TAG_BYTES;
    const encryptedPayloadBuffer = decodeStrictBase64(data2);
    if (encryptedPayloadBuffer === null || encryptedPayloadBuffer.length < ciphertextOffset) {
      throw new ApiErrorException('INVALID_DATA2', HttpStatus.BAD_REQUEST);
    }

    const aesKey = keyMaterial.subarray(0, AES_KEY_BYTES);
    const iv = hasIvInData1
      ? keyMaterial.subarray(AES_KEY_BYTES)
      : encryptedPayloadBuffer.subarray(0, GCM_IV_BYTES);
    const authTag = encryptedPayloadBuffer.subarray(authTagOffset, ciphertextOffset);
    const ciphertext = encryptedPayloadBuffer.subarray(ciphertextOffset);

    try {
      const decipher = createDecipheriv(AES_ALGORITHM, aesKey, iv);
      decipher.setAuthTag(authTag);
      return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
    } catch {
      throw new ApiErrorException('DECRYPTION_FAILED', HttpStatus.BAD_REQUEST);
    }
  }
}
