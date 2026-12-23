import { Inject, Injectable } from '@nestjs/common';
import { RSA_KEY_PAIR } from '../config/rsa-key.config';
import { decryptPayload, encryptPayload } from './crypto.core';
import type { CryptoResult, EncryptOutput, RsaKeyPair } from './crypto.types';

@Injectable()
export class CryptoService {
  constructor(@Inject(RSA_KEY_PAIR) private readonly keyPair: RsaKeyPair) {}

  encrypt(payload: string): EncryptOutput {
    return encryptPayload({
      payload,
      privateKey: this.keyPair.privateKey,
    });
  }

  decrypt(data1: string, data2: string): CryptoResult<string> {
    return decryptPayload({
      data1,
      data2,
      publicKey: this.keyPair.publicKey,
    });
  }
}
