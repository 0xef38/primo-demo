import type { KeyObject } from 'node:crypto';

export type AesKeyString = string & { readonly __brand: 'AesKeyString' };
export type EncryptedKeyData = string & { readonly __brand: 'EncryptedKeyData' };
export type EncryptedPayloadData = string & { readonly __brand: 'EncryptedPayloadData' };

export type RsaKeyPair = {
  readonly privateKey: KeyObject;
  readonly publicKey: KeyObject;
};

export const CRYPTO_ERROR_CODES = [
  'VALIDATION_ERROR',
  'INVALID_DATA1',
  'INVALID_DATA2',
  'DECRYPTION_FAILED',
  'ENCRYPTION_FAILED',
  'INTERNAL_ERROR',
] as const;

export type CryptoErrorCode = (typeof CRYPTO_ERROR_CODES)[number];

export type CryptoResult<T> =
  | { readonly kind: 'ok'; readonly value: T }
  | { readonly kind: 'err'; readonly code: CryptoErrorCode };

export type EncryptOutput = {
  readonly data1: EncryptedKeyData;
  readonly data2: EncryptedPayloadData;
};

export type DecryptOutput = {
  readonly payload: string;
};

export type ApiResponse<T> =
  | { readonly successful: true; readonly error_code: ''; readonly data: T }
  | { readonly successful: false; readonly error_code: CryptoErrorCode; readonly data: null };
