import {
  constants,
  createCipheriv,
  createDecipheriv,
  createPrivateKey,
  createPublicKey,
  privateEncrypt,
  publicDecrypt,
  randomBytes,
  timingSafeEqual,
  type KeyObject,
} from 'node:crypto';
import type {
  AesKeyString,
  CryptoResult,
  EncryptedKeyData,
  EncryptedPayloadData,
  EncryptOutput,
  RsaKeyPair,
} from './crypto.types';

const AES_ALGORITHM = 'aes-256-gcm';
const AES_KEY_BYTES = 32;
const GCM_IV_BYTES = 12;
const GCM_AUTH_TAG_BYTES = 16;
const GCM_MIN_BYTES = GCM_IV_BYTES + GCM_AUTH_TAG_BYTES;
const BASE64_PATTERN = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

function decodeStrictBase64(input: string): Buffer | null {
  if (input.length === 0 || input.length % 4 !== 0 || !BASE64_PATTERN.test(input)) {
    return null;
  }

  const decoded = Buffer.from(input, 'base64');
  if (decoded.toString('base64') !== input) {
    return null;
  }

  return decoded;
}

export function isAesKeyString(value: string): value is AesKeyString {
  const decoded = decodeStrictBase64(value);
  return decoded !== null && decoded.length === AES_KEY_BYTES;
}

export function isEncryptedKeyData(value: string): value is EncryptedKeyData {
  const decoded = decodeStrictBase64(value);
  return decoded !== null && decoded.length > 0;
}

export function isEncryptedPayloadData(value: string): value is EncryptedPayloadData {
  const decoded = decodeStrictBase64(value);
  return decoded !== null && decoded.length >= GCM_MIN_BYTES;
}

export function normalizePem(raw: string): string {
  return raw.replaceAll('\\n', '\n').replaceAll('\r\n', '\n').trim();
}

export function parseRsaKeyPair(params: {
  readonly privateKeyPem: string;
  readonly publicKeyPem: string;
}): RsaKeyPair {
  const normalizedPrivatePem = normalizePem(params.privateKeyPem);
  const normalizedPublicPem = normalizePem(params.publicKeyPem);

  if (normalizedPrivatePem.length === 0) {
    throw new Error('RSA private key PEM is empty.');
  }
  if (normalizedPublicPem.length === 0) {
    throw new Error('RSA public key PEM is empty.');
  }

  let privateKey: KeyObject;
  try {
    privateKey = createPrivateKey(normalizedPrivatePem);
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    throw new Error(`Invalid RSA private key PEM: ${detail}`);
  }

  let publicKey: KeyObject;
  try {
    publicKey = createPublicKey(normalizedPublicPem);
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    throw new Error(`Invalid RSA public key PEM: ${detail}`);
  }

  if (privateKey.asymmetricKeyType !== 'rsa') {
    throw new Error(
      `Expected an RSA private key, received ${privateKey.asymmetricKeyType ?? 'unknown'}.`,
    );
  }
  if (publicKey.asymmetricKeyType !== 'rsa') {
    throw new Error(
      `Expected an RSA public key, received ${publicKey.asymmetricKeyType ?? 'unknown'}.`,
    );
  }

  const derivedPublicDer = createPublicKey(privateKey).export({
    type: 'spki',
    format: 'der',
  });
  const providedPublicDer = publicKey.export({
    type: 'spki',
    format: 'der',
  });

  if (
    derivedPublicDer.length !== providedPublicDer.length ||
    !timingSafeEqual(derivedPublicDer, providedPublicDer)
  ) {
    throw new Error('RSA public key does not match the provided RSA private key.');
  }

  return { privateKey, publicKey };
}

export function generateAesKey(): AesKeyString {
  const candidate = randomBytes(AES_KEY_BYTES).toString('base64');
  if (!isAesKeyString(candidate)) {
    throw new Error('Generated AES key did not pass 32-byte base64 validation.');
  }
  return candidate;
}

export function encryptPayload(params: {
  readonly payload: string;
  readonly privateKey: KeyObject;
}): EncryptOutput {
  const aesKey = generateAesKey();
  const aesKeyBuffer = Buffer.from(aesKey, 'base64');
  const iv = randomBytes(GCM_IV_BYTES);

  const cipher = createCipheriv(AES_ALGORITHM, aesKeyBuffer, iv);
  const ciphertext = Buffer.concat([cipher.update(params.payload, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();

  const data2 = Buffer.concat([iv, authTag, ciphertext]).toString('base64');
  const data1 = privateEncrypt(
    { key: params.privateKey, padding: constants.RSA_PKCS1_PADDING },
    Buffer.from(aesKey, 'utf8'),
  ).toString('base64');

  if (!isEncryptedKeyData(data1)) {
    throw new Error('Encrypted key output did not pass base64 validation.');
  }
  if (!isEncryptedPayloadData(data2)) {
    throw new Error('Encrypted payload output did not pass AES-GCM envelope validation.');
  }

  return { data1, data2 };
}

export function decryptPayload(params: {
  readonly data1: string;
  readonly data2: string;
  readonly publicKey: KeyObject;
}): CryptoResult<string> {
  const encryptedKeyBuffer = decodeStrictBase64(params.data1);
  if (encryptedKeyBuffer === null) {
    return { kind: 'err', code: 'INVALID_DATA1' };
  }

  let aesKeyCandidate: string;
  try {
    const decryptedKeyBuffer = publicDecrypt(
      { key: params.publicKey, padding: constants.RSA_PKCS1_PADDING },
      encryptedKeyBuffer,
    );
    aesKeyCandidate = decryptedKeyBuffer.toString('utf8');
  } catch {
    return { kind: 'err', code: 'INVALID_DATA1' };
  }

  if (!isAesKeyString(aesKeyCandidate)) {
    return { kind: 'err', code: 'INVALID_DATA1' };
  }

  const encryptedPayloadBuffer = decodeStrictBase64(params.data2);
  if (encryptedPayloadBuffer === null || encryptedPayloadBuffer.length < GCM_MIN_BYTES) {
    return { kind: 'err', code: 'INVALID_DATA2' };
  }

  const iv = encryptedPayloadBuffer.subarray(0, GCM_IV_BYTES);
  const authTag = encryptedPayloadBuffer.subarray(GCM_IV_BYTES, GCM_MIN_BYTES);
  const ciphertext = encryptedPayloadBuffer.subarray(GCM_MIN_BYTES);

  try {
    const aesKeyBuffer = Buffer.from(aesKeyCandidate, 'base64');
    const decipher = createDecipheriv(AES_ALGORITHM, aesKeyBuffer, iv);
    decipher.setAuthTag(authTag);
    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString(
      'utf8',
    );
    return { kind: 'ok', value: plaintext };
  } catch {
    return { kind: 'err', code: 'DECRYPTION_FAILED' };
  }
}
