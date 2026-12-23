import { createPrivateKey, createPublicKey, type KeyObject } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import type { RsaKeyPair } from '../crypto/crypto.types';

export const RSA_KEY_PAIR = Symbol('RSA_KEY_PAIR');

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

  if (!derivedPublicDer.equals(providedPublicDer)) {
    throw new Error('RSA public key does not match the provided RSA private key.');
  }

  return { privateKey, publicKey };
}

function readPemFromEnvOrPath(params: {
  readonly inlineValue: string | undefined;
  readonly filePath: string | undefined;
  readonly pathVarName: string;
}): string | null {
  if (params.inlineValue?.trim()) {
    return params.inlineValue;
  }

  const filePath = params.filePath?.trim();
  if (filePath) {
    const resolvedPath = resolve(filePath);
    try {
      return readFileSync(resolvedPath, 'utf8');
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      throw new Error(
        `Failed to read ${params.pathVarName} from ${resolvedPath}: ${detail}`,
      );
    }
  }

  return null;
}

export function loadRsaKeyPairFromEnv(env: NodeJS.ProcessEnv = process.env): RsaKeyPair {
  const privateKeyPem = readPemFromEnvOrPath({
    inlineValue: env.RSA_PRIVATE_KEY,
    filePath: env.RSA_PRIVATE_KEY_PATH,
    pathVarName: 'RSA_PRIVATE_KEY_PATH',
  });
  const publicKeyPem = readPemFromEnvOrPath({
    inlineValue: env.RSA_PUBLIC_KEY,
    filePath: env.RSA_PUBLIC_KEY_PATH,
    pathVarName: 'RSA_PUBLIC_KEY_PATH',
  });

  if (privateKeyPem === null || publicKeyPem === null) {
    const missing: string[] = [];
    if (privateKeyPem === null) {
      missing.push('RSA_PRIVATE_KEY (or RSA_PRIVATE_KEY_PATH)');
    }
    if (publicKeyPem === null) {
      missing.push('RSA_PUBLIC_KEY (or RSA_PUBLIC_KEY_PATH)');
    }
    throw new Error(
      `Missing RSA key configuration: ${missing.join(', ')}. ` +
        'Set RSA_PRIVATE_KEY and RSA_PUBLIC_KEY in .env (for example from https://cryptotools.net/rsagen), ' +
        'set RSA_PRIVATE_KEY_PATH and RSA_PUBLIC_KEY_PATH, or run `npm run keys:generate`.',
    );
  }

  return parseRsaKeyPair({ privateKeyPem, publicKeyPem });
}
