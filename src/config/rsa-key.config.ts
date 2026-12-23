import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { parseRsaKeyPair } from '../crypto/crypto.core';
import type { RsaKeyPair } from '../crypto/crypto.types';

export const RSA_KEY_PAIR = Symbol('RSA_KEY_PAIR');

function readPemFromEnvOrPath(params: {
  readonly inlineValue: string | undefined;
  readonly filePath: string | undefined;
  readonly pathVarName: string;
}): string | null {
  if (params.inlineValue !== undefined && params.inlineValue.trim().length > 0) {
    return params.inlineValue;
  }

  if (params.filePath !== undefined && params.filePath.trim().length > 0) {
    const resolvedPath = resolve(params.filePath.trim());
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
