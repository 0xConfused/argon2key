// SPDX-License-Identifier: AGPL-3.0-or-later

import { argon2id } from 'hash-wasm';
import {
  ARGON2_LIMITS,
  type Argon2Settings,
  type KeyGenerationResult,
} from '../types';
import {
  hexToBytes,
  isDegenerateBytePattern,
  utf8ToBytes,
  zeroizeBuffer,
} from '../utils/encodingUtils';
import {
  deriveDeterministicSaltBytes,
  deriveSeededIkmBytes,
  deriveSeededPepperBytes,
  deriveSeededSaltBytes,
} from '../utils/seedPrng';
import type { Argon2WorkerResponse } from '../workers/argon2Worker';

export class CryptographicSecurityError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CryptographicSecurityError';
  }
}

export function getRequiredMinIterations(memoryKiB: number): number {
  return memoryKiB < ARGON2_LIMITS.OWASP_T1_MEMORY_KIB
    ? ARGON2_LIMITS.MIN_ITERATIONS_LOW_MEM
    : ARGON2_LIMITS.MIN_ITERATIONS_HIGH_MEM;
}

export function validateSettingsAndInputs(settings: Argon2Settings): {
  valid: boolean;
  errors: string[];
} {
  const errors: string[] = [];

  if (!settings.seedString || settings.seedString.length === 0) {
    errors.push('Seed string cannot be empty. Enter any seed string or click Randomize Seed.');
  }

  if (
    !Number.isInteger(settings.csprngInputBytes) ||
    settings.csprngInputBytes < ARGON2_LIMITS.MIN_IKM_BYTES ||
    settings.csprngInputBytes > ARGON2_LIMITS.MAX_IKM_BYTES
  ) {
    errors.push(
      `IKM expansion length must be between ${ARGON2_LIMITS.MIN_IKM_BYTES} and ${ARGON2_LIMITS.MAX_IKM_BYTES} bytes.`
    );
  }

  if (!Number.isInteger(settings.keyBits) || settings.keyBits < ARGON2_LIMITS.MIN_KEY_BITS) {
    errors.push(`Output key length cannot be set below ${ARGON2_LIMITS.MIN_KEY_BITS} bits (32 bytes).`);
  } else if (settings.keyBits > ARGON2_LIMITS.MAX_KEY_BITS) {
    errors.push(`Output key length exceeds maximum allowed ${ARGON2_LIMITS.MAX_KEY_BITS} bits.`);
  } else if (settings.keyBits % 8 !== 0) {
    errors.push('Output key bit-length must be a multiple of 8 bits.');
  }

  if (
    !Number.isInteger(settings.parallelism) ||
    settings.parallelism < ARGON2_LIMITS.MIN_PARALLELISM ||
    settings.parallelism > ARGON2_LIMITS.MAX_PARALLELISM
  ) {
    errors.push(`Parallelism (lanes) must be between ${ARGON2_LIMITS.MIN_PARALLELISM} and ${ARGON2_LIMITS.MAX_PARALLELISM}.`);
  }

  if (
    !Number.isInteger(settings.memoryKiB) ||
    settings.memoryKiB < ARGON2_LIMITS.MIN_MEMORY_KIB ||
    settings.memoryKiB > ARGON2_LIMITS.MAX_MEMORY_KIB
  ) {
    errors.push(
      `Memory cost must be between ${ARGON2_LIMITS.MIN_MEMORY_KIB} KiB (19 MiB) and ${ARGON2_LIMITS.MAX_MEMORY_KIB} KiB (256 MiB).`
    );
  } else if (settings.memoryKiB < 8 * settings.parallelism) {
    errors.push('RFC 9106 requires memory cost >= 8 * parallelism KiB.');
  }

  const requiredMinIter = getRequiredMinIterations(settings.memoryKiB);
  if (!Number.isInteger(settings.iterations) || settings.iterations < requiredMinIter) {
    errors.push(
      settings.memoryKiB < ARGON2_LIMITS.OWASP_T1_MEMORY_KIB
        ? `OWASP floor: memory under 46 MiB (${ARGON2_LIMITS.OWASP_T1_MEMORY_KIB} KiB) requires iterations >= 2.`
        : `Iterations (time cost) cannot be lower than ${requiredMinIter}.`
    );
  } else if (settings.iterations > ARGON2_LIMITS.MAX_ITERATIONS) {
    errors.push(`Iterations cannot exceed ${ARGON2_LIMITS.MAX_ITERATIONS} in browser mode.`);
  }

  if (settings.autoSalt || settings.saltMode === 'csprng') {
    if (
      settings.csprngSaltBytes < ARGON2_LIMITS.MIN_CSPRNG_SALT_BYTES ||
      settings.csprngSaltBytes > ARGON2_LIMITS.MAX_SALT_BYTES
    ) {
      errors.push(
        `Salt length must be between ${ARGON2_LIMITS.MIN_CSPRNG_SALT_BYTES} and ${ARGON2_LIMITS.MAX_SALT_BYTES} bytes.`
      );
    }
  } else {
    const rawSalt = settings.customSaltInput;
    if (!rawSalt.trim()) {
      errors.push(`Custom salt cannot be empty. Minimum ${ARGON2_LIMITS.MIN_CUSTOM_SALT_BYTES} bytes (128 bits) required.`);
    } else {
      const decodedSalt =
        settings.customSaltFormat === 'hex' ? hexToBytes(rawSalt) : utf8ToBytes(rawSalt.trim());
      if (!decodedSalt) {
        errors.push('Custom salt is not valid hexadecimal.');
      } else {
        if (decodedSalt.length < ARGON2_LIMITS.MIN_CUSTOM_SALT_BYTES) {
          errors.push(
            `Custom salt is ${decodedSalt.length} bytes. Minimum ${ARGON2_LIMITS.MIN_CUSTOM_SALT_BYTES} bytes (128 bits) enforced.`
          );
        } else if (isDegenerateBytePattern(decodedSalt)) {
          errors.push('Custom salt rejected: all-zero or repeating-byte salts weaken Argon2id uniqueness.');
        }
        zeroizeBuffer(decodedSalt);
      }
    }
  }

  if (settings.usePepper && !settings.autoPepper) {
    const rawPepper = settings.pepperInput;
    if (!rawPepper.trim()) {
      errors.push(`Keyed pepper (K) enabled: minimum ${ARGON2_LIMITS.MIN_PEPPER_BYTES} bytes (128 bits) required.`);
    } else {
      const decodedPepper =
        settings.pepperFormat === 'hex' ? hexToBytes(rawPepper) : utf8ToBytes(rawPepper);
      if (!decodedPepper) {
        errors.push('Keyed pepper (K) is not valid hexadecimal.');
      } else {
        if (decodedPepper.length < ARGON2_LIMITS.MIN_PEPPER_BYTES) {
          errors.push(
            `Keyed pepper (K) is ${decodedPepper.length} bytes. Minimum ${ARGON2_LIMITS.MIN_PEPPER_BYTES} bytes (128 bits) enforced.`
          );
        } else if (isDegenerateBytePattern(decodedPepper)) {
          errors.push('Keyed pepper (K) rejected: all-zero or repeating byte patterns.');
        }
        zeroizeBuffer(decodedPepper);
      }
    }
  }

  return {
    valid: errors.length === 0,
    errors,
  };
}

async function runArgon2InWorkerOrFallback(params: {
  password: Uint8Array;
  salt: Uint8Array;
  secret?: Uint8Array;
  iterations: number;
  parallelism: number;
  memorySize: number;
  hashLength: number;
}): Promise<Uint8Array> {
  if (typeof Worker !== 'undefined') {
    try {
      return await new Promise<Uint8Array>((resolve, reject) => {
        const worker = new Worker(new URL('../workers/argon2Worker.ts', import.meta.url), {
          type: 'module',
        });
        const reqId = `${Date.now()}-${Math.random().toString(36).slice(2)}`;

        const passwordCopy = new Uint8Array(params.password);
        const saltCopy = new Uint8Array(params.salt);
        const secretCopy = params.secret ? new Uint8Array(params.secret) : undefined;

        worker.onmessage = (event: MessageEvent<Argon2WorkerResponse>) => {
          const res = event.data;
          if (!res || res.id !== reqId) return;
          worker.terminate();
          if (res.ok && res.derivedBytes) {
            resolve(res.derivedBytes);
          } else {
            reject(new Error(res.error || 'Argon2id worker error'));
          }
        };

        worker.onerror = (err) => {
          worker.terminate();
          passwordCopy.fill(0);
          if (secretCopy) secretCopy.fill(0);
          reject(new Error(err.message || 'Argon2id Web Worker failed to initialize'));
        };

        const transfers: Transferable[] = [passwordCopy.buffer, saltCopy.buffer];
        if (secretCopy) transfers.push(secretCopy.buffer);

        worker.postMessage(
          {
            id: reqId,
            type: 'derive',
            password: passwordCopy,
            salt: saltCopy,
            secret: secretCopy,
            iterations: params.iterations,
            parallelism: params.parallelism,
            memorySize: params.memorySize,
            hashLength: params.hashLength,
          },
          transfers
        );
      });
    } catch {
      // Fallback to asynchronous local WASM execution if Worker creation is blocked
    }
  }

  return argon2id({
    password: params.password,
    salt: params.salt,
    secret: params.secret,
    iterations: params.iterations,
    parallelism: params.parallelism,
    memorySize: params.memorySize,
    hashLength: params.hashLength,
    outputType: 'binary',
  });
}

export async function deriveArgon2SymmetricKey(
  settings: Argon2Settings
): Promise<KeyGenerationResult> {
  const validation = validateSettingsAndInputs(settings);
  if (!validation.valid) {
    throw new CryptographicSecurityError(validation.errors[0]);
  }

  // Deterministically expand seed via RFC 5869 HKDF-SHA256 (32–128 bytes) and prepend with 0x00
  // before the UTF-8 seed bytes. Zero runtime randomness: identical seed + config always yields the same key.
  const expandedLen = Math.max(
    ARGON2_LIMITS.MIN_IKM_BYTES,
    Math.min(ARGON2_LIMITS.MAX_IKM_BYTES, settings.csprngInputBytes)
  );
  const expandedPrefix = deriveSeededIkmBytes(settings.seedString, expandedLen);
  const seedBytes = utf8ToBytes(settings.seedString);
  const inputBytes = new Uint8Array(expandedPrefix.length + 1 + seedBytes.length);
  inputBytes.set(expandedPrefix, 0);
  inputBytes[expandedPrefix.length] = 0x00;
  inputBytes.set(seedBytes, expandedPrefix.length + 1);
  zeroizeBuffer(expandedPrefix);
  zeroizeBuffer(seedBytes);

  let saltBytes: Uint8Array;
  if (settings.autoSalt) {
    const targetLen = Math.max(
      ARGON2_LIMITS.MIN_CSPRNG_SALT_BYTES,
      Math.min(ARGON2_LIMITS.MAX_SALT_BYTES, settings.csprngSaltBytes)
    );
    saltBytes = deriveSeededSaltBytes(settings.seedString, targetLen);
    if (
      saltBytes.length < ARGON2_LIMITS.MIN_CSPRNG_SALT_BYTES ||
      isDegenerateBytePattern(saltBytes)
    ) {
      zeroizeBuffer(inputBytes);
      zeroizeBuffer(saltBytes);
      throw new CryptographicSecurityError('Seeded auto-salt failed minimum 128-bit non-degenerate policy.');
    }
  } else if (settings.saltMode === 'csprng') {
    const targetLen = Math.max(
      ARGON2_LIMITS.MIN_CSPRNG_SALT_BYTES,
      Math.min(ARGON2_LIMITS.MAX_SALT_BYTES, settings.csprngSaltBytes)
    );
    saltBytes = deriveDeterministicSaltBytes(settings.seedString, targetLen);
    if (
      saltBytes.length < ARGON2_LIMITS.MIN_CSPRNG_SALT_BYTES ||
      isDegenerateBytePattern(saltBytes)
    ) {
      zeroizeBuffer(inputBytes);
      zeroizeBuffer(saltBytes);
      throw new CryptographicSecurityError('Deterministic salt failed minimum 128-bit non-degenerate policy.');
    }
  } else {
    const decodedSalt =
      settings.customSaltFormat === 'hex'
        ? hexToBytes(settings.customSaltInput)
        : utf8ToBytes(settings.customSaltInput.trim());
    if (
      !decodedSalt ||
      decodedSalt.length < ARGON2_LIMITS.MIN_CUSTOM_SALT_BYTES ||
      isDegenerateBytePattern(decodedSalt)
    ) {
      zeroizeBuffer(inputBytes);
      if (decodedSalt) zeroizeBuffer(decodedSalt);
      throw new CryptographicSecurityError('Custom salt failed minimum 128-bit non-degenerate policy.');
    }
    saltBytes = decodedSalt;
  }

  let pepperBytes: Uint8Array | null = null;
  if (settings.usePepper) {
    if (settings.autoPepper) {
      pepperBytes = deriveSeededPepperBytes(settings.seedString, 32);
      if (
        pepperBytes.length < ARGON2_LIMITS.MIN_PEPPER_BYTES ||
        isDegenerateBytePattern(pepperBytes)
      ) {
        zeroizeBuffer(inputBytes);
        zeroizeBuffer(saltBytes);
        zeroizeBuffer(pepperBytes);
        throw new CryptographicSecurityError('Seeded auto-pepper failed minimum 128-bit non-degenerate policy.');
      }
    } else {
      const decodedPepper =
        settings.pepperFormat === 'hex'
          ? hexToBytes(settings.pepperInput)
          : utf8ToBytes(settings.pepperInput);
      if (
        !decodedPepper ||
        decodedPepper.length < ARGON2_LIMITS.MIN_PEPPER_BYTES ||
        isDegenerateBytePattern(decodedPepper)
      ) {
        zeroizeBuffer(inputBytes);
        zeroizeBuffer(saltBytes);
        if (decodedPepper) zeroizeBuffer(decodedPepper);
        throw new CryptographicSecurityError('Keyed pepper failed minimum 128-bit non-degenerate policy.');
      }
      pepperBytes = decodedPepper;
    }
  }

  const memoryKiB = Math.max(ARGON2_LIMITS.MIN_MEMORY_KIB, settings.memoryKiB);
  const parallelism = Math.max(
    ARGON2_LIMITS.MIN_PARALLELISM,
    Math.min(ARGON2_LIMITS.MAX_PARALLELISM, settings.parallelism)
  );
  const minIter = getRequiredMinIterations(memoryKiB);
  const iterations = Math.max(minIter, settings.iterations);
  const keyBytesLength = Math.max(ARGON2_LIMITS.MIN_KEY_BITS, settings.keyBits) / 8;

  const keyBytes = await runArgon2InWorkerOrFallback({
    password: inputBytes,
    salt: saltBytes,
    secret: pepperBytes ?? undefined,
    iterations,
    parallelism,
    memorySize: memoryKiB,
    hashLength: keyBytesLength,
  });

  return {
    keyBytes,
    saltBytes,
    inputBytes,
    pepperBytes,
  };
}

export function zeroizeGenerationResult(result: KeyGenerationResult | null): void {
  if (!result) return;
  zeroizeBuffer(result.keyBytes);
  zeroizeBuffer(result.saltBytes);
  zeroizeBuffer(result.inputBytes);
  zeroizeBuffer(result.pepperBytes);
}
