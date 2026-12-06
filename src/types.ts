// SPDX-License-Identifier: AGPL-3.0-or-later

export const ARGON2_LIMITS = {
  VARIANT: 'Argon2id' as const,
  VERSION: 19 as const,
  MIN_IKM_BYTES: 32,
  MAX_IKM_BYTES: 128,
  MIN_PEPPER_BYTES: 16,
  MIN_CSPRNG_SALT_BYTES: 16,
  MIN_CUSTOM_SALT_BYTES: 16,
  MAX_SALT_BYTES: 128,
  MIN_MEMORY_KIB: 19456, // 19 MiB (OWASP floor when t >= 2)
  OWASP_T1_MEMORY_KIB: 47104, // 46 MiB (OWASP floor when t = 1)
  DEFAULT_MEMORY_KIB: 131072, // 128 MiB hardened default
  MAX_MEMORY_KIB: 262144, // 256 MiB (browser-safe upper ceiling)
  MIN_ITERATIONS_HIGH_MEM: 1,
  MIN_ITERATIONS_LOW_MEM: 2,
  MAX_ITERATIONS: 16,
  MIN_PARALLELISM: 1,
  MAX_PARALLELISM: 4,
  MIN_KEY_BITS: 256,
  MAX_KEY_BITS: 4096,
} as const;

export type SaltMode = 'csprng' | 'custom';
export type CustomSaltFormat = 'utf8' | 'hex';
export type PepperFormat = 'utf8' | 'hex';
export type KeyOutputEncoding =
  | 'hex-lower'
  | 'hex-upper'
  | 'base64'
  | 'base64url'
  | 'byte-array';

export interface Argon2Settings {
  seedString: string;
  csprngInputBytes: number; // >= 32 (256-bit CSPRNG entropy floor mixed with seed)

  usePepper: boolean;
  autoPepper: boolean;
  pepperInput: string;
  pepperFormat: PepperFormat;

  saltMode: SaltMode;
  autoSalt: boolean;
  csprngSaltBytes: number; // >= 16 (128-bit)
  rotateSaltOnGenerate: boolean;
  customSaltInput: string;
  customSaltFormat: CustomSaltFormat;

  memoryKiB: number; // >= 19456 KiB (19 MiB)
  iterations: number; // >= 1 (>= 2 if memoryKiB < 47104)
  parallelism: number; // 1..4

  keyBits: number; // >= 256, multiple of 8
  outputEncoding: KeyOutputEncoding;
}

export interface KeyGenerationResult {
  keyBytes: Uint8Array;
  saltBytes: Uint8Array;
  inputBytes: Uint8Array;
  pepperBytes: Uint8Array | null;
}
