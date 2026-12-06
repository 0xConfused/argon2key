// SPDX-License-Identifier: AGPL-3.0-or-later

import {
  ARGON2_LIMITS,
  type Argon2Settings,
} from '../types';
import { bytesToBase64Url, bytesToHex, utf8ToBytes } from './encodingUtils';

/**
 * Pure TypeScript FIPS 180-4 SHA-256 and RFC 2104 HMAC-SHA256 primitives
 * used strictly inside RFC 5869 HKDF-Extract and HKDF-Expand.
 */
const SHA256_HASH_LEN = 32;

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const SHA256_INIT = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

function rotr32(x: number, n: number): number {
  return (x >>> n) | (x << (32 - n));
}

function sha256Primitive(input: Uint8Array): Uint8Array {
  const bitLenHi = Math.floor((input.length * 8) / 0x100000000);
  const bitLenLo = (input.length * 8) >>> 0;

  const paddedLen = Math.ceil((input.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(input, 0);
  padded[input.length] = 0x80;

  const view = new DataView(padded.buffer);
  view.setUint32(paddedLen - 8, bitLenHi, false);
  view.setUint32(paddedLen - 4, bitLenLo, false);

  const h = new Uint32Array(SHA256_INIT);
  const w = new Uint32Array(64);

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h[0];
    let b = h[1];
    let c = h[2];
    let d = h[3];
    let e = h[4];
    let f = h[5];
    let g = h[6];
    let hh = h[7];

    for (let i = 0; i < 64; i++) {
      const S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (hh + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      hh = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h[0] = (h[0] + a) >>> 0;
    h[1] = (h[1] + b) >>> 0;
    h[2] = (h[2] + c) >>> 0;
    h[3] = (h[3] + d) >>> 0;
    h[4] = (h[4] + e) >>> 0;
    h[5] = (h[5] + f) >>> 0;
    h[6] = (h[6] + g) >>> 0;
    h[7] = (h[7] + hh) >>> 0;
  }

  const out = new Uint8Array(SHA256_HASH_LEN);
  const outView = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) {
    outView.setUint32(i * 4, h[i], false);
  }
  padded.fill(0);
  w.fill(0);
  return out;
}

function hmacSha256Primitive(key: Uint8Array, message: Uint8Array): Uint8Array {
  const blockKey = new Uint8Array(64);
  if (key.length > 64) {
    const hashed = sha256Primitive(key);
    blockKey.set(hashed, 0);
    hashed.fill(0);
  } else {
    blockKey.set(key, 0);
  }

  const iPad = new Uint8Array(64 + message.length);
  const oPad = new Uint8Array(64 + SHA256_HASH_LEN);

  for (let i = 0; i < 64; i++) {
    iPad[i] = blockKey[i] ^ 0x36;
    oPad[i] = blockKey[i] ^ 0x5c;
  }
  iPad.set(message, 64);

  const innerHash = sha256Primitive(iPad);
  oPad.set(innerHash, 64);
  const mac = sha256Primitive(oPad);

  blockKey.fill(0);
  iPad.fill(0);
  oPad.fill(0);
  innerHash.fill(0);

  return mac;
}

/**
 * RFC 5869 §2.2 HKDF-Extract(salt, IKM) -> PRK
 */
export function hkdfExtractSync(salt: Uint8Array, ikm: Uint8Array): Uint8Array {
  const effectiveSalt = salt.length > 0 ? salt : new Uint8Array(SHA256_HASH_LEN);
  return hmacSha256Primitive(effectiveSalt, ikm);
}

/**
 * RFC 5869 §2.3 HKDF-Expand(PRK, info, L) -> OKM
 */
export function hkdfExpandSync(
  prk: Uint8Array,
  info: Uint8Array,
  length: number
): Uint8Array {
  if (prk.length < SHA256_HASH_LEN) {
    throw new Error('RFC 5869 requires PRK length >= HashLen (32 bytes).');
  }
  if (!Number.isInteger(length) || length < 0 || length > 255 * SHA256_HASH_LEN) {
    throw new Error('RFC 5869 HKDF-Expand output length must be 0..8160 bytes.');
  }
  if (length === 0) return new Uint8Array(0);

  const n = Math.ceil(length / SHA256_HASH_LEN);
  const okm = new Uint8Array(length);
  let prevT = new Uint8Array(0);
  let writeOffset = 0;

  for (let i = 1; i <= n; i++) {
    const msg = new Uint8Array(prevT.length + info.length + 1);
    msg.set(prevT, 0);
    msg.set(info, prevT.length);
    msg[prevT.length + info.length] = i;

    const nextT = hmacSha256Primitive(prk, msg);
    msg.fill(0);
    prevT.fill(0);

    const copyLen = Math.min(SHA256_HASH_LEN, length - writeOffset);
    okm.set(nextT.subarray(0, copyLen), writeOffset);
    writeOffset += copyLen;
    prevT = nextT;
  }

  prevT.fill(0);
  return okm;
}

/**
 * Full RFC 5869 HKDF-SHA256 (Extract + Expand).
 */
export function hkdfSha256Sync(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array,
  length: number
): Uint8Array {
  const prk = hkdfExtractSync(salt, ikm);
  try {
    return hkdfExpandSync(prk, info, length);
  } finally {
    prk.fill(0);
  }
}

const HKDF_PARAM_SALT = utf8ToBytes('0xCONFUSED.argon2id.hkdf-salt.v1');
const HKDF_FP_INFO = utf8ToBytes('0xCONFUSED.argon2id.param-fp.v1');

class HkdfSeedStream {
  private readonly prk: Uint8Array;
  private epoch = 0;
  private okm = new Uint8Array(0);
  private offset = 0;

  constructor(seedString: string) {
    const seedBytes = utf8ToBytes(seedString);
    this.prk = hkdfExtractSync(HKDF_PARAM_SALT, seedBytes);
    seedBytes.fill(0);
    this.refill();
  }

  private refill(): void {
    this.okm.fill(0);
    const info = utf8ToBytes(`0xCONFUSED.argon2id.param-seed.v1#${this.epoch++}`);
    // Derive 128 bytes per epoch via RFC 5869 HKDF-Expand
    this.okm = hkdfExpandSync(this.prk, info, 128);
    info.fill(0);
    this.offset = 0;
  }

  nextUint32(): number {
    if (this.offset + 4 > this.okm.length) {
      this.refill();
    }
    const view = new DataView(this.okm.buffer);
    const val = view.getUint32(this.offset, false);
    this.offset += 4;
    return val;
  }

  /**
   * Unbiased rejection-sampled integer in [minInclusive, maxInclusive].
   */
  nextRange(minInclusive: number, maxInclusive: number): number {
    const span = maxInclusive - minInclusive + 1;
    if (span <= 1) return minInclusive;
    const limit = Math.floor(0x100000000 / span) * span;
    let candidate = this.nextUint32();
    while (candidate >= limit) {
      candidate = this.nextUint32();
    }
    return minInclusive + (candidate % span);
  }

  pick<T>(items: readonly T[]): T {
    return items[this.nextRange(0, items.length - 1)];
  }

  destroy(): void {
    this.prk.fill(0);
    this.okm.fill(0);
  }
}

const SEEDED_IKM_BYTE_POOL = [96, 128] as const;
const SEEDED_SALT_BYTE_POOL = [32, 64] as const;
const SEEDED_KEY_BIT_POOL = [512, 768, 1024] as const;

export interface SeedParameterFlags {
  autoSalt?: boolean;
  autoPepper?: boolean;
  saltBytes?: number;
  randomizeAutoFlags?: boolean;
}

export interface SeededArgon2Params {
  memoryKiB: number;
  iterations: number;
  parallelism: number;
  csprngInputBytes: number;
  csprngSaltBytes: number;
  keyBits: number;
  autoSalt: boolean;
  autoPepper: boolean;
  seededSaltHex?: string;
  seededPepperHex?: string;
}

/**
 * Deterministically derives a domain-separated IKM expansion prefix via RFC 5869 HKDF-SHA256
 * from the seed string (`byteLength` clamped to 32..128 bytes) with zero runtime randomness.
 */
export function deriveSeededIkmBytes(
  seedString: string,
  byteLength = 128
): Uint8Array {
  const safeLen = Math.round(
    Math.max(
      ARGON2_LIMITS.MIN_IKM_BYTES,
      Math.min(ARGON2_LIMITS.MAX_IKM_BYTES, byteLength)
    )
  );
  const normalized = seedString.length > 0 ? seedString : '0';
  const seedBytes = utf8ToBytes(normalized);
  const info = utf8ToBytes(`0xCONFUSED.argon2id.ikm-expand.v1#${safeLen}`);
  try {
    return hkdfSha256Sync(seedBytes, HKDF_PARAM_SALT, info, safeLen);
  } finally {
    seedBytes.fill(0);
    info.fill(0);
  }
}

/**
 * Deterministically derives a domain-separated pseudorandom salt via RFC 5869 HKDF-SHA256
 * from the seed string (`byteLength` clamped to 16..128 bytes) when Auto-seed is active.
 */
export function deriveSeededSaltBytes(
  seedString: string,
  byteLength = 32
): Uint8Array {
  const safeLen = Math.round(
    Math.max(
      ARGON2_LIMITS.MIN_CSPRNG_SALT_BYTES,
      Math.min(ARGON2_LIMITS.MAX_SALT_BYTES, byteLength)
    )
  );
  const normalized = seedString.length > 0 ? seedString : '0';
  const seedBytes = utf8ToBytes(normalized);
  const info = utf8ToBytes(`0xCONFUSED.argon2id.auto-salt.v1#${safeLen}`);
  try {
    return hkdfSha256Sync(seedBytes, HKDF_PARAM_SALT, info, safeLen);
  } finally {
    seedBytes.fill(0);
    info.fill(0);
  }
}

/**
 * Deterministically derives a standard seeded salt via RFC 5869 HKDF-SHA256
 * on a disjoint domain tag when Auto-seed is unchecked and custom salt is not selected.
 */
export function deriveDeterministicSaltBytes(
  seedString: string,
  byteLength = 32
): Uint8Array {
  const safeLen = Math.round(
    Math.max(
      ARGON2_LIMITS.MIN_CSPRNG_SALT_BYTES,
      Math.min(ARGON2_LIMITS.MAX_SALT_BYTES, byteLength)
    )
  );
  const normalized = seedString.length > 0 ? seedString : '0';
  const seedBytes = utf8ToBytes(normalized);
  const info = utf8ToBytes(`0xCONFUSED.argon2id.det-salt.v1#${safeLen}`);
  try {
    return hkdfSha256Sync(seedBytes, HKDF_PARAM_SALT, info, safeLen);
  } finally {
    seedBytes.fill(0);
    info.fill(0);
  }
}

export function deriveSeededSaltHex(seedString: string, byteLength = 32): string {
  const bytes = deriveSeededSaltBytes(seedString, byteLength);
  try {
    return bytesToHex(bytes, false);
  } finally {
    bytes.fill(0);
  }
}

/**
 * Deterministically derives a domain-separated pseudorandom 256-bit (or custom >=16 B)
 * keyed pepper (K) via RFC 5869 HKDF-SHA256 from the seed string.
 */
export function deriveSeededPepperBytes(
  seedString: string,
  byteLength = 32
): Uint8Array {
  const safeLen = Math.round(
    Math.max(ARGON2_LIMITS.MIN_PEPPER_BYTES, Math.min(128, byteLength))
  );
  const normalized = seedString.length > 0 ? seedString : '0';
  const seedBytes = utf8ToBytes(normalized);
  const info = utf8ToBytes(`0xCONFUSED.argon2id.auto-pepper.v1#${safeLen}`);
  try {
    return hkdfSha256Sync(seedBytes, HKDF_PARAM_SALT, info, safeLen);
  } finally {
    seedBytes.fill(0);
    info.fill(0);
  }
}

export function deriveSeededPepperHex(seedString: string, byteLength = 32): string {
  const bytes = deriveSeededPepperBytes(seedString, byteLength);
  try {
    return bytesToHex(bytes, false);
  } finally {
    bytes.fill(0);
  }
}

/**
 * Deterministically and pseudorandomly populates Argon2id cryptographic work parameters
 * from an arbitrary seed string via RFC 5869 HKDF-SHA256 within high-security tiers
 * (never alters output encoding). Optionally derives seeded salt and pepper when flagged
 * or randomizes their usage when randomizeAutoFlags is enabled.
 */
export function deriveParametersFromSeed(
  seedString: string,
  flags: SeedParameterFlags = {}
): SeededArgon2Params {
  const normalized = seedString.length > 0 ? seedString : '0';
  const stream = new HkdfSeedStream(normalized);

  try {
    // Seeded memory in 1 MiB steps across [64 MiB, 192 MiB] (exceeds RFC 9106 / OWASP floors)
    const memoryMiB = stream.nextRange(64, 192);
    const memoryKiB = Math.max(ARGON2_LIMITS.MIN_MEMORY_KIB, memoryMiB * 1024);

    const parallelism = stream.nextRange(
      ARGON2_LIMITS.MIN_PARALLELISM,
      ARGON2_LIMITS.MAX_PARALLELISM
    );

    const minIter = Math.max(
      3,
      memoryKiB < ARGON2_LIMITS.OWASP_T1_MEMORY_KIB
        ? ARGON2_LIMITS.MIN_ITERATIONS_LOW_MEM
        : ARGON2_LIMITS.MIN_ITERATIONS_HIGH_MEM
    );
    const iterations = stream.nextRange(minIter, 6);

    const csprngInputBytes = stream.pick(SEEDED_IKM_BYTE_POOL);
    const csprngSaltBytes = stream.pick(SEEDED_SALT_BYTE_POOL);
    const keyBits = stream.pick(SEEDED_KEY_BIT_POOL);

    const randomAutoSalt = stream.nextRange(0, 1) === 1;
    const randomAutoPepper = stream.nextRange(0, 1) === 1;

    const autoSalt = flags.randomizeAutoFlags
      ? randomAutoSalt
      : Boolean(flags.autoSalt);
    const autoPepper = flags.randomizeAutoFlags
      ? randomAutoPepper
      : Boolean(flags.autoPepper);
    const targetSaltLen = flags.saltBytes ?? csprngSaltBytes;

    return {
      memoryKiB,
      iterations,
      parallelism,
      csprngInputBytes,
      csprngSaltBytes,
      keyBits,
      autoSalt,
      autoPepper,
      seededSaltHex: autoSalt
        ? deriveSeededSaltHex(normalized, targetSaltLen)
        : undefined,
      seededPepperHex: autoPepper ? deriveSeededPepperHex(normalized, 32) : undefined,
    };
  } finally {
    stream.destroy();
  }
}

export function applySeedToSettings(
  seedString: string,
  base: Argon2Settings,
  flags: SeedParameterFlags = {}
): Argon2Settings {
  const autoSaltInput = flags.autoSalt ?? base.autoSalt;
  const autoPepperInput = flags.autoPepper ?? base.autoPepper;
  const derived = deriveParametersFromSeed(seedString, {
    autoSalt: autoSaltInput,
    autoPepper: autoPepperInput,
    saltBytes: flags.saltBytes,
    randomizeAutoFlags: flags.randomizeAutoFlags,
  });

  return {
    ...base,
    seedString,
    autoSalt: derived.autoSalt,
    autoPepper: derived.autoPepper,
    saltMode: flags.randomizeAutoFlags ? 'csprng' : base.saltMode,
    usePepper: flags.randomizeAutoFlags
      ? derived.autoPepper
      : derived.autoPepper
      ? true
      : base.usePepper,
    memoryKiB: derived.memoryKiB,
    iterations: derived.iterations,
    parallelism: derived.parallelism,
    csprngInputBytes: derived.csprngInputBytes,
    csprngSaltBytes: derived.csprngSaltBytes,
    keyBits: derived.keyBits,
  };
}

/**
 * Generates a 192-bit CSPRNG URL-safe seed string using browser Web Crypto.
 */
export function generateRandomSeedString(): string {
  if (typeof window !== 'undefined' && window.crypto?.getRandomValues) {
    const bytes = new Uint8Array(24);
    window.crypto.getRandomValues(bytes);
    const token = bytesToBase64Url(bytes);
    bytes.fill(0);
    return token;
  }
  return `seed-${Date.now().toString(36)}`;
}

/**
 * Computes a short non-secret 64-bit HKDF-SHA256 fingerprint of the current seed string.
 */
export function getSeedFingerprintHex(seedString: string): string {
  if (!seedString) return '----------------';
  const seedBytes = utf8ToBytes(seedString);
  const okm = hkdfSha256Sync(seedBytes, HKDF_PARAM_SALT, HKDF_FP_INFO, 8);
  const fp = bytesToHex(okm, false);
  seedBytes.fill(0);
  okm.fill(0);
  return fp;
}
