// SPDX-License-Identifier: AGPL-3.0-or-later

import {
  ARGON2_LIMITS,
  type Argon2Settings,
  type CustomSaltFormat,
  type KeyOutputEncoding,
  type PepperFormat,
  type SaltMode,
} from '../types';
import { getRequiredMinIterations } from '../services/argon2Service';
import {
  base64ToBytes,
  bytesToBase64Url,
  utf8ToBytes,
} from './encodingUtils';
import { applySeedToSettings } from './seedPrng';

export const BASE_ARGON2_SETTINGS: Argon2Settings = {
  seedString: '',
  csprngInputBytes: 128,

  usePepper: false,
  autoPepper: false,
  pepperInput: '',
  pepperFormat: 'utf8',

  saltMode: 'csprng',
  autoSalt: false,
  csprngSaltBytes: 64,
  rotateSaltOnGenerate: true,
  customSaltInput: '',
  customSaltFormat: 'utf8',

  memoryKiB: ARGON2_LIMITS.DEFAULT_MEMORY_KIB,
  iterations: 4,
  parallelism: 4,

  keyBits: 512,
  outputEncoding: 'hex-lower',
};

export function createSeededSettings(seedString?: string): Argon2Settings {
  if (seedString && seedString.length > 0) {
    return applySeedToSettings(seedString, BASE_ARGON2_SETTINGS);
  }
  return { ...BASE_ARGON2_SETTINGS };
}

const BINARY_CODEC_V1 = 0x01;
const BINARY_V1_HEADER_BYTES = 13;

const BINARY_CODEC_V2 = 0x02;
const BINARY_V2_HEADER_BYTES = 7;

// v3 sets top 2 bits to 0b01 (bytes[0] in 0x40..0x7F), completely disjoint from v1 (0x01) and v2 (0x20..0x2F)
const BINARY_CODEC_V3_TOP2 = 0x01;
const BINARY_V3_HEADER_BYTES = 7;
const MAX_CUSTOM_SALT_UTF8_BYTES = 256;

const ENCODING_TO_CODE: Record<KeyOutputEncoding, number> = {
  'hex-lower': 0,
  'hex-upper': 1,
  base64: 2,
  base64url: 3,
  'byte-array': 4,
};

const CODE_TO_ENCODING: readonly KeyOutputEncoding[] = [
  'hex-lower',
  'hex-upper',
  'base64',
  'base64url',
  'byte-array',
] as const;

// Exact lossless cardinalities & offsets for v2 (56-bit / 7-byte header)
const MEM_MIN_KIB = ARGON2_LIMITS.MIN_MEMORY_KIB; // 19456
const MEM_MAX_KIB = ARGON2_LIMITS.MAX_MEMORY_KIB; // 262144
const MEM_OFFSET_MAX = MEM_MAX_KIB - MEM_MIN_KIB; // 242688 (< 2^18)

const IKM_MIN_BYTES = ARGON2_LIMITS.MIN_IKM_BYTES; // 32
const IKM_SPAN = ARGON2_LIMITS.MAX_IKM_BYTES - IKM_MIN_BYTES + 1; // 97

const KEY_MIN_BYTES = ARGON2_LIMITS.MIN_KEY_BITS / 8; // 32
const KEY_BYTE_SPAN = ARGON2_LIMITS.MAX_KEY_BITS / 8 - KEY_MIN_BYTES + 1; // 481

const ENC_SPAN = CODE_TO_ENCODING.length; // 5

const SALT_MIN_BYTES = ARGON2_LIMITS.MIN_CSPRNG_SALT_BYTES; // 16
const CSPRNG_SALT_SPAN = ARGON2_LIMITS.MAX_SALT_BYTES - SALT_MIN_BYTES + 1; // 113
const SALT_CSPRNG_STATES = CSPRNG_SALT_SPAN * 2; // 226 (size 16..128 x rotateSalt bool)
const SALT_CUSTOM_BASE = SALT_CSPRNG_STATES; // 226..229 (customFormat x rotateSalt bool)
const SALT_STATE_TOTAL = SALT_CSPRNG_STATES + 4; // 230

// Product fits cleanly inside 28 bits for v2: 2 * 2 * 5 * 97 * 481 * 230 = 214,622,200 (< 2^28)
const LO28_CARDINALITY = 2 * 2 * ENC_SPAN * IKM_SPAN * KEY_BYTE_SPAN * SALT_STATE_TOTAL;

// Exact 54-bit mixed-radix space for v3 (includes autoSalt & autoPepper flags in the same 7-byte header):
// 2 (autoSalt) * 2 (autoPepper) * 2 (usePepper) * 2 (pepperFormat) * 5 (enc) * 230 (salt) * 97 (ikm) * 481 (key) * 16 (iter) * 4 (p) * 242689 (mem)
// = 13,334,130,456,524,800 (< 2^54 = 18,014,398,509,481,984)
const MEM_SPAN_BIG = BigInt(MEM_OFFSET_MAX + 1); // 242689n
const ITER_SPAN_BIG = BigInt(ARGON2_LIMITS.MAX_ITERATIONS); // 16n
const P_SPAN_BIG = BigInt(ARGON2_LIMITS.MAX_PARALLELISM); // 4n
const KEY_BYTE_SPAN_BIG = BigInt(KEY_BYTE_SPAN); // 481n
const IKM_SPAN_BIG = BigInt(IKM_SPAN); // 97n
const SALT_STATE_TOTAL_BIG = BigInt(SALT_STATE_TOTAL); // 230n
const ENC_SPAN_BIG = BigInt(ENC_SPAN); // 5n
const PRODUCT_V3_BIG =
  2n *
  2n *
  2n *
  2n *
  ENC_SPAN_BIG *
  SALT_STATE_TOTAL_BIG *
  IKM_SPAN_BIG *
  KEY_BYTE_SPAN_BIG *
  ITER_SPAN_BIG *
  P_SPAN_BIG *
  MEM_SPAN_BIG;

const FORBIDDEN_URL_KEYS = new Set([
  '__proto__',
  'constructor',
  'prototype',
]);

const SECRET_PARAM_KEYS = new Set([
  'password',
  'passphrase',
  'secret',
  'ikm',
  'key',
  'pepperinput',
  'peppervalue',
  'hybridpassphraseinput',
  'deterministicinput',
]);

const CONTROL_CHAR_REGEX = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/;
const fatalUtf8Decoder = new TextDecoder('utf-8', { fatal: true });

function truncateValidUtf8(bytes: Uint8Array, maxBytes: number): Uint8Array {
  if (bytes.length <= maxBytes) return bytes;
  let end = maxBytes;
  // Walk back past trailing UTF-8 continuation bytes (10xxxxxx) and the incomplete lead byte
  while (end > 0 && (bytes[end] & 0xc0) === 0x80) {
    end--;
  }
  return bytes.subarray(0, end);
}

function decodeCustomSaltUtf8(slice: Uint8Array): string | null {
  if (slice.length > MAX_CUSTOM_SALT_UTF8_BYTES) return null;
  if (slice.length === 0) return '';
  try {
    const decoded = fatalUtf8Decoder.decode(slice);
    if (CONTROL_CHAR_REGEX.test(decoded)) {
      return null;
    }
    return decoded;
  } catch {
    return null;
  }
}

function parseBoolParam(raw: string | null): boolean | null {
  if (raw === null) return null;
  const v = raw.trim().toLowerCase();
  if (v === '1' || v === 'true' || v === 'yes' || v === 'on') return true;
  if (v === '0' || v === 'false' || v === 'no' || v === 'off') return false;
  return null;
}

function parseMemoryKiBParam(raw: string | null): { value: number; clamped: boolean } | null {
  if (raw === null || !raw.trim()) return null;
  const trimmed = raw.trim().toLowerCase();
  let kib: number | null = null;

  const mibMatch = trimmed.match(/^(\d+(?:\.\d+)?)\s*mib$/i);
  if (mibMatch) {
    kib = Math.round(parseFloat(mibMatch[1]) * 1024);
  } else if (/^\d+$/.test(trimmed)) {
    kib = parseInt(trimmed, 10);
  }

  if (kib === null || !Number.isFinite(kib)) return null;
  const clampedVal = Math.max(MEM_MIN_KIB, Math.min(MEM_MAX_KIB, kib));
  return { value: clampedVal, clamped: clampedVal !== kib };
}

function clampIntParam(
  raw: string | null,
  min: number,
  max: number,
  step = 1
): { value: number; clamped: boolean } | null {
  if (raw === null || !/^-?\d+$/.test(raw.trim())) return null;
  const parsed = parseInt(raw.trim(), 10);
  if (!Number.isFinite(parsed)) return null;
  const stepped = step > 1 ? Math.round(parsed / step) * step : parsed;
  const clampedVal = Math.max(min, Math.min(max, stepped));
  return { value: clampedVal, clamped: clampedVal !== parsed };
}

/**
 * Lossless 7-byte (56-bit) big-endian compact wire format (v3):
 *   bits 55..54: version2bit = 0b01 (bytes[0] in 0x40..0x7F)
 *   bits 53..0 : 54-bit mixed-radix exact pack (< 2^54):
 *     autoSalt (2) x autoPepper (2) x usePepper (2) x pepperFormat (2)
 *     x outputEncoding (5) x saltState (230) x csprngInputBytes (97)
 *     x keyBytes (481) x iterations (16) x parallelism (4) x memoryKiB (242,689)
 * Trailing bytes [7..]: UTF-8 bytes of customSaltInput (valid only when saltMode === 'custom' && !autoSalt).
 */
export function encodeSettingsToBytes(settings: Argon2Settings): Uint8Array {
  const safeMem = Math.round(
    Math.max(
      MEM_MIN_KIB,
      Math.min(
        MEM_MAX_KIB,
        Number.isFinite(settings.memoryKiB) ? settings.memoryKiB : ARGON2_LIMITS.DEFAULT_MEMORY_KIB
      )
    )
  );
  const memOffset = safeMem - MEM_MIN_KIB;

  const safeIter = Math.round(
    Math.max(
      1,
      Math.min(
        ARGON2_LIMITS.MAX_ITERATIONS,
        Number.isFinite(settings.iterations) ? settings.iterations : 4
      )
    )
  );
  const iterMinus1 = safeIter - 1;

  const safeP = Math.round(
    Math.max(
      ARGON2_LIMITS.MIN_PARALLELISM,
      Math.min(
        ARGON2_LIMITS.MAX_PARALLELISM,
        Number.isFinite(settings.parallelism) ? settings.parallelism : 4
      )
    )
  );
  const pMinus1 = safeP - 1;

  const autoSaltBit = settings.autoSalt ? 1n : 0n;
  const autoPepperBit = settings.autoPepper ? 1n : 0n;
  const usePepperBit = settings.usePepper ? 1n : 0n;
  const pepperFmtBit = settings.pepperFormat === 'hex' ? 1n : 0n;
  const encodingCode = ENCODING_TO_CODE[settings.outputEncoding] ?? 0;

  const safeIkm = Math.round(
    Math.max(
      IKM_MIN_BYTES,
      Math.min(
        ARGON2_LIMITS.MAX_IKM_BYTES,
        Number.isFinite(settings.csprngInputBytes) ? settings.csprngInputBytes : 128
      )
    )
  );
  const ikmOffset = safeIkm - IKM_MIN_BYTES;

  const rawKeyBits = Number.isFinite(settings.keyBits) ? settings.keyBits : 512;
  const snappedBits = Math.round(rawKeyBits / 8) * 8;
  const safeBits = Math.max(
    ARGON2_LIMITS.MIN_KEY_BITS,
    Math.min(ARGON2_LIMITS.MAX_KEY_BITS, snappedBits)
  );
  const keyByteOffset = safeBits / 8 - KEY_MIN_BYTES;

  const rotateBit = settings.rotateSaltOnGenerate ? 1 : 0;
  let saltState: number;
  let customSaltBytes: Uint8Array = new Uint8Array(0);

  if (!settings.autoSalt && settings.saltMode === 'custom') {
    const customFmtBit = settings.customSaltFormat === 'hex' ? 1 : 0;
    saltState = SALT_CUSTOM_BASE + customFmtBit * 2 + rotateBit;
    const trimmedSalt = settings.customSaltInput.trim();
    if (trimmedSalt.length > 0 && !CONTROL_CHAR_REGEX.test(trimmedSalt)) {
      customSaltBytes = truncateValidUtf8(
        utf8ToBytes(trimmedSalt),
        MAX_CUSTOM_SALT_UTF8_BYTES
      );
    }
  } else {
    const safeSaltBytes = Math.round(
      Math.max(
        SALT_MIN_BYTES,
        Math.min(
          ARGON2_LIMITS.MAX_SALT_BYTES,
          Number.isFinite(settings.csprngSaltBytes) ? settings.csprngSaltBytes : 64
        )
      )
    );
    saltState = (safeSaltBytes - SALT_MIN_BYTES) * 2 + rotateBit;
  }

  let acc = BigInt(memOffset);
  acc = acc * P_SPAN_BIG + BigInt(pMinus1);
  acc = acc * ITER_SPAN_BIG + BigInt(iterMinus1);
  acc = acc * KEY_BYTE_SPAN_BIG + BigInt(keyByteOffset);
  acc = acc * IKM_SPAN_BIG + BigInt(ikmOffset);
  acc = acc * SALT_STATE_TOTAL_BIG + BigInt(saltState);
  acc = acc * ENC_SPAN_BIG + BigInt(encodingCode);
  acc = acc * 2n + pepperFmtBit;
  acc = acc * 2n + usePepperBit;
  acc = acc * 2n + autoPepperBit;
  acc = acc * 2n + autoSaltBit;

  let word56 = (BigInt(BINARY_CODEC_V3_TOP2) << 54n) | acc;

  const buf = new Uint8Array(BINARY_V3_HEADER_BYTES + customSaltBytes.length);
  for (let i = BINARY_V3_HEADER_BYTES - 1; i >= 0; i--) {
    buf[i] = Number(word56 & 0xffn);
    word56 >>= 8n;
  }

  if (customSaltBytes.length > 0) {
    buf.set(customSaltBytes, BINARY_V3_HEADER_BYTES);
  }

  return buf;
}

function applyDecodedV3BytesToSettings(
  bytes: Uint8Array,
  target: Argon2Settings
): { ok: boolean; clamped: boolean } {
  if (bytes.length < BINARY_V3_HEADER_BYTES) {
    return { ok: false, clamped: false };
  }

  let word56 = 0n;
  for (let i = 0; i < BINARY_V3_HEADER_BYTES; i++) {
    word56 = (word56 << 8n) | BigInt(bytes[i]);
  }

  if (Number(word56 >> 54n) !== BINARY_CODEC_V3_TOP2) {
    return { ok: false, clamped: false };
  }

  let rem = word56 & ((1n << 54n) - 1n);
  if (rem >= PRODUCT_V3_BIG) {
    return { ok: false, clamped: false };
  }

  const autoSalt = rem % 2n === 1n;
  rem /= 2n;

  const autoPepper = rem % 2n === 1n;
  rem /= 2n;

  const usePepper = rem % 2n === 1n;
  rem /= 2n;

  const pepperFormat: PepperFormat = rem % 2n === 1n ? 'hex' : 'utf8';
  rem /= 2n;

  const encodingCode = Number(rem % ENC_SPAN_BIG);
  rem /= ENC_SPAN_BIG;
  if (encodingCode < 0 || encodingCode >= CODE_TO_ENCODING.length) {
    return { ok: false, clamped: false };
  }

  const saltState = Number(rem % SALT_STATE_TOTAL_BIG);
  rem /= SALT_STATE_TOTAL_BIG;

  const ikmOffset = Number(rem % IKM_SPAN_BIG);
  rem /= IKM_SPAN_BIG;

  const keyByteOffset = Number(rem % KEY_BYTE_SPAN_BIG);
  rem /= KEY_BYTE_SPAN_BIG;

  const iterMinus1 = Number(rem % ITER_SPAN_BIG);
  rem /= ITER_SPAN_BIG;

  const pMinus1 = Number(rem % P_SPAN_BIG);
  rem /= P_SPAN_BIG;

  const memOffset = Number(rem);
  if (memOffset < 0 || memOffset > MEM_OFFSET_MAX) {
    return { ok: false, clamped: false };
  }

  if (autoSalt && saltState >= SALT_CSPRNG_STATES) {
    return { ok: false, clamped: false };
  }

  let saltMode: SaltMode;
  let csprngSaltBytes = target.csprngSaltBytes;
  let rotateSaltOnGenerate: boolean;
  let customSaltFormat: CustomSaltFormat = 'utf8';
  let customSaltInput = '';

  if (saltState < SALT_CSPRNG_STATES) {
    if (bytes.length !== BINARY_V3_HEADER_BYTES) {
      return { ok: false, clamped: false };
    }
    saltMode = 'csprng';
    rotateSaltOnGenerate = saltState % 2 === 1;
    csprngSaltBytes = SALT_MIN_BYTES + Math.floor(saltState / 2);
  } else {
    const customFlags = saltState - SALT_CUSTOM_BASE;
    saltMode = 'custom';
    rotateSaltOnGenerate = customFlags % 2 === 1;
    customSaltFormat = Math.floor(customFlags / 2) === 1 ? 'hex' : 'utf8';
    const decodedSalt = decodeCustomSaltUtf8(bytes.subarray(BINARY_V3_HEADER_BYTES));
    if (decodedSalt === null) {
      return { ok: false, clamped: false };
    }
    customSaltInput = decodedSalt;
  }

  const safeMem = MEM_MIN_KIB + memOffset;
  const rawIter = iterMinus1 + 1;
  const minIter = getRequiredMinIterations(safeMem);
  const safeIter = Math.max(minIter, Math.min(ARGON2_LIMITS.MAX_ITERATIONS, rawIter));
  const clamped = safeIter !== rawIter;

  target.autoSalt = autoSalt;
  target.autoPepper = autoPepper;
  target.usePepper = usePepper;
  target.pepperFormat = pepperFormat;
  target.outputEncoding = CODE_TO_ENCODING[encodingCode];
  target.csprngInputBytes = IKM_MIN_BYTES + ikmOffset;
  target.keyBits = (KEY_MIN_BYTES + keyByteOffset) * 8;
  target.saltMode = saltMode;
  target.csprngSaltBytes = csprngSaltBytes;
  target.rotateSaltOnGenerate = rotateSaltOnGenerate;
  target.customSaltFormat = customSaltFormat;
  target.customSaltInput = customSaltInput;
  target.memoryKiB = safeMem;
  target.iterations = safeIter;
  target.parallelism = pMinus1 + 1;

  return { ok: true, clamped };
}

function applyDecodedV2BytesToSettings(
  bytes: Uint8Array,
  target: Argon2Settings
): { ok: boolean; clamped: boolean } {
  if (bytes.length < BINARY_V2_HEADER_BYTES) {
    return { ok: false, clamped: false };
  }

  const hi28 =
    ((bytes[0] << 20) | (bytes[1] << 12) | (bytes[2] << 4) | (bytes[3] >>> 4)) >>> 0;
  const lo28 =
    (((bytes[3] & 0x0f) << 24) | (bytes[4] << 16) | (bytes[5] << 8) | bytes[6]) >>> 0;

  if (((hi28 >>> 24) & 0x0f) !== BINARY_CODEC_V2) {
    return { ok: false, clamped: false };
  }

  if (lo28 >= LO28_CARDINALITY) {
    return { ok: false, clamped: false };
  }

  let rem = lo28;
  const usePepper = rem % 2 === 1;
  rem = Math.floor(rem / 2);

  const pepperFormat: PepperFormat = rem % 2 === 1 ? 'hex' : 'utf8';
  rem = Math.floor(rem / 2);

  const encodingCode = rem % ENC_SPAN;
  rem = Math.floor(rem / ENC_SPAN);
  if (encodingCode < 0 || encodingCode >= CODE_TO_ENCODING.length) {
    return { ok: false, clamped: false };
  }

  const ikmOffset = rem % IKM_SPAN;
  rem = Math.floor(rem / IKM_SPAN);

  const keyByteOffset = rem % KEY_BYTE_SPAN;
  rem = Math.floor(rem / KEY_BYTE_SPAN);

  const saltState = rem;
  if (saltState < 0 || saltState >= SALT_STATE_TOTAL) {
    return { ok: false, clamped: false };
  }

  let saltMode: SaltMode;
  let csprngSaltBytes = target.csprngSaltBytes;
  let rotateSaltOnGenerate: boolean;
  let customSaltFormat: CustomSaltFormat = 'utf8';
  let customSaltInput = '';

  if (saltState < SALT_CSPRNG_STATES) {
    // csprng mode must never carry trailing custom salt bytes
    if (bytes.length !== BINARY_V2_HEADER_BYTES) {
      return { ok: false, clamped: false };
    }
    saltMode = 'csprng';
    rotateSaltOnGenerate = saltState % 2 === 1;
    csprngSaltBytes = SALT_MIN_BYTES + Math.floor(saltState / 2);
  } else {
    const customFlags = saltState - SALT_CUSTOM_BASE;
    saltMode = 'custom';
    rotateSaltOnGenerate = customFlags % 2 === 1;
    customSaltFormat = Math.floor(customFlags / 2) === 1 ? 'hex' : 'utf8';
    const decodedSalt = decodeCustomSaltUtf8(bytes.subarray(BINARY_V2_HEADER_BYTES));
    if (decodedSalt === null) {
      return { ok: false, clamped: false };
    }
    customSaltInput = decodedSalt;
  }

  let clamped = false;
  const memOffset = (hi28 >>> 6) & 0x3ffff;
  const safeMem = memOffset > MEM_OFFSET_MAX ? MEM_MAX_KIB : MEM_MIN_KIB + memOffset;
  if (memOffset > MEM_OFFSET_MAX) {
    clamped = true;
  }

  const rawIter = ((hi28 >>> 2) & 0x0f) + 1;
  const minIter = getRequiredMinIterations(safeMem);
  const safeIter = Math.max(minIter, Math.min(ARGON2_LIMITS.MAX_ITERATIONS, rawIter));
  if (safeIter !== rawIter) {
    clamped = true;
  }

  const safeParallelism = (hi28 & 0x03) + 1;

  target.autoSalt = false;
  target.autoPepper = false;
  target.usePepper = usePepper;
  target.pepperFormat = pepperFormat;
  target.outputEncoding = CODE_TO_ENCODING[encodingCode];
  target.csprngInputBytes = IKM_MIN_BYTES + ikmOffset;
  target.keyBits = (KEY_MIN_BYTES + keyByteOffset) * 8;
  target.saltMode = saltMode;
  target.csprngSaltBytes = csprngSaltBytes;
  target.rotateSaltOnGenerate = rotateSaltOnGenerate;
  target.customSaltFormat = customSaltFormat;
  target.customSaltInput = customSaltInput;
  target.memoryKiB = safeMem;
  target.iterations = safeIter;
  target.parallelism = safeParallelism;

  return { ok: true, clamped };
}

function applyDecodedV1BytesToSettings(
  bytes: Uint8Array,
  target: Argon2Settings
): { ok: boolean; clamped: boolean } {
  if (bytes.length < BINARY_V1_HEADER_BYTES || bytes[0] !== BINARY_CODEC_V1) {
    return { ok: false, clamped: false };
  }

  const customSaltLen = bytes[12];
  if (bytes.length !== BINARY_V1_HEADER_BYTES + customSaltLen) {
    return { ok: false, clamped: false };
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const flags = bytes[1];
  const encodingCode = (flags >> 5) & 0x07;
  if (encodingCode >= CODE_TO_ENCODING.length) {
    return { ok: false, clamped: false };
  }

  const saltMode: SaltMode = flags & 0x04 ? 'custom' : 'csprng';
  if (saltMode === 'csprng' && customSaltLen > 0) {
    return { ok: false, clamped: false };
  }

  let customSaltInput = '';
  if (saltMode === 'custom' && customSaltLen > 0) {
    const decodedSalt = decodeCustomSaltUtf8(
      bytes.subarray(BINARY_V1_HEADER_BYTES, BINARY_V1_HEADER_BYTES + customSaltLen)
    );
    if (decodedSalt === null) {
      return { ok: false, clamped: false };
    }
    customSaltInput = decodedSalt;
  }

  let clamped = false;

  target.autoSalt = false;
  target.autoPepper = false;
  target.usePepper = Boolean(flags & 0x01);
  target.pepperFormat = flags & 0x02 ? 'hex' : 'utf8';
  target.saltMode = saltMode;
  target.customSaltFormat = flags & 0x08 ? 'hex' : 'utf8';
  target.rotateSaltOnGenerate = Boolean(flags & 0x10);
  target.outputEncoding = CODE_TO_ENCODING[encodingCode];

  const rawMem = view.getUint32(2, false);
  const safeMem = Math.max(MEM_MIN_KIB, Math.min(MEM_MAX_KIB, rawMem));
  if (safeMem !== rawMem) clamped = true;
  target.memoryKiB = safeMem;

  const rawParallelism = bytes[7];
  const safeParallelism = Math.max(
    ARGON2_LIMITS.MIN_PARALLELISM,
    Math.min(ARGON2_LIMITS.MAX_PARALLELISM, rawParallelism)
  );
  if (safeParallelism !== rawParallelism) clamped = true;
  target.parallelism = safeParallelism;

  const minIter = getRequiredMinIterations(safeMem);
  const rawIter = bytes[6];
  const safeIter = Math.max(minIter, Math.min(ARGON2_LIMITS.MAX_ITERATIONS, rawIter));
  if (safeIter !== rawIter) clamped = true;
  target.iterations = safeIter;

  const rawIkm = bytes[8];
  const safeIkm = Math.max(IKM_MIN_BYTES, Math.min(ARGON2_LIMITS.MAX_IKM_BYTES, rawIkm));
  if (safeIkm !== rawIkm) clamped = true;
  target.csprngInputBytes = safeIkm;

  const rawSaltBytes = bytes[9];
  const safeSaltBytes = Math.max(
    SALT_MIN_BYTES,
    Math.min(ARGON2_LIMITS.MAX_SALT_BYTES, rawSaltBytes)
  );
  if (safeSaltBytes !== rawSaltBytes) clamped = true;
  target.csprngSaltBytes = safeSaltBytes;

  const rawBits = view.getUint16(10, false);
  const snappedBits = Math.round(rawBits / 8) * 8;
  const safeBits = Math.max(
    ARGON2_LIMITS.MIN_KEY_BITS,
    Math.min(ARGON2_LIMITS.MAX_KEY_BITS, snappedBits)
  );
  if (safeBits !== rawBits) clamped = true;
  target.keyBits = safeBits;
  target.customSaltInput = customSaltInput;

  return { ok: true, clamped };
}

function applyDecodedBytesToSettings(
  bytes: Uint8Array,
  target: Argon2Settings
): { ok: boolean; clamped: boolean } {
  if (bytes.length === 0) {
    return { ok: false, clamped: false };
  }

  if ((bytes[0] >>> 6) === BINARY_CODEC_V3_TOP2) {
    return applyDecodedV3BytesToSettings(bytes, target);
  }

  if ((bytes[0] >>> 4) === BINARY_CODEC_V2) {
    return applyDecodedV2BytesToSettings(bytes, target);
  }

  if (bytes[0] === BINARY_CODEC_V1) {
    return applyDecodedV1BytesToSettings(bytes, target);
  }

  return { ok: false, clamped: false };
}

function isKeyValueFragment(rawHash: string): boolean {
  if (!rawHash) return false;
  if (rawHash.includes('&')) return true;
  if (/=[^=]/.test(rawHash)) return true;
  return /^(seed|seedstring|cfg|params|b64|m|memory|memorykib|t|iterations|p|parallelism|ikmbytes|csprnginputbytes|pepper|usepepper|autopepper|autogeneratepepper|pepperformat|saltmode|autosalt|autogeneratesalt|saltbytes|csprngsaltbytes|rotatesalt|rotatesaltongenerate|saltformat|customsaltformat|salt|customsaltinput|bits|keybits|encoding|outputencoding)=$/i.test(
    rawHash
  );
}

export function parseSettingsFromUrl(
  search: string,
  hash = ''
): {
  settings: Argon2Settings;
  notice: string | null;
  hadSecretParams: boolean;
  hasExplicitSeed: boolean;
} {
  if (!search && !hash) {
    return {
      settings: createSeededSettings(),
      notice: null,
      hadSecretParams: false,
      hasExplicitSeed: false,
    };
  }

  if (search.length > 2048 || hash.length > 2048) {
    return {
      settings: createSeededSettings(),
      notice: 'URI parameters exceeded safe maximum length and were ignored.',
      hadSecretParams: false,
      hasExplicitSeed: false,
    };
  }

  const rawHash = (hash.startsWith('#') ? hash.slice(1) : hash).trim();
  const hashIsKeyValue = isKeyValueFragment(rawHash);
  const hasRawFragmentPayload = rawHash.length > 0 && !hashIsKeyValue;

  const searchParams = new URLSearchParams(search);
  const hashParams = hashIsKeyValue ? new URLSearchParams(rawHash) : new URLSearchParams();

  let hadSecretParams = false;
  let hadSecurityClamp = false;
  let hadInvalidPayload = false;

  for (const key of [...searchParams.keys(), ...hashParams.keys()]) {
    const lower = key.trim().toLowerCase();
    if (FORBIDDEN_URL_KEYS.has(lower)) continue;
    if (SECRET_PARAM_KEYS.has(lower)) {
      hadSecretParams = true;
    }
  }

  const getParam = (...names: string[]): string | null => {
    for (const name of names) {
      if (FORBIDDEN_URL_KEYS.has(name)) continue;
      const hashVal = hashParams.get(name);
      if (hashVal !== null) return hashVal;
      const searchVal = searchParams.get(name);
      if (searchVal !== null) return searchVal;
    }
    return null;
  };

  // Optional URI seed string pseudorandomly populates work parameters first;
  // binary Base64url payload (#<base64url> or ?cfg=...) or explicit URI parameters can override.
  const rawSeed = getParam('seed', 'seedString');
  let validSeed: string | null = null;
  if (rawSeed !== null) {
    if (rawSeed.length > 0 && rawSeed.length <= 512 && !CONTROL_CHAR_REGEX.test(rawSeed)) {
      validSeed = rawSeed;
    } else {
      hadInvalidPayload = true;
    }
  }
  const settings: Argon2Settings = createSeededSettings(validSeed ?? undefined);

  // Packed binary Base64 / Base64url parameter payload (raw #<base64url> preferred, ?cfg= fallback)
  const rawBinaryParam = hasRawFragmentPayload
    ? rawHash
    : getParam('cfg', 'params', 'b64');
  if (rawBinaryParam !== null) {
    const trimmedPayload = rawBinaryParam.trim();
    if (trimmedPayload.length === 0) {
      hadInvalidPayload = true;
    } else {
      const decodedBytes = base64ToBytes(trimmedPayload);
      if (!decodedBytes) {
        hadInvalidPayload = true;
      } else {
        const applied = applyDecodedBytesToSettings(decodedBytes, settings);
        if (!applied.ok) {
          hadInvalidPayload = true;
        } else if (applied.clamped) {
          hadSecurityClamp = true;
        }
      }
    }
  }

  // CSPRNG entropy floor bytes
  const rawIkmParam = getParam('ikmBytes', 'csprngInputBytes');
  if (rawIkmParam !== null) {
    const ikmBytes = clampIntParam(
      rawIkmParam,
      IKM_MIN_BYTES,
      ARGON2_LIMITS.MAX_IKM_BYTES
    );
    if (ikmBytes) {
      settings.csprngInputBytes = ikmBytes.value;
      if (ikmBytes.clamped) hadSecurityClamp = true;
    } else {
      hadInvalidPayload = true;
    }
  }

  // Keyed pepper flag, auto-pepper flag & format (secret value itself is never accepted from URI)
  const rawPepperParam = getParam('pepper', 'usePepper');
  if (rawPepperParam !== null) {
    const usePepper = parseBoolParam(rawPepperParam);
    if (usePepper !== null) {
      settings.usePepper = usePepper;
    } else {
      hadInvalidPayload = true;
    }
  }

  const rawAutoPepperParam = getParam('autoPepper', 'autoGeneratePepper');
  if (rawAutoPepperParam !== null) {
    const autoPepper = parseBoolParam(rawAutoPepperParam);
    if (autoPepper !== null) {
      settings.autoPepper = autoPepper;
      if (autoPepper && rawPepperParam === null) {
        settings.usePepper = true;
      }
    } else {
      hadInvalidPayload = true;
    }
  }

  const rawPepperFmt = getParam('pepperFormat');
  if (rawPepperFmt !== null) {
    const fmt = rawPepperFmt.trim().toLowerCase();
    if (fmt === 'utf8' || fmt === 'hex') {
      settings.pepperFormat = fmt as PepperFormat;
    } else {
      hadInvalidPayload = true;
    }
  }

  // Salt mode, auto-salt flag & config
  const rawSaltMode = getParam('saltMode');
  if (rawSaltMode !== null) {
    const mode = rawSaltMode.trim().toLowerCase();
    if (mode === 'csprng' || mode === 'custom') {
      settings.saltMode = mode as SaltMode;
      settings.autoSalt = false;
    } else if (mode === 'seeded' || mode === 'auto') {
      settings.saltMode = 'csprng';
      settings.autoSalt = true;
    } else {
      hadInvalidPayload = true;
    }
  }

  const rawAutoSaltParam = getParam('autoSalt', 'autoGenerateSalt');
  if (rawAutoSaltParam !== null) {
    const autoSalt = parseBoolParam(rawAutoSaltParam);
    if (autoSalt !== null) {
      settings.autoSalt = autoSalt;
      if (autoSalt) {
        settings.saltMode = 'csprng';
      }
    } else {
      hadInvalidPayload = true;
    }
  }

  const rawSaltBytesParam = getParam('saltBytes', 'csprngSaltBytes');
  if (rawSaltBytesParam !== null) {
    const saltBytes = clampIntParam(
      rawSaltBytesParam,
      SALT_MIN_BYTES,
      ARGON2_LIMITS.MAX_SALT_BYTES
    );
    if (saltBytes) {
      settings.csprngSaltBytes = saltBytes.value;
      if (saltBytes.clamped) hadSecurityClamp = true;
    } else {
      hadInvalidPayload = true;
    }
  }

  const rawRotateSalt = getParam('rotateSalt', 'rotateSaltOnGenerate');
  if (rawRotateSalt !== null) {
    const rotateSalt = parseBoolParam(rawRotateSalt);
    if (rotateSalt !== null) {
      settings.rotateSaltOnGenerate = rotateSalt;
    } else {
      hadInvalidPayload = true;
    }
  }

  const rawSaltFmt = getParam('saltFormat', 'customSaltFormat');
  if (rawSaltFmt !== null) {
    const fmt = rawSaltFmt.trim().toLowerCase();
    if (fmt === 'utf8' || fmt === 'hex') {
      settings.customSaltFormat = fmt as CustomSaltFormat;
    } else {
      hadInvalidPayload = true;
    }
  }

  const rawCustomSalt = getParam('salt', 'customSaltInput');
  if (rawCustomSalt !== null) {
    if (rawCustomSalt.length <= 256 && !CONTROL_CHAR_REGEX.test(rawCustomSalt)) {
      settings.customSaltInput = rawCustomSalt;
    } else {
      hadInvalidPayload = true;
    }
  }

  // Memory KiB (m)
  const rawMemParam = getParam('m', 'memory', 'memoryKiB');
  if (rawMemParam !== null) {
    const mem = parseMemoryKiBParam(rawMemParam);
    if (mem) {
      settings.memoryKiB = mem.value;
      if (mem.clamped) hadSecurityClamp = true;
    } else {
      hadInvalidPayload = true;
    }
  }

  // Parallelism (p)
  const rawParallelismParam = getParam('p', 'parallelism');
  if (rawParallelismParam !== null) {
    const parallelism = clampIntParam(
      rawParallelismParam,
      ARGON2_LIMITS.MIN_PARALLELISM,
      ARGON2_LIMITS.MAX_PARALLELISM
    );
    if (parallelism) {
      settings.parallelism = parallelism.value;
      if (parallelism.clamped) hadSecurityClamp = true;
    } else {
      hadInvalidPayload = true;
    }
  }

  // Iterations (t) - strictly coupled to OWASP memory floor
  const minIter = getRequiredMinIterations(settings.memoryKiB);
  const rawIterParam = getParam('t', 'iterations');
  if (rawIterParam !== null) {
    const iter = clampIntParam(
      rawIterParam,
      minIter,
      ARGON2_LIMITS.MAX_ITERATIONS
    );
    if (iter) {
      settings.iterations = iter.value;
      if (iter.clamped) hadSecurityClamp = true;
    } else {
      hadInvalidPayload = true;
      if (settings.iterations < minIter) {
        settings.iterations = minIter;
        hadSecurityClamp = true;
      }
    }
  } else if (settings.iterations < minIter) {
    settings.iterations = minIter;
    hadSecurityClamp = true;
  }

  // Output key bits
  const rawBitsParam = getParam('bits', 'keyBits');
  if (rawBitsParam !== null) {
    const bits = clampIntParam(
      rawBitsParam,
      ARGON2_LIMITS.MIN_KEY_BITS,
      ARGON2_LIMITS.MAX_KEY_BITS,
      8
    );
    if (bits) {
      settings.keyBits = bits.value;
      if (bits.clamped) hadSecurityClamp = true;
    } else {
      hadInvalidPayload = true;
    }
  }

  // Output encoding (deterministic, never altered by seed randomness)
  const rawEncoding = getParam('encoding', 'outputEncoding');
  if (rawEncoding !== null) {
    const normalizedEncoding = rawEncoding.trim().toLowerCase();
    if (
      normalizedEncoding === 'hex-lower' ||
      normalizedEncoding === 'hex-upper' ||
      normalizedEncoding === 'base64' ||
      normalizedEncoding === 'base64url' ||
      normalizedEncoding === 'byte-array'
    ) {
      settings.outputEncoding = normalizedEncoding as KeyOutputEncoding;
    } else {
      hadInvalidPayload = true;
    }
  }

  const notices: string[] = [];
  if (hadSecretParams) {
    notices.push(
      'Secret passphrases/peppers are disallowed in URI parameters and were stripped for security.'
    );
  }
  if (hadInvalidPayload) {
    notices.push(
      'Encoded or named URI parameter values were invalid or unsupported and were ignored.'
    );
  }
  if (hadSecurityClamp) {
    notices.push(
      'One or more URI parameters fell outside security bounds and were clamped to minimum safe floors.'
    );
  }

  return {
    settings,
    notice: notices.length > 0 ? notices.join(' ') : null,
    hadSecretParams,
    hasExplicitSeed: Boolean(validSeed),
  };
}

/**
 * Serializes non-secret parameters into compact binary bytes and Base64url-encodes them
 * directly into the URI fragment (#<base64url>), keeping parameters out of HTTP requests.
 * Never writes the user-typed seed string or pepper value to browser URL history.
 */
export function serializeSettingsToUrlHash(settings: Argon2Settings): string {
  const packed = encodeSettingsToBytes(settings);
  const encoded = bytesToBase64Url(packed);
  return `#${encoded}`;
}
