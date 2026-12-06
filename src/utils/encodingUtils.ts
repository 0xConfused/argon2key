// SPDX-License-Identifier: AGPL-3.0-or-later

import type { KeyOutputEncoding } from '../types';

const textEncoder = new TextEncoder();

export function utf8ToBytes(value: string): Uint8Array {
  return textEncoder.encode(value);
}

export function bytesToHex(bytes: Uint8Array, uppercase = false): string {
  const hexChars = new Array<string>(bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    const h = bytes[i].toString(16).padStart(2, '0');
    hexChars[i] = uppercase ? h.toUpperCase() : h;
  }
  return hexChars.join('');
}

export function hexToBytes(rawHex: string): Uint8Array | null {
  const cleaned = rawHex.replace(/[\s:_-]/g, '').replace(/^0x/i, '');
  if (!cleaned || cleaned.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(cleaned)) {
    return null;
  }
  const out = new Uint8Array(cleaned.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(cleaned.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes)
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}

const BASE64_STD_ALPHABET =
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

export function base64ToBytes(rawBase64: string): Uint8Array | null {
  const cleaned = rawBase64.trim();
  if (!cleaned) return null;

  const isStandard = /^[A-Za-z0-9+/]+={0,2}$/.test(cleaned);
  const isUrlSafe = /^[A-Za-z0-9_-]+={0,2}$/.test(cleaned);
  if (!isStandard && !isUrlSafe) {
    return null;
  }

  // RFC 4648 §4: when padding characters are present, encoded length must be a multiple of 4
  if (cleaned.includes('=') && cleaned.length % 4 !== 0) {
    return null;
  }

  const unpadded = cleaned.replace(/=+$/, '');
  const mod = unpadded.length % 4;
  if (mod === 1) {
    return null;
  }

  const normalized = unpadded.replace(/-/g, '+').replace(/_/g, '/');

  // RFC 4648 §3.5: non-zero unused padding bits in the final Base64 quantum are invalid
  if (mod === 2) {
    const lastIdx = BASE64_STD_ALPHABET.indexOf(normalized[normalized.length - 1]);
    if (lastIdx === -1 || (lastIdx & 0x0f) !== 0) {
      return null;
    }
  } else if (mod === 3) {
    const lastIdx = BASE64_STD_ALPHABET.indexOf(normalized[normalized.length - 1]);
    if (lastIdx === -1 || (lastIdx & 0x03) !== 0) {
      return null;
    }
  }

  try {
    const padded =
      mod === 2 ? `${normalized}==` : mod === 3 ? `${normalized}=` : normalized;
    const binary = atob(padded);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      out[i] = binary.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

export function bytesToCArray(bytes: Uint8Array): string {
  const items = Array.from(bytes, (b) => `0x${b.toString(16).padStart(2, '0')}`);
  return `[${items.join(', ')}]`;
}

export function formatBytesWithEncoding(
  bytes: Uint8Array,
  encoding: KeyOutputEncoding
): string {
  switch (encoding) {
    case 'hex-lower':
      return bytesToHex(bytes, false);
    case 'hex-upper':
      return bytesToHex(bytes, true);
    case 'base64':
      return bytesToBase64(bytes);
    case 'base64url':
      return bytesToBase64Url(bytes);
    case 'byte-array':
      return bytesToCArray(bytes);
  }
}

export function zeroizeBuffer(buf?: Uint8Array | null): void {
  if (!buf) return;
  buf.fill(0);
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export function computeShannonEntropyPerByte(bytes: Uint8Array): number {
  if (bytes.length === 0) return 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < bytes.length; i++) {
    counts[bytes[i]]++;
  }
  let entropy = 0;
  const len = bytes.length;
  for (let i = 0; i < 256; i++) {
    if (counts[i] === 0) continue;
    const p = counts[i] / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

export function isDegenerateBytePattern(bytes: Uint8Array): boolean {
  if (bytes.length === 0) return true;
  // Reject all-identical bytes (including all-zeros)
  const first = bytes[0];
  let allSame = true;
  for (let i = 1; i < bytes.length; i++) {
    if (bytes[i] !== first) {
      allSame = false;
      break;
    }
  }
  if (allSame) return true;

  // Reject tiny repeating cycles (period 1..4 across >= 16 bytes)
  if (bytes.length >= 16) {
    for (let period = 2; period <= 4; period++) {
      let matchesPeriod = true;
      for (let i = period; i < bytes.length; i++) {
        if (bytes[i] !== bytes[i % period]) {
          matchesPeriod = false;
          break;
        }
      }
      if (matchesPeriod) return true;
    }
  }

  return false;
}
