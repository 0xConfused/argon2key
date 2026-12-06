// SPDX-License-Identifier: AGPL-3.0-or-later

import React from 'react';
import { Check, Copy, Eye, EyeOff } from 'lucide-react';
import type { KeyGenerationResult, KeyOutputEncoding } from '../types';
import { formatBytesWithEncoding } from '../utils/encodingUtils';

interface DerivedKeysViewProps {
  result: KeyGenerationResult | null;
  encoding: KeyOutputEncoding;
  isRevealed: boolean;
  isCopied: boolean;
  onToggleReveal: () => void;
  onCopyKey: (formatted: string) => void;
}

export const DerivedKeysView: React.FC<DerivedKeysViewProps> = ({
  result,
  encoding,
  isRevealed,
  isCopied,
  onToggleReveal,
  onCopyKey,
}) => {
  if (!result) {
    return (
      <div className="px-5 py-5 sm:px-6 bg-[#141414] space-y-3 text-xs text-[#8c8c8c] leading-relaxed">
        <h3 className="text-[10px] font-mono font-bold uppercase tracking-widest text-[#f0f0f0]">
          How The Key Is Derived
        </h3>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          <div className="space-y-1">
            <div className="text-[10px] font-mono font-bold uppercase tracking-wider text-[#c30800]">
              01. HKDF Seed Expansion
            </div>
            <p>
              Your seed is expanded locally using RFC 5869 HKDF-SHA256 across domain-separated tags to set Argon2id work factors and, when Auto-seed is enabled, derive deterministic salt and pepper bytes.
            </p>
          </div>

          <div className="space-y-1">
            <div className="text-[10px] font-mono font-bold uppercase tracking-wider text-[#c30800]">
              02. Deterministic IKM Padding (P)
            </div>
            <p>
              HKDF-SHA256 deterministically derives 32 to 128 padding bytes from your seed and joins them with a{' '}
              <span className="font-mono text-[#f0f0f0]">0x00</span> separator before the UTF-8 seed so inputs stay uniform and reproducible.
            </p>
          </div>

          <div className="space-y-1">
            <div className="text-[10px] font-mono font-bold uppercase tracking-wider text-[#c30800]">
              03. Salt (S) &amp; Pepper (K)
            </div>
            <p>
              Argon2id binds a deterministic salt (seeded HKDF or custom &ge;16 B stored in the{' '}
              <span className="font-mono text-[#f0f0f0]">#</span> config) and an optional keyed pepper (K, &ge;16 B) so two users with the same seed and config always get identical inputs.
            </p>
          </div>

          <div className="space-y-1">
            <div className="text-[10px] font-mono font-bold uppercase tracking-wider text-[#c30800]">
              04. Isolated WASM &amp; Zeroization
            </div>
            <p>
              An isolated Web Worker runs RFC 9106 Argon2id WebAssembly over memory (<span className="font-mono text-[#f0f0f0]">m</span>), passes (<span className="font-mono text-[#f0f0f0]">t</span>), and lanes (<span className="font-mono text-[#f0f0f0]">p</span>) with zero added randomness, then zeroes intermediate buffers in RAM.
            </p>
          </div>
        </div>
      </div>
    );
  }

  const formatted = formatBytesWithEncoding(result.keyBytes, encoding);
  const maskedText = '•'.repeat(Math.min(64, Math.max(24, formatted.length)));

  return (
    <div className="p-5 sm:p-6">
      <div className="flex items-stretch bg-[#0d0d0d] border border-[#383838]">
        <div className="flex-1 min-w-0 p-3.5 sm:p-4 font-mono text-xs sm:text-sm break-all select-all leading-relaxed text-[#f0f0f0] flex items-center">
          {isRevealed ? (
            formatted
          ) : (
            <span className="text-[#737373] select-none tracking-wider">
              {maskedText}
            </span>
          )}
        </div>

        <div className="flex items-stretch border-l border-[#383838] shrink-0">
          <button
            type="button"
            onClick={onToggleReveal}
            title={isRevealed ? 'Mask symmetric key' : 'Reveal symmetric key'}
            aria-label={isRevealed ? 'Mask symmetric key' : 'Reveal symmetric key'}
            className="w-11 flex items-center justify-center border-r border-[#383838] hover:bg-[#1a1a1a] transition-colors cursor-pointer"
          >
            {isRevealed ? (
              <EyeOff className="w-4 h-4 text-[#8c8c8c]" />
            ) : (
              <Eye className="w-4 h-4 text-[#c30800]" />
            )}
          </button>

          <button
            type="button"
            onClick={() => onCopyKey(formatted)}
            title={isCopied ? 'Copied to clipboard' : 'Copy symmetric key'}
            aria-label={isCopied ? 'Copied to clipboard' : 'Copy symmetric key'}
            className="w-11 flex items-center justify-center hover:bg-[#1a1a1a] transition-colors cursor-pointer"
          >
            {isCopied ? (
              <Check className="w-4 h-4 text-[#bbc300]" />
            ) : (
              <Copy className="w-4 h-4 text-[#c30800]" />
            )}
          </button>
        </div>
      </div>
    </div>
  );
};
