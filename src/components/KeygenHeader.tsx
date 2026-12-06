// SPDX-License-Identifier: AGPL-3.0-or-later

import React, { useState, useEffect, useRef } from 'react';
import { RotateCcw } from 'lucide-react';
import { SkullLogo } from './SkullLogo';

interface KeygenHeaderProps {
  isGenerating: boolean;
  onReset: () => void;
}

const BRAND_NAME = '0xCONFUSED';
const SCRAMBLE_CHARS = '!@#$%^&*<>[]_01';

export const KeygenHeader: React.FC<KeygenHeaderProps> = ({
  isGenerating,
  onReset,
}) => {
  const [scrambleText, setScrambleText] = useState<string>(BRAND_NAME);
  const lastHoverScrambleRef = useRef<number>(0);
  const scrambleIntervalRef = useRef<ReturnType<typeof setInterval> | null>(null);

  const runScramble = () => {
    if (scrambleIntervalRef.current) {
      clearInterval(scrambleIntervalRef.current);
    }
    let iteration = 0;
    scrambleIntervalRef.current = setInterval(() => {
      setScrambleText(
        BRAND_NAME.split('')
          .map((_char, index) => {
            if (index < iteration) {
              return BRAND_NAME[index];
            }
            return SCRAMBLE_CHARS[Math.floor(Math.random() * SCRAMBLE_CHARS.length)];
          })
          .join('')
      );
      if (iteration >= BRAND_NAME.length) {
        if (scrambleIntervalRef.current) {
          clearInterval(scrambleIntervalRef.current);
          scrambleIntervalRef.current = null;
        }
        setScrambleText(BRAND_NAME);
      }
      iteration += 1 / 3;
    }, 30);
  };

  const handleMouseEnter = () => {
    const now = Date.now();
    if (now - lastHoverScrambleRef.current < 2000) return;
    lastHoverScrambleRef.current = now;
    runScramble();
  };

  useEffect(() => {
    runScramble();
    return () => {
      if (scrambleIntervalRef.current) {
        clearInterval(scrambleIntervalRef.current);
      }
    };
  }, []);

  return (
    <header id="crawler-header" className="topbar">
      <div className="topbar-inner">
        <div className="brand">
          <div
            className="brand-logo-slot cursor-pointer"
            onMouseEnter={handleMouseEnter}
          >
            <a
              href="https://www.0xconfused.com/"
              target="_blank"
              rel="noopener noreferrer"
              className="brand-logo-link block w-full h-full"
              aria-label="0xCONFUSED Website"
            >
              <div className="brand-logo-inner" aria-hidden="true">
                <SkullLogo
                  size={64}
                  alt="0xCONFUSED ./argon2key Logo"
                  className="w-16 h-16 object-contain opacity-100"
                />
              </div>
            </a>
          </div>

          <div className="brand-text-wrap">
            <div className="brand-title-row">
              <h1
                className="brand-glitch-text font-glitch"
                id="brandGlitchText"
                data-text="0xCONFUSED"
                onMouseEnter={handleMouseEnter}
              >
                <a
                  href="https://www.0xconfused.com/"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="no-underline text-inherit inline-block"
                  aria-label="0xCONFUSED Website"
                >
                  <span className="brand-title">{scrambleText}</span>
                </a>
              </h1>
              <span className="brand-mod font-mono">./argon2key</span>
            </div>
            <p className="brand-tagline">
              Browser-Local Argon2id Symmetric Key Derivation Engine
            </p>
          </div>
        </div>

        <div className="topbar-actions">
          <button
            id="reset-app-btn"
            type="button"
            onClick={onReset}
            disabled={isGenerating}
            title="Zeroize Key and Reset Parameters"
            aria-label="Zeroize Key and Reset Parameters"
            className="btn btn-secondary flex items-center gap-1.5 px-3 py-1.5 text-xs font-mono font-bold transition-all uppercase tracking-wider text-[#8c8c8c] hover:text-[#f0f0f0] hover:border-[#c30800] cursor-pointer whitespace-nowrap shrink-0 disabled:opacity-40 disabled:cursor-not-allowed"
          >
            <RotateCcw className="w-3.5 h-3.5 text-[#c30800]" />
            <span>Reset</span>
          </button>
        </div>
      </div>
    </header>
  );
};
