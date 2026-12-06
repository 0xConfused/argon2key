// SPDX-License-Identifier: AGPL-3.0-or-later

import React, { useState, useEffect, useCallback, useRef } from 'react';
import { KeyRound } from 'lucide-react';
import {
  type Argon2Settings,
  type KeyGenerationResult,
} from './types';
import {
  deriveArgon2SymmetricKey,
  validateSettingsAndInputs,
  zeroizeGenerationResult,
} from './services/argon2Service';
import {
  createSeededSettings,
  parseSettingsFromUrl,
  serializeSettingsToUrlHash,
} from './utils/urlParams';
import { KeygenHeader } from './components/KeygenHeader';
import { KeygenFooter } from './components/KeygenFooter';
import { KeygenSettingsPanel } from './components/KeygenSettingsPanel';
import { DerivedKeysView } from './components/DerivedKeysView';
import { ClipboardHistoryModal } from './components/ClipboardHistoryModal';
import { CustomSpinner } from './components/CustomSpinner';

export default function App() {
  const initialUrlParsedRef = useRef<ReturnType<typeof parseSettingsFromUrl> | null>(null);
  if (initialUrlParsedRef.current === null) {
    initialUrlParsedRef.current = parseSettingsFromUrl(
      typeof window !== 'undefined' ? window.location.search : '',
      typeof window !== 'undefined' ? window.location.hash : ''
    );
  }

  const [settings, setSettings] = useState<Argon2Settings>(
    initialUrlParsedRef.current.settings
  );
  const [result, setResult] = useState<KeyGenerationResult | null>(null);
  const [isGenerating, setIsGenerating] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [uriNotice, setUriNotice] = useState<string | null>(initialUrlParsedRef.current.notice);
  const [isRevealed, setIsRevealed] = useState<boolean>(false);
  const [isCopied, setIsCopied] = useState<boolean>(false);
  const [showClipboardModal, setShowClipboardModal] = useState<boolean>(false);
  const [resetSeq, setResetSeq] = useState<number>(0);

  const resultRef = useRef<KeyGenerationResult | null>(null);
  resultRef.current = result;

  const settingsRef = useRef<Argon2Settings>(settings);
  settingsRef.current = settings;

  const shouldSyncUrlRef = useRef<boolean>(
    initialUrlParsedRef.current.hadSecretParams
  );

  const validation = validateSettingsAndInputs(settings);

  useEffect(() => {
    return () => {
      zeroizeGenerationResult(resultRef.current);
    };
  }, []);

  // Sync non-secret parameter changes to URI fragment (#<base64url>) without leaking user-typed seeds
  useEffect(() => {
    if (typeof window === 'undefined' || !shouldSyncUrlRef.current) return;
    const nextHash = serializeSettingsToUrlHash(settings);
    if (window.location.hash !== nextHash || window.location.search) {
      window.history.replaceState(
        null,
        '',
        `${window.location.pathname}${nextHash}`
      );
    }
  }, [settings]);

  // Listen to browser navigation and manual fragment edits
  useEffect(() => {
    const onUrlChange = () => {
      const parsed = parseSettingsFromUrl(
        window.location.search,
        window.location.hash
      );
      shouldSyncUrlRef.current = parsed.hadSecretParams;
      setSettings(parsed.settings);
      setUriNotice(parsed.notice);
    };
    window.addEventListener('popstate', onUrlChange);
    window.addEventListener('hashchange', onUrlChange);
    return () => {
      window.removeEventListener('popstate', onUrlChange);
      window.removeEventListener('hashchange', onUrlChange);
    };
  }, []);

  const handleGenerate = useCallback(async (overrideSettings?: Argon2Settings) => {
    const activeSettings = overrideSettings ?? settingsRef.current;
    if (isGenerating) return;
    if (!validateSettingsAndInputs(activeSettings).valid) return;

    setIsGenerating(true);
    setError(null);

    try {
      const nextResult = await deriveArgon2SymmetricKey(activeSettings);

      zeroizeGenerationResult(resultRef.current);

      // Always mask newly generated keys by default
      setIsRevealed(false);
      setIsCopied(false);
      setResult(nextResult);
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : 'Argon2id key derivation failed.';
      setError(message);
    } finally {
      setIsGenerating(false);
    }
  }, [isGenerating]);

  const initialMountRef = useRef<boolean>(false);
  useEffect(() => {
    if (initialMountRef.current) return;
    initialMountRef.current = true;
    if (validateSettingsAndInputs(settingsRef.current).valid) {
      handleGenerate();
    }
  }, [handleGenerate]);

  const handleSettingsChange = useCallback((next: Argon2Settings) => {
    shouldSyncUrlRef.current = true;
    setSettings(next);
  }, []);

  const handleReset = useCallback(() => {
    zeroizeGenerationResult(resultRef.current);
    setResult(null);
    setIsRevealed(false);
    setIsCopied(false);
    setError(null);
    setUriNotice(null);
    shouldSyncUrlRef.current = false;
    setSettings(createSeededSettings());
    setResetSeq((n) => n + 1);
    if (typeof window !== 'undefined' && (window.location.search || window.location.hash)) {
      window.history.replaceState(
        null,
        '',
        window.location.pathname
      );
    }
  }, []);

  const handleCopyKey = async (formatted: string) => {
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        await navigator.clipboard.writeText(formatted);
      }
      setIsCopied(true);
    } catch {
      // Clipboard API may be restricted in some embedded contexts
    } finally {
      setShowClipboardModal(true);
    }
  };

  return (
    <div className="min-h-screen bg-[#0d0d0d] text-[#f0f0f0] flex flex-col font-sans relative antialiased selection:bg-[#c30800] selection:text-[#f3f3f7]">
      <div
        className="pointer-events-none fixed top-0 left-1/2 -translate-x-1/2 w-[900px] h-[350px] bg-[radial-gradient(ellipse_at_top,rgba(195,8,0,0.06),transparent_70%)] z-0"
        aria-hidden="true"
      />

      <KeygenHeader
        isGenerating={isGenerating}
        onReset={handleReset}
      />

      <main className="flex-1 max-w-7xl w-full mx-auto p-4 sm:p-6 lg:p-8 space-y-6 relative z-10">
        <KeygenSettingsPanel
          settings={settings}
          hasKey={Boolean(result)}
          isGenerating={isGenerating}
          onChange={handleSettingsChange}
          onGenerate={handleGenerate}
          resetSeq={resetSeq}
        />

        <section className="bg-[#141414] border border-[#383838] rounded-none shadow-md relative">
          <div className="h-[2px] w-full bg-gradient-to-r from-[#c30800] via-[#c300bb] to-[#bbc300]" />
          <div className="px-5 py-3.5 border-b border-[#383838] backdrop-blur-sm bg-gradient-to-r from-[#c30800]/10 via-transparent to-transparent flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2 min-w-0">
              <KeyRound className="w-3.5 h-3.5 text-[#c30800] shrink-0" />
              <h2 className="text-xs font-mono font-bold uppercase tracking-wider text-[#f0f0f0]">
                Symmetric Key
              </h2>
            </div>

            {isGenerating && (
              <div className="flex items-center gap-2 text-[11px] font-mono uppercase tracking-wider text-[#8c8c8c]">
                <CustomSpinner className="w-3.5 h-3.5 text-[#c30800] shrink-0" />
                <span>Deriving...</span>
              </div>
            )}
          </div>

          {uriNotice && (
            <div className="px-5 py-2.5 border-b border-[#c36a00] bg-[#c36a00]/10 text-xs font-mono text-[#c36a00] flex items-center justify-between gap-3">
              <span>URI POLICY: {uriNotice}</span>
              <button
                type="button"
                onClick={() => setUriNotice(null)}
                className="px-2.5 py-1 bg-[#141414] hover:bg-[#262626] border border-[#383838] text-[10px] font-mono font-bold uppercase tracking-wider text-[#f0f0f0] cursor-pointer shrink-0"
              >
                DISMISS
              </button>
            </div>
          )}

          {error && (
            <div className="px-5 py-2.5 border-b border-[#c3005a] bg-[#c3005a]/10 text-xs font-mono text-[#c3005a]">
              ERROR: {error}
            </div>
          )}

          <DerivedKeysView
            result={result}
            encoding={settings.outputEncoding}
            isRevealed={isRevealed}
            isCopied={isCopied}
            onToggleReveal={() => setIsRevealed((v) => !v)}
            onCopyKey={handleCopyKey}
          />

          <div className="px-5 py-4 sm:px-6 border-t border-[#383838] bg-[#141414] grid grid-cols-1 md:grid-cols-3 gap-5 text-xs text-[#8c8c8c] leading-relaxed">
            <div className="space-y-1">
              <h3 className="text-[10px] font-mono font-bold uppercase tracking-widest text-[#c36a00]">
                Disclaimer
              </h3>
              <p>
                Never send a private key over any network (logs, backups, and intercepted traffic leave any transmitted key compromised). A true random value is stronger, but this tool lets an easily memorable seed produce an attack-resistant key.
              </p>
            </div>

            <div className="space-y-1">
              <h3 className="text-[10px] font-mono font-bold uppercase tracking-widest text-[#f0f0f0]">
                Proper Use
              </h3>
              <p>
                Exchange your seed strictly offline, either verbally or in writing. Send only the{' '}
                <span className="font-mono text-[#f0f0f0]">#</span> config link over a network so the recipient reproduces the exact parameters and derives the key locally without exposing secrets in transit.
              </p>
            </div>

            <div className="space-y-1">
              <h3 className="text-[10px] font-mono font-bold uppercase tracking-widest text-[#f0f0f0]">
                Why Symmetric Encryption
              </h3>
              <p>
                Public-key crypto (RSA, ECC) relies on structured math vulnerable to quantum computing (Shor&apos;s algorithm) and AI math breakthroughs. Strong symmetric keys (256-bit+) lack that algebraic trapdoor, providing durable post-quantum security.
              </p>
            </div>
          </div>
        </section>
      </main>

      <KeygenFooter />

      <ClipboardHistoryModal
        isOpen={showClipboardModal}
        onClose={() => setShowClipboardModal(false)}
        onClipboardCleared={() => setIsCopied(false)}
      />
    </div>
  );
}
