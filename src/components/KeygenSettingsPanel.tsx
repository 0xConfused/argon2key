// SPDX-License-Identifier: AGPL-3.0-or-later

import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  ChevronDown,
  ChevronUp,
  Dices,
  Eye,
  EyeOff,
  KeyRound,
  RefreshCw,
  SlidersHorizontal,
} from 'lucide-react';
import { CustomSpinner } from './CustomSpinner';
import {
  ARGON2_LIMITS,
  type Argon2Settings,
  type KeyOutputEncoding,
  type PepperFormat,
} from '../types';
import {
  getRequiredMinIterations,
  validateSettingsAndInputs,
} from '../services/argon2Service';
import {
  applySeedToSettings,
  deriveParametersFromSeed,
  deriveSeededPepperHex,
  deriveSeededSaltHex,
  generateRandomSeedString,
} from '../utils/seedPrng';

interface KeygenSettingsPanelProps {
  settings: Argon2Settings;
  hasKey: boolean;
  isGenerating: boolean;
  onChange: (next: Argon2Settings) => void;
  onGenerate: (overrideSettings?: Argon2Settings) => void;
  resetSeq?: number;
}

interface OptionTooltipProps {
  text: string;
  align?: 'left' | 'center' | 'right';
}

const OptionTooltip: React.FC<OptionTooltipProps> = ({ text, align = 'left' }) => {
  const posClass =
    align === 'right'
      ? 'right-0'
      : align === 'center'
      ? 'left-1/2 -translate-x-1/2'
      : 'left-0';

  return (
    <div
      role="tooltip"
      className={`pointer-events-none hidden group-hover:block absolute bottom-full ${posClass} mb-2 z-30 w-60 sm:w-64 bg-[#0d0d0d] border border-[#383838] shadow-xl`}
    >
      <div className="h-[2px] w-full bg-[#c30800]" />
      <p className="p-2.5 text-[11px] font-mono leading-relaxed text-[#f0f0f0]">
        {text}
      </p>
    </div>
  );
};

export const KeygenSettingsPanel: React.FC<KeygenSettingsPanelProps> = ({
  settings,
  hasKey,
  isGenerating,
  onChange,
  onGenerate,
  resetSeq = 0,
}) => {
  const disabled = isGenerating;
  const [showAdvanced, setShowAdvanced] = useState<boolean>(false);
  const [showSeedInput, setShowSeedInput] = useState<boolean>(false);
  const [showPepperInput, setShowPepperInput] = useState<boolean>(false);
  const [showCustomSalt, setShowCustomSalt] = useState<boolean>(false);
  const [seedClearedByUser, setSeedClearedByUser] = useState<boolean>(false);
  const [keyBitsDraft, setKeyBitsDraft] = useState<string>(() => String(settings.keyBits));

  useEffect(() => {
    setKeyBitsDraft(String(settings.keyBits));
  }, [settings.keyBits]);

  useEffect(() => {
    setSeedClearedByUser(false);
  }, [resetSeq]);

  const validation = validateSettingsAndInputs(settings);
  const suppressEmptySeedError = !seedClearedByUser && settings.seedString.length === 0;
  const visibleErrors = suppressEmptySeedError
    ? validation.errors.filter((err) => !err.startsWith('Seed string cannot be empty'))
    : validation.errors;
  const hasVisibleError = visibleErrors.length > 0;
  const minIter = getRequiredMinIterations(settings.memoryKiB);
  const seededPreview = settings.seedString
    ? deriveParametersFromSeed(settings.seedString)
    : null;

  const isDivergedFromSeed = Boolean(
    seededPreview &&
      (settings.memoryKiB !== seededPreview.memoryKiB ||
        settings.iterations !== seededPreview.iterations ||
        settings.parallelism !== seededPreview.parallelism ||
        settings.csprngInputBytes !== seededPreview.csprngInputBytes ||
        settings.csprngSaltBytes !== seededPreview.csprngSaltBytes ||
        settings.keyBits !== seededPreview.keyBits)
  );

  const memoryMiBDisplay = (settings.memoryKiB / 1024).toFixed(
    settings.memoryKiB % 1024 === 0 ? 0 : 1
  );

  const update = <K extends keyof Argon2Settings>(key: K, value: Argon2Settings[K]) => {
    onChange({ ...settings, [key]: value });
  };

  const handleSeedStringChange = (nextSeed: string) => {
    if (!nextSeed) {
      setSeedClearedByUser(true);
      update('seedString', '');
      return;
    }
    setSeedClearedByUser(false);
    onChange(applySeedToSettings(nextSeed, settings));
  };

  const handleRandomizeSeed = () => {
    setSeedClearedByUser(false);
    const freshSeed = generateRandomSeedString();
    onChange(applySeedToSettings(freshSeed, settings, { randomizeAutoFlags: true }));
  };

  const handleReapplySeed = () => {
    if (!settings.seedString) return;
    onChange(applySeedToSettings(settings.seedString, settings));
  };

  const handleMemoryChange = (nextMemoryKiB: number) => {
    const clampedMem = Math.max(
      ARGON2_LIMITS.MIN_MEMORY_KIB,
      Math.min(ARGON2_LIMITS.MAX_MEMORY_KIB, nextMemoryKiB)
    );
    const reqIter = getRequiredMinIterations(clampedMem);
    onChange({
      ...settings,
      memoryKiB: clampedMem,
      iterations: Math.max(reqIter, settings.iterations),
    });
  };

  const handleIterationsChange = (nextIter: number) => {
    const clamped = Math.max(minIter, Math.min(ARGON2_LIMITS.MAX_ITERATIONS, nextIter));
    update('iterations', clamped);
  };

  const handleKeyBitsChange = (raw: string) => {
    setKeyBitsDraft(raw);
  };

  const commitKeyBits = (): Argon2Settings => {
    const trimmed = keyBitsDraft.trim();
    const parsed = trimmed === '' ? NaN : parseInt(trimmed, 10);
    if (Number.isNaN(parsed)) {
      setKeyBitsDraft(String(settings.keyBits));
      return settings;
    }
    const snapped = Math.round(parsed / 8) * 8;
    const clamped = Math.max(
      ARGON2_LIMITS.MIN_KEY_BITS,
      Math.min(ARGON2_LIMITS.MAX_KEY_BITS, snapped)
    );
    setKeyBitsDraft(String(clamped));
    if (clamped !== settings.keyBits) {
      const next = { ...settings, keyBits: clamped };
      onChange(next);
      return next;
    }
    return settings;
  };

  const triggerGenerate = () => {
    const nextSettings = commitKeyBits();
    if (!validateSettingsAndInputs(nextSettings).valid || isGenerating) return;
    onGenerate(nextSettings);
  };

  const saltSelectValue =
    settings.autoSalt || settings.saltMode === 'csprng'
      ? `csprng-${settings.csprngSaltBytes}`
      : `custom-${settings.customSaltFormat}`;

  const isStandardSaltByteSize =
    settings.csprngSaltBytes === 16 ||
    settings.csprngSaltBytes === 32 ||
    settings.csprngSaltBytes === 64 ||
    settings.csprngSaltBytes === 128;

  const seededSaltPreviewHex = settings.autoSalt
    ? deriveSeededSaltHex(settings.seedString, settings.csprngSaltBytes)
    : '';
  const seededPepperPreviewHex =
    settings.usePepper && settings.autoPepper
      ? deriveSeededPepperHex(settings.seedString, 32)
      : '';

  const handleSaltPolicySelect = (val: string) => {
    if (val.startsWith('csprng-')) {
      const bytes = parseInt(val.slice('csprng-'.length), 10);
      onChange({
        ...settings,
        saltMode: 'csprng',
        csprngSaltBytes: bytes,
        rotateSaltOnGenerate: true,
      });
    } else if (val === 'custom-utf8' || val === 'custom-hex') {
      onChange({
        ...settings,
        autoSalt: false,
        saltMode: 'custom',
        customSaltFormat: val === 'custom-hex' ? 'hex' : 'utf8',
      });
    }
  };

  const handleAutoSaltToggle = (enabled: boolean) => {
    onChange({
      ...settings,
      autoSalt: enabled,
      saltMode: enabled ? 'csprng' : settings.saltMode,
    });
  };

  const handleAutoPepperToggle = (enabled: boolean) => {
    onChange({
      ...settings,
      autoPepper: enabled,
      usePepper: enabled ? true : settings.usePepper,
    });
  };

  const handleUsePepperToggle = (enabled: boolean) => {
    onChange({
      ...settings,
      usePepper: enabled,
      autoPepper: enabled ? settings.autoPepper : false,
    });
  };

  return (
    <section className="bg-[#141414] border border-[#383838] rounded-none p-5 sm:p-6 shadow-md relative">
      <div className="absolute top-0 left-0 right-0 h-[2px] bg-gradient-to-r from-[#c30800] via-[#c300bb] to-[#bbc300]" />

      <div className="space-y-5">
        {/* Primary Input: Seed String (Target Domain style) */}
        <div>
          <label
            htmlFor="seed-string-input"
            className="text-[10px] uppercase tracking-widest text-[#8c8c8c] mb-2 font-mono font-bold flex items-center justify-between gap-2"
          >
            <span className="flex items-center gap-1.5">
              <SlidersHorizontal className="w-3.5 h-3.5 text-[#c30800]" />
              Argon2id Parameters
            </span>
          </label>

          <div className="flex flex-col sm:flex-row gap-3 min-w-0">
            <div
              className={`relative flex-1 min-w-0 flex items-center bg-[#0d0d0d] border rounded-none transition-colors ${
                hasVisibleError
                  ? 'border-[#c3005a] focus-within:border-[#c3005a]'
                  : 'border-[#383838] focus-within:border-[#c30800]'
              } ${disabled ? 'opacity-70 cursor-not-allowed' : ''}`}
            >
              <div className="pl-3.5 flex items-center pointer-events-none text-[#737373] shrink-0">
                <KeyRound className="w-4 h-4 text-[#737373]" />
              </div>
              <input
                id="seed-string-input"
                type={showSeedInput ? 'text' : 'password'}
                value={settings.seedString}
                onChange={(e) => handleSeedStringChange(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' && !disabled) {
                    triggerGenerate();
                  }
                }}
                placeholder="Enter any seed..."
                spellCheck={false}
                autoComplete="off"
                disabled={disabled}
                className="w-full px-3 py-2.5 bg-transparent font-mono text-xs text-[#f0f0f0] placeholder-[#737373] focus:outline-none"
              />
              <button
                type="button"
                onClick={() => setShowSeedInput((v) => !v)}
                title={showSeedInput ? 'Hide seed string' : 'Reveal seed string'}
                aria-label={showSeedInput ? 'Hide seed string' : 'Reveal seed string'}
                className="self-stretch w-10 flex items-center justify-center border-l border-[#383838] hover:bg-[#1a1a1a] text-[#8c8c8c] hover:text-[#f0f0f0] transition-colors cursor-pointer shrink-0"
              >
                {showSeedInput ? (
                  <EyeOff className="w-4 h-4 text-[#8c8c8c]" />
                ) : (
                  <Eye className="w-4 h-4 text-[#c30800]" />
                )}
              </button>
            </div>

            <div className="flex flex-wrap sm:flex-nowrap items-stretch gap-2.5 shrink-0">
              {isDivergedFromSeed && (
                <button
                  type="button"
                  onClick={handleReapplySeed}
                  disabled={disabled || !settings.seedString}
                  className="px-4 py-2.5 rounded-none bg-[#1a1a1a] hover:bg-[#262626] border border-[#c36a00] text-xs font-mono font-bold text-[#c36a00] hover:text-[#f0f0f0] transition-colors cursor-pointer uppercase tracking-widest whitespace-nowrap disabled:opacity-40 disabled:cursor-not-allowed"
                >
                  Re-Sync Seed
                </button>
              )}

              <button
                type="button"
                onClick={handleRandomizeSeed}
                disabled={disabled}
                className="px-4 py-2.5 rounded-none bg-[#1a1a1a] hover:bg-[#262626] border border-[#383838] hover:border-[#c30800] text-xs font-mono font-bold text-[#f0f0f0] flex items-center justify-center gap-2 transition-colors cursor-pointer uppercase tracking-widest whitespace-nowrap disabled:opacity-40 disabled:cursor-not-allowed"
              >
                <Dices className="w-3.5 h-3.5 text-[#c30800]" />
                <span>Randomize Seed</span>
              </button>

              <button
                id="generate-keys-btn"
                type="button"
                onClick={triggerGenerate}
                disabled={!validation.valid || isGenerating}
                className={`px-6 py-2.5 rounded-none text-xs sm:text-sm font-mono font-bold uppercase tracking-widest transition-all flex items-center justify-center gap-2 shrink-0 border whitespace-nowrap ${
                  !validation.valid || isGenerating
                    ? 'bg-[#1a1a1a] text-[#737373] border-[#2e2e2e] cursor-not-allowed opacity-50'
                    : 'bg-gradient-to-r from-[#c30800] to-[#770500] hover:from-[#f60a00] hover:to-[#770500] text-[#f3f3f7] cursor-pointer border-[#c30800] shadow-md hover:shadow-lg'
                }`}
              >
                {isGenerating ? (
                  <CustomSpinner className="w-3.5 h-3.5 text-[#f3f3f7] shrink-0" />
                ) : (
                  <RefreshCw className="w-3.5 h-3.5" />
                )}
                <span>{isGenerating ? 'Deriving...' : hasKey ? 'Regenerate Key' : 'Generate Key'}</span>
              </button>
            </div>
          </div>

          {hasVisibleError && (
            <p className="mt-2 text-xs text-[#c3005a] flex items-center gap-1.5 font-mono">
              <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
              <span>{visibleErrors[0]}</span>
            </p>
          )}
        </div>

        {/* Collapsible Advanced Parameter Drawer (Target Domain style) */}
        <div className="pt-2 border-t border-[#383838]">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <button
              id="toggle-advanced-settings-btn"
              type="button"
              onClick={() => setShowAdvanced((v) => !v)}
              aria-expanded={showAdvanced}
              className="text-[10px] font-mono uppercase tracking-widest font-bold text-[#8c8c8c] hover:text-[#f0f0f0] flex items-center gap-1.5 transition-colors cursor-pointer"
            >
              <span>Advanced Settings</span>
              {showAdvanced ? (
                <ChevronUp className="w-3 h-3 text-[#c30800]" />
              ) : (
                <ChevronDown className="w-3 h-3 text-[#c30800]" />
              )}
            </button>
          </div>

          {showAdvanced && (
            <div
              id="advanced-settings-panel"
              className="mt-4 p-4 rounded-none bg-[#1a1a1a] border border-[#383838] space-y-4 text-xs"
            >
              <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
                <div className="relative group space-y-1.5">
                  <OptionTooltip
                    align="left"
                    text="Memory allocated per Argon2id derivation (19,456–262,144 KiB). Higher memory raises GPU/ASIC cracking cost; values under 46 MiB enforce t >= 2."
                  />
                  <div className="flex items-center justify-between text-[10px] font-mono uppercase tracking-wider text-[#8c8c8c] font-bold">
                    <span>Memory (KiB)</span>
                    <span className="tabular-nums text-[#c30800] font-bold">
                      {memoryMiBDisplay}M
                    </span>
                  </div>
                  <input
                    type="number"
                    min={ARGON2_LIMITS.MIN_MEMORY_KIB}
                    max={ARGON2_LIMITS.MAX_MEMORY_KIB}
                    step={1024}
                    value={settings.memoryKiB}
                    onChange={(e) =>
                      handleMemoryChange(parseInt(e.target.value, 10) || ARGON2_LIMITS.MIN_MEMORY_KIB)
                    }
                    disabled={disabled}
                    className="w-full px-3 py-2 bg-[#0d0d0d] border border-[#383838] rounded-none font-mono tabular-nums text-xs text-[#f0f0f0] focus:outline-none focus:border-[#c30800]"
                  />
                </div>

                <div className="relative group space-y-1.5">
                  <OptionTooltip
                    align="center"
                    text="Sequential passes over the Argon2id memory matrix (1–16). Increases derivation time linearly to resist brute-force attempts."
                  />
                  <div className="flex items-center justify-between text-[10px] font-mono uppercase tracking-wider text-[#8c8c8c] font-bold">
                    <span>Iterations (t)</span>
                    <span className="tabular-nums text-[#c30800] font-bold">&ge;{minIter}</span>
                  </div>
                  <input
                    type="number"
                    min={minIter}
                    max={ARGON2_LIMITS.MAX_ITERATIONS}
                    step={1}
                    value={settings.iterations}
                    onChange={(e) => handleIterationsChange(parseInt(e.target.value, 10) || minIter)}
                    disabled={disabled}
                    className="w-full px-3 py-2 bg-[#0d0d0d] border border-[#383838] rounded-none font-mono tabular-nums text-xs text-[#f0f0f0] focus:outline-none focus:border-[#c30800]"
                  />
                </div>

                <div className="relative group space-y-1.5">
                  <OptionTooltip
                    align="center"
                    text="Independent memory lanes processed in parallel (1–4). Controls thread-level parallelism within Argon2id."
                  />
                  <span className="block text-[10px] font-mono uppercase tracking-wider text-[#8c8c8c] font-bold">
                    Lanes (p)
                  </span>
                  <select
                    value={settings.parallelism}
                    onChange={(e) => update('parallelism', Number(e.target.value))}
                    disabled={disabled}
                    className="w-full px-3 py-2 bg-[#0d0d0d] border border-[#383838] rounded-none font-mono tabular-nums text-xs text-[#f0f0f0] focus:outline-none focus:border-[#c30800] cursor-pointer"
                  >
                    <option value={1}>1 lane</option>
                    <option value={2}>2 lanes</option>
                    <option value={3}>3 lanes</option>
                    <option value={4}>4 lanes</option>
                  </select>
                </div>

                <div className="relative group space-y-1.5">
                  <OptionTooltip
                    align="center"
                    text="Deterministic HKDF-SHA256 padding bytes (32–128 B) derived from your seed and prepended before the UTF-8 seed so every derivation stays identical."
                  />
                  <span className="block text-[10px] font-mono uppercase tracking-wider text-[#8c8c8c] font-bold">
                    IKM Pad (P)
                  </span>
                  <select
                    value={settings.csprngInputBytes}
                    onChange={(e) => update('csprngInputBytes', Number(e.target.value))}
                    disabled={disabled}
                    className="w-full px-3 py-2 bg-[#0d0d0d] border border-[#383838] rounded-none font-mono tabular-nums text-xs text-[#f0f0f0] focus:outline-none focus:border-[#c30800] cursor-pointer"
                  >
                    <option value={32}>32 B (256b)</option>
                    <option value={64}>64 B (512b)</option>
                    <option value={96}>96 B (768b)</option>
                    <option value={128}>128 B (1024b)</option>
                  </select>
                </div>

                <div className="relative group space-y-1.5">
                  <OptionTooltip
                    align="center"
                    text="Output symmetric key length in bits (256–4,096 bits, multiples of 8). Controls the Argon2id derived key length."
                  />
                  <span className="block text-[10px] font-mono uppercase tracking-wider text-[#8c8c8c] font-bold">
                    Key Bits (&ge;256)
                  </span>
                  <input
                    type="number"
                    min={ARGON2_LIMITS.MIN_KEY_BITS}
                    max={ARGON2_LIMITS.MAX_KEY_BITS}
                    step={8}
                    value={keyBitsDraft}
                    onChange={(e) => handleKeyBitsChange(e.target.value)}
                    onBlur={commitKeyBits}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' && !disabled) {
                        e.preventDefault();
                        triggerGenerate();
                      }
                    }}
                    disabled={disabled}
                    className="w-full px-3 py-2 bg-[#0d0d0d] border border-[#383838] rounded-none font-mono tabular-nums text-xs text-[#f0f0f0] focus:outline-none focus:border-[#c30800]"
                  />
                </div>

                <div className="relative group space-y-1.5">
                  <OptionTooltip
                    align="right"
                    text="Output text formatting for the symmetric key (Hex, Base64, Base64url, or Byte Array). Display encoding only; key bytes remain identical."
                  />
                  <span className="block text-[10px] font-mono uppercase tracking-wider text-[#8c8c8c] font-bold">
                    Encoding
                  </span>
                  <select
                    value={settings.outputEncoding}
                    onChange={(e) => update('outputEncoding', e.target.value as KeyOutputEncoding)}
                    disabled={disabled}
                    className="w-full px-3 py-2 bg-[#0d0d0d] border border-[#383838] rounded-none font-mono text-xs text-[#f0f0f0] focus:outline-none focus:border-[#c30800] cursor-pointer"
                  >
                    <option value="hex-lower">Hex (lower)</option>
                    <option value="hex-upper">Hex (upper)</option>
                    <option value="base64">Base64</option>
                    <option value="base64url">Base64url</option>
                    <option value="byte-array">Byte Array</option>
                  </select>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-3 border-t border-[#383838] items-start">
                <div className="relative group space-y-1.5">
                  <OptionTooltip
                    align="left"
                    text="Deterministic salt (>=16 B) preventing precomputed attacks. Auto-seed previews a seed-derived HKDF salt; Seeded uses a deterministic HKDF salt; Custom accepts manual >=16 B input."
                  />
                  <div className="flex flex-wrap items-center justify-between gap-2 min-h-7">
                    <span className="text-[10px] font-mono font-bold uppercase tracking-wider text-[#8c8c8c]">
                      Salt Policy (S)
                    </span>
                    <div className="flex items-center gap-2">
                      <label className="flex items-center gap-1.5 text-[10px] font-mono uppercase tracking-wider text-[#8c8c8c] hover:text-[#f0f0f0] cursor-pointer select-none">
                        <input
                          type="checkbox"
                          checked={settings.autoSalt}
                          onChange={(e) => handleAutoSaltToggle(e.target.checked)}
                          disabled={disabled}
                        />
                        <span>Auto-seed</span>
                      </label>
                      <select
                        value={saltSelectValue}
                        onChange={(e) => handleSaltPolicySelect(e.target.value)}
                        disabled={disabled}
                        className="h-7 px-2 bg-[#0d0d0d] text-[#f0f0f0] font-mono text-[11px] border border-[#383838] rounded-none focus:border-[#c30800] focus:outline-none cursor-pointer"
                      >
                        {!isStandardSaltByteSize && (
                          <option value={`csprng-${settings.csprngSaltBytes}`}>
                            {settings.autoSalt ? 'Auto-Seed' : 'Seeded'} {settings.csprngSaltBytes} B
                          </option>
                        )}
                        <option value="csprng-16">
                          {settings.autoSalt ? 'Auto-Seed' : 'Seeded'} 16 B (128b)
                        </option>
                        <option value="csprng-32">
                          {settings.autoSalt ? 'Auto-Seed' : 'Seeded'} 32 B (256b)
                        </option>
                        <option value="csprng-64">
                          {settings.autoSalt ? 'Auto-Seed' : 'Seeded'} 64 B (512b)
                        </option>
                        <option value="csprng-128">
                          {settings.autoSalt ? 'Auto-Seed' : 'Seeded'} 128 B (1024b)
                        </option>
                        <option value="custom-utf8">Custom UTF-8 (&ge;16 B)</option>
                        <option value="custom-hex">Custom Hex (&ge;16 B)</option>
                      </select>
                    </div>
                  </div>

                  {(settings.autoSalt || settings.saltMode === 'custom') && (
                    <div className="flex items-center bg-[#0d0d0d] border border-[#383838] rounded-none focus-within:border-[#c30800] transition-colors">
                      <input
                        type={showCustomSalt ? 'text' : 'password'}
                        value={settings.autoSalt ? seededSaltPreviewHex : settings.customSaltInput}
                        onChange={
                          settings.autoSalt
                            ? undefined
                            : (e) => update('customSaltInput', e.target.value)
                        }
                        readOnly={settings.autoSalt}
                        placeholder={
                          settings.autoSalt
                            ? 'Auto-generated from seed'
                            : settings.customSaltFormat === 'hex'
                            ? 'Custom salt >= 32 hex chars'
                            : 'Custom salt >= 16 UTF-8 bytes'
                        }
                        spellCheck={false}
                        autoComplete="off"
                        disabled={disabled}
                        className={`flex-1 min-w-0 h-8 px-2.5 bg-transparent font-mono text-xs placeholder-[#737373] focus:outline-none ${
                          settings.autoSalt ? 'text-[#8c8c8c]' : 'text-[#f0f0f0]'
                        }`}
                      />
                      <button
                        type="button"
                        onClick={() => setShowCustomSalt((v) => !v)}
                        className="h-8 w-8 flex items-center justify-center border-l border-[#383838] hover:bg-[#1a1a1a] text-[#8c8c8c] hover:text-[#f0f0f0] transition-colors cursor-pointer shrink-0"
                        aria-label={
                          showCustomSalt
                            ? settings.autoSalt
                              ? 'Hide seeded salt'
                              : 'Hide custom salt'
                            : settings.autoSalt
                            ? 'Show seeded salt'
                            : 'Show custom salt'
                        }
                      >
                        {showCustomSalt ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                      </button>
                    </div>
                  )}
                </div>

                <div className="relative group space-y-1.5">
                  <OptionTooltip
                    align="right"
                    text="Optional separate secret key (>=16 B) bound to Argon2id's keyed secret parameter (K). Use manual input or Auto-seed to derive a 256-bit pseudorandom pepper from your seed."
                  />
                  <div className="flex flex-wrap items-center justify-between gap-2 min-h-7">
                    <label className="flex items-center gap-2 text-[10px] font-mono font-bold uppercase tracking-wider text-[#8c8c8c] cursor-pointer select-none">
                      <input
                        type="checkbox"
                        checked={settings.usePepper}
                        onChange={(e) => handleUsePepperToggle(e.target.checked)}
                        disabled={disabled}
                      />
                      <span>Keyed Pepper (K)</span>
                    </label>

                    <label className="flex items-center gap-1.5 text-[10px] font-mono uppercase tracking-wider text-[#8c8c8c] hover:text-[#f0f0f0] cursor-pointer select-none">
                      <input
                        type="checkbox"
                        checked={settings.autoPepper}
                        onChange={(e) => handleAutoPepperToggle(e.target.checked)}
                        disabled={disabled}
                      />
                      <span>Auto-seed</span>
                    </label>
                  </div>

                  {settings.usePepper && (
                    <div className="flex items-center bg-[#0d0d0d] border border-[#383838] rounded-none focus-within:border-[#c30800] transition-colors">
                      <input
                        type={showPepperInput ? 'text' : 'password'}
                        value={settings.autoPepper ? seededPepperPreviewHex : settings.pepperInput}
                        onChange={
                          settings.autoPepper
                            ? undefined
                            : (e) => update('pepperInput', e.target.value)
                        }
                        readOnly={settings.autoPepper}
                        placeholder={
                          settings.autoPepper
                            ? 'Auto-generated from seed'
                            : settings.pepperFormat === 'hex'
                            ? 'Keyed pepper >= 32 hex chars'
                            : 'Keyed pepper >= 16 UTF-8 bytes'
                        }
                        spellCheck={false}
                        autoComplete="off"
                        disabled={disabled}
                        className={`flex-1 min-w-0 h-8 px-2.5 bg-transparent font-mono text-xs placeholder-[#737373] focus:outline-none ${
                          settings.autoPepper ? 'text-[#8c8c8c]' : 'text-[#f0f0f0]'
                        }`}
                      />
                      {!settings.autoPepper && (
                        <div className="flex items-center h-8 border-l border-[#383838] shrink-0">
                          {(['utf8', 'hex'] as PepperFormat[]).map((fmt, idx) => (
                            <button
                              key={fmt}
                              type="button"
                              onClick={() => update('pepperFormat', fmt)}
                              disabled={disabled}
                              className={`h-full px-2 text-[10px] font-mono uppercase transition-colors cursor-pointer ${
                                idx > 0 ? 'border-l border-[#383838]' : ''
                              } ${
                                settings.pepperFormat === fmt
                                  ? 'bg-[#262626] text-[#c30800] font-bold'
                                  : 'bg-transparent text-[#8c8c8c] hover:bg-[#1a1a1a] hover:text-[#f0f0f0]'
                              }`}
                            >
                              {fmt}
                            </button>
                          ))}
                        </div>
                      )}
                      <button
                        type="button"
                        onClick={() => setShowPepperInput((v) => !v)}
                        className="h-8 w-8 flex items-center justify-center border-l border-[#383838] hover:bg-[#1a1a1a] text-[#8c8c8c] hover:text-[#f0f0f0] transition-colors cursor-pointer shrink-0"
                        aria-label={
                          showPepperInput
                            ? settings.autoPepper
                              ? 'Hide seeded pepper'
                              : 'Hide keyed pepper'
                            : settings.autoPepper
                            ? 'Show seeded pepper'
                            : 'Show keyed pepper'
                        }
                      >
                        {showPepperInput ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                      </button>
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </section>
  );
};
