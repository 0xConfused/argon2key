// SPDX-License-Identifier: AGPL-3.0-or-later

import React, { useEffect, useMemo, useState } from 'react';
import { Check, Eraser, ShieldAlert, X } from 'lucide-react';

type ClientOs = 'windows' | 'macos' | 'linux' | 'android' | 'ios';

interface NavigatorWithUAData extends Navigator {
  userAgentData?: {
    platform?: string;
  };
}

function detectClientOs(): ClientOs | null {
  if (typeof navigator === 'undefined') return null;

  const nav = navigator as NavigatorWithUAData;
  const ua = nav.userAgent || '';
  const platform = nav.userAgentData?.platform || nav.platform || '';
  const maxTouchPoints = nav.maxTouchPoints || 0;

  // Check mobile/tablet OSes before desktop OSes (iPadOS reports MacIntel; Android reports Linux)
  if (/iphone|ipad|ipod/i.test(ua) || (/mac/i.test(platform) && maxTouchPoints > 1)) {
    return 'ios';
  }
  if (/android/i.test(ua) || /android/i.test(platform)) {
    return 'android';
  }
  if (/win/i.test(platform) || /windows/i.test(ua)) {
    return 'windows';
  }
  if (/mac/i.test(platform) || /macintosh|mac os x/i.test(ua)) {
    return 'macos';
  }
  if (/linux|x11|cros/i.test(platform) || /linux|x11|cros/i.test(ua)) {
    return 'linux';
  }

  return null;
}

const OS_TABS: { id: ClientOs; label: string }[] = [
  { id: 'windows', label: 'Windows' },
  { id: 'macos', label: 'macOS' },
  { id: 'linux', label: 'Linux' },
  { id: 'android', label: 'Android' },
  { id: 'ios', label: 'iOS' },
];

interface ClipboardHistoryModalProps {
  isOpen: boolean;
  onClose: () => void;
  onClipboardCleared?: () => void;
}

export const ClipboardHistoryModal: React.FC<ClipboardHistoryModalProps> = ({
  isOpen,
  onClose,
  onClipboardCleared,
}) => {
  const detectedOs = useMemo<ClientOs | null>(() => detectClientOs(), []);
  const [selectedOs, setSelectedOs] = useState<ClientOs>(detectedOs ?? 'windows');
  const [activeCleared, setActiveCleared] = useState<boolean>(false);

  useEffect(() => {
    if (!isOpen) {
      setActiveCleared(false);
      return;
    }

    setSelectedOs(detectedOs ?? 'windows');

    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose, detectedOs]);

  if (!isOpen) return null;

  const handleClearActiveClipboard = async () => {
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        await navigator.clipboard.writeText('');
        setActiveCleared(true);
        onClipboardCleared?.();
      }
    } catch {
      // Clipboard API may be unavailable in restricted contexts
    }
  };

  const showOs = (os: ClientOs) => selectedOs === os;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="clipboard-history-modal-title"
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/85 backdrop-blur-xs text-xs"
      onClick={onClose}
    >
      <div
        className="bg-[#141414] border border-[#383838] rounded-none w-full max-w-xl max-h-[85vh] flex flex-col shadow-2xl overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="h-[2px] w-full bg-gradient-to-r from-[#c30800] via-[#c300bb] to-[#bbc300] shrink-0" />

        {/* Modal Header */}
        <div className="px-6 py-4 border-b border-[#383838] flex items-center justify-between gap-4 bg-[#141414] backdrop-blur-sm bg-gradient-to-r from-[#c30800]/10 via-transparent to-transparent shrink-0">
          <div className="flex items-center gap-2.5 min-w-0">
            <ShieldAlert className="w-4 h-4 text-[#c36a00] shrink-0" />
            <div className="min-w-0">
              <h3
                id="clipboard-history-modal-title"
                className="text-xs font-mono font-bold uppercase tracking-wider text-[#f0f0f0]"
              >
                Clipboard Security Notice
              </h3>
              <p className="text-[11px] font-mono text-[#8c8c8c] mt-0.5">
                Browsers cannot purge OS clipboard history. Clear your history after pasting the symmetric key.
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Close clipboard instructions"
            className="p-1.5 rounded-none text-[#8c8c8c] hover:text-[#f0f0f0] hover:bg-[#262626] border border-transparent hover:border-[#383838] transition-colors cursor-pointer shrink-0"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Body */}
        <div className="p-5 sm:p-6 space-y-4 overflow-y-auto custom-scrollbar bg-[#141414]">
          {/* OS Switcher (defaults to detected OS) */}
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div
              role="tablist"
              aria-label="Operating system clipboard instructions"
              className="flex flex-wrap items-center gap-1 bg-[#0d0d0d] p-1 rounded-none border border-[#383838]"
            >
              {OS_TABS.map((tab) => {
                const isActive = selectedOs === tab.id;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    role="tab"
                    aria-selected={isActive}
                    onClick={() => setSelectedOs(tab.id)}
                    className={`px-2.5 py-1 rounded-none text-[10px] font-mono uppercase tracking-wider font-bold transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                      isActive
                        ? 'bg-[#262626] text-[#f0f0f0] border border-[#c30800]'
                        : 'text-[#8c8c8c] hover:text-[#f0f0f0] border border-transparent'
                    }`}
                  >
                    {tab.label}
                  </button>
                );
              })}
            </div>

            {detectedOs && (
              <span className="text-[10px] font-mono uppercase tracking-wider text-[#737373]">
                Detected: <span className="text-[#f0f0f0]">{OS_TABS.find((t) => t.id === detectedOs)?.label}</span>
              </span>
            )}
          </div>

          <div className="grid grid-cols-1 gap-3">
            {/* Windows */}
            {showOs('windows') && (
              <div className="bg-[#1a1a1a] border border-[#383838] p-4 space-y-2.5 rounded-none">
                <div className="flex items-center justify-between gap-2 border-b border-[#383838] pb-2">
                  <span className="text-xs font-mono font-bold uppercase tracking-wider text-[#f0f0f0]">
                    Windows 10 / 11
                  </span>
                  <span className="text-[10px] font-mono uppercase tracking-wider text-[#c30800] font-bold">
                    Win + V
                  </span>
                </div>
                <ul className="space-y-1.5 text-[12px] text-[#8c8c8c] leading-relaxed">
                  <li>
                    Press{' '}
                    <kbd className="px-1.5 py-0.5 bg-[#0d0d0d] border border-[#383838] text-[#f0f0f0] font-mono text-[10px]">
                      Win + V
                    </kbd>{' '}
                    to open Clipboard History, then click <strong className="text-[#f0f0f0]">Clear all</strong> or delete the key entry.
                  </li>
                  <li>
                    Or open <span className="font-mono text-[11px] text-[#f0f0f0]">Settings &gt; System &gt; Clipboard</span> and select <strong className="text-[#f0f0f0]">Clear</strong> (disable cloud sync for sensitive keys).
                  </li>
                  <li>
                    CLI active-slot overwrite:{' '}
                    <code className="px-1.5 py-0.5 bg-[#0d0d0d] border border-[#383838] text-[#f0f0f0] font-mono text-[11px]">
                      cmd /c &quot;echo.|clip&quot;
                    </code>
                  </li>
                </ul>
              </div>
            )}

            {/* macOS */}
            {showOs('macos') && (
              <div className="bg-[#1a1a1a] border border-[#383838] p-4 space-y-2.5 rounded-none">
                <div className="flex items-center justify-between gap-2 border-b border-[#383838] pb-2">
                  <span className="text-xs font-mono font-bold uppercase tracking-wider text-[#f0f0f0]">
                    macOS
                  </span>
                  <span className="text-[10px] font-mono uppercase tracking-wider text-[#c30800] font-bold">
                    pbcopy / Spotlight
                  </span>
                </div>
                <ul className="space-y-1.5 text-[12px] text-[#8c8c8c] leading-relaxed">
                  <li>
                    Overwrite the active pasteboard in Terminal:{' '}
                    <code className="px-1.5 py-0.5 bg-[#0d0d0d] border border-[#383838] text-[#f0f0f0] font-mono text-[11px]">
                      pbcopy &lt; /dev/null
                    </code>
                  </li>
                  <li>
                    If using Spotlight Clipboard History or third-party tools (Raycast, Alfred, Paste, Maccy), open history and select <strong className="text-[#f0f0f0]">Clear History</strong>.
                  </li>
                  <li>
                    To prevent Universal Clipboard leakage, disable <strong className="text-[#f0f0f0]">Handoff</strong> in <span className="font-mono text-[11px] text-[#f0f0f0]">System Settings &gt; General &gt; AirDrop &amp; Handoff</span>.
                  </li>
                </ul>
              </div>
            )}

            {/* Linux */}
            {showOs('linux') && (
              <div className="bg-[#1a1a1a] border border-[#383838] p-4 space-y-2.5 rounded-none">
                <div className="flex items-center justify-between gap-2 border-b border-[#383838] pb-2">
                  <span className="text-xs font-mono font-bold uppercase tracking-wider text-[#f0f0f0]">
                    Linux (Wayland / X11)
                  </span>
                  <span className="text-[10px] font-mono uppercase tracking-wider text-[#c30800] font-bold">
                    wl-copy / xclip
                  </span>
                </div>
                <ul className="space-y-1.5 text-[12px] text-[#8c8c8c] leading-relaxed">
                  <li>
                    <strong className="text-[#f0f0f0]">KDE Plasma:</strong> Open Clipboard widget (<kbd className="px-1.5 py-0.5 bg-[#0d0d0d] border border-[#383838] text-[#f0f0f0] font-mono text-[10px]">Meta + V</kbd>) and click <strong className="text-[#f0f0f0]">Clear History</strong>.
                  </li>
                  <li>
                    <strong className="text-[#f0f0f0]">GNOME / Extensions:</strong> Use your top-bar clipboard menu (Pano / Clipboard Indicator) and choose <strong className="text-[#f0f0f0]">Clear History</strong>.
                  </li>
                  <li>
                    <strong className="text-[#f0f0f0]">CLI:</strong>{' '}
                    <code className="px-1.5 py-0.5 bg-[#0d0d0d] border border-[#383838] text-[#f0f0f0] font-mono text-[11px]">
                      wl-copy --clear
                    </code>{' '}
                    (Wayland),{' '}
                    <code className="px-1.5 py-0.5 bg-[#0d0d0d] border border-[#383838] text-[#f0f0f0] font-mono text-[11px]">
                      xsel -bc
                    </code>{' '}
                    (X11), or{' '}
                    <code className="px-1.5 py-0.5 bg-[#0d0d0d] border border-[#383838] text-[#f0f0f0] font-mono text-[11px]">
                      cliphist wipe
                    </code>
                    .
                  </li>
                </ul>
              </div>
            )}

            {/* Android */}
            {showOs('android') && (
              <div className="bg-[#1a1a1a] border border-[#383838] p-4 space-y-2.5 rounded-none">
                <div className="flex items-center justify-between gap-2 border-b border-[#383838] pb-2">
                  <span className="text-xs font-mono font-bold uppercase tracking-wider text-[#f0f0f0]">
                    Android
                  </span>
                  <span className="text-[10px] font-mono uppercase tracking-wider text-[#c30800] font-bold">
                    Keyboard Toolbar
                  </span>
                </div>
                <ul className="space-y-1.5 text-[12px] text-[#8c8c8c] leading-relaxed">
                  <li>
                    <strong className="text-[#f0f0f0]">Gboard:</strong> Tap the <strong className="text-[#f0f0f0]">Clipboard</strong> icon on the keyboard toolbar, tap the pencil icon, select entries (or <strong className="text-[#f0f0f0]">Select all</strong>), and tap <strong className="text-[#f0f0f0]">Delete</strong>.
                  </li>
                  <li>
                    <strong className="text-[#f0f0f0]">Samsung Keyboard:</strong> Open <strong className="text-[#f0f0f0]">Clipboard</strong> on the toolbar, tap the trash icon, and select <strong className="text-[#f0f0f0]">Delete all</strong>.
                  </li>
                  <li>
                    Android 13+ auto-clears the system clipboard after ~1 hour, but keyboard history persists until deleted manually.
                  </li>
                </ul>
              </div>
            )}

            {/* iOS / iPadOS */}
            {showOs('ios') && (
              <div className="bg-[#1a1a1a] border border-[#383838] p-4 space-y-2 rounded-none">
                <div className="flex items-center justify-between gap-2 border-b border-[#383838] pb-2">
                  <span className="text-xs font-mono font-bold uppercase tracking-wider text-[#f0f0f0]">
                    iOS / iPadOS
                  </span>
                  <span className="text-[10px] font-mono uppercase tracking-wider text-[#c30800] font-bold">
                    Single-Slot Pasteboard
                  </span>
                </div>
                <p className="text-[12px] text-[#8c8c8c] leading-relaxed">
                  iOS has no native multi-item clipboard history. Overwrite the active pasteboard by copying benign text (or tapping <strong className="text-[#f0f0f0]">Clear Active Clipboard</strong> below), clear any third-party clipboard apps separately, and disable <strong className="text-[#f0f0f0]">Handoff</strong> under <span className="font-mono text-[11px] text-[#f0f0f0]">Settings &gt; General &gt; AirDrop &amp; Handoff</span> to stop Universal Clipboard sync.
                </p>
              </div>
            )}
          </div>
        </div>

        {/* Footer Actions */}
        <div className="px-6 py-3.5 border-t border-[#383838] bg-[#141414] flex flex-wrap items-center justify-between gap-3 shrink-0">
          <button
            type="button"
            onClick={handleClearActiveClipboard}
            className="px-3.5 py-2 bg-[#1a1a1a] hover:bg-[#262626] border border-[#383838] hover:border-[#c30800] text-[11px] font-mono font-bold uppercase tracking-wider text-[#f0f0f0] flex items-center gap-2 transition-colors cursor-pointer rounded-none"
          >
            {activeCleared ? (
              <Check className="w-3.5 h-3.5 text-[#bbc300]" />
            ) : (
              <Eraser className="w-3.5 h-3.5 text-[#c30800]" />
            )}
            <span>{activeCleared ? 'Active Clipboard Cleared' : 'Clear Active Clipboard'}</span>
          </button>

          <button
            type="button"
            onClick={onClose}
            className="px-5 py-2 bg-gradient-to-r from-[#c30800] to-[#770500] hover:from-[#f60a00] hover:to-[#770500] text-[#f3f3f7] border border-[#c30800] text-[11px] font-mono font-bold uppercase tracking-widest transition-all cursor-pointer rounded-none"
          >
            Done
          </button>
        </div>
      </div>
    </div>
  );
};
