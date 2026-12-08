// [ENC-XOR2A::585a5e:4d4b47:58454e]
import React, { useState, useEffect } from "react";
import { SetupVaultView } from "./SetupVaultView";
import { UnlockVaultView } from "./UnlockVaultView";
import { PinKeypadView } from "./PinKeypadView";
import { BrandLogo } from "./BrandLogo";
import { DragBar } from "./DragBar";
import {
  IconMoon,
  IconSun,
  IconCoffee,
  IconMaximize,
  IconPanelTop,
  IconMinimize,
} from "./Icons";
import { Language, getTranslation } from "../i18n";
import { ThemeMode, WindowMode } from "../types";

interface LockScreenProps {
  initialized: boolean;
  accountCount: number;
  pinAvailable?: boolean;
  pinEnabled?: boolean;
  pinAttemptsRemaining?: number | null;
  passwordless?: boolean;
  resetBackupNotice?: string | null;
  windowMode?: WindowMode;
  normalDecorations?: boolean;
  onToggleWindowMode?: () => void;
  onMinimizeWindow?: () => void;
  onVaultStatusChanged?: () => void;
  theme: ThemeMode;
  lang: Language;
  onCycleTheme: () => void;
  onToggleLang: () => void;
  onSuccess: () => void;
}

export const LockScreen: React.FC<LockScreenProps> = ({
  initialized,
  accountCount,
  pinAvailable,
  pinEnabled,
  pinAttemptsRemaining,
  passwordless = false,
  resetBackupNotice = null,
  windowMode = "popup",
  onToggleWindowMode,
  onMinimizeWindow,
  onVaultStatusChanged,
  theme,
  lang,
  onCycleTheme,
  onToggleLang,
  onSuccess,
}) => {
  const t = getTranslation(lang);
  const canUsePin = Boolean(
    pinAvailable &&
      pinEnabled &&
      (pinAttemptsRemaining === null ||
        pinAttemptsRemaining === undefined ||
        pinAttemptsRemaining > 0)
  );
  const [usePinMode, setUsePinMode] = useState<boolean>(canUsePin);

  useEffect(() => {
    setUsePinMode(canUsePin);
  }, [canUsePin]);

  const hidePaletteWindow = async () => {
    try {
      const { invoke } = await import("@tauri-apps/api/core");
      await invoke("hide_window");
    } catch {
      try {
        const { getCurrentWindow } = await import("@tauri-apps/api/window");
        await getCurrentWindow().hide();
      } catch {}
    }
  };

  useEffect(() => {
    const handleKeyDown = async (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        await hidePaletteWindow();
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, []);

  return (
    <div className="lock-screen-shell">
      <DragBar />
      <div className="lock-screen-topbar">
        <div className="brand-mark" style={{ display: "flex", alignItems: "center", gap: "8px" }}>
          <BrandLogo size={22} />
          <span>AuthDesk</span>
        </div>
        <div className="topbar-actions">
          {windowMode === "normal" && onMinimizeWindow && (
            <button
              type="button"
              className="theme-toggle"
              onClick={onMinimizeWindow}
              title={t.minimizeWindow}
              aria-label={t.minimizeWindow}
            >
              <IconMinimize size={16} />
            </button>
          )}
          {onToggleWindowMode && (
            <button
              type="button"
              className="theme-toggle"
              onClick={onToggleWindowMode}
              title={windowMode === "popup" ? t.switchToNormalMode : t.switchToPopupMode}
              aria-label={windowMode === "popup" ? t.switchToNormalMode : t.switchToPopupMode}
            >
              {windowMode === "popup" ? <IconMaximize size={16} /> : <IconPanelTop size={16} />}
            </button>
          )}
          <button
            type="button"
            className="header-pill-btn"
            onClick={onToggleLang}
            title="Language"
          >
            {lang.toUpperCase()}
          </button>
          <button
            type="button"
            className="theme-toggle"
            onClick={onCycleTheme}
            title={theme}
            aria-label="Theme"
          >
            {theme === "dark" ? (
              <IconMoon size={18} />
            ) : theme === "light" ? (
              <IconSun size={18} />
            ) : (
              <IconCoffee size={18} />
            )}
          </button>
        </div>
      </div>

      <div className="lock-screen-body">
        {!initialized ? (
          <SetupVaultView
            lang={lang}
            pinAvailable={pinAvailable}
            resetBackupNotice={resetBackupNotice}
            onSuccess={onSuccess}
          />
        ) : usePinMode && canUsePin ? (
          <PinKeypadView
            lang={lang}
            accountCount={accountCount}
            initialAttemptsRemaining={pinAttemptsRemaining ?? null}
            onSuccess={onSuccess}
            onVaultStatusChanged={onVaultStatusChanged}
            onSwitchToPassword={passwordless ? undefined : () => setUsePinMode(false)}
          />
        ) : (
          <UnlockVaultView
            lang={lang}
            accountCount={accountCount}
            onSuccess={onSuccess}
            onSwitchToPin={canUsePin ? () => setUsePinMode(true) : undefined}
          />
        )}
      </div>

      <div className="lock-screen-footer">
        <span className="crypto-badge">{t.vaultEncryptedFooter}</span>
        <span className="key-hint-item">
          <span className="key-hint">Esc</span>
          <span>{t.pressEscToHide}</span>
        </span>
      </div>
    </div>
  );
};
